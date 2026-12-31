use goblin::mach::load_command::CommandVariant;
use goblin::mach::Mach;
use goblin::Object;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use thiserror::Error;
use unpack_core::{extract_https_urls, extract_url_host, sha256_hex, shannon_entropy};

/// Default sensitive telemetry, device-posture, keychain, and attestation APIs/markers.
pub const DEFAULT_SENSITIVE_MARKERS: &[&str] = &[
    "IORegistryEntrySearchCFProperty",
    "SecKeyCreateRandomKey",
    "proc_pidinfo",
    "getifaddrs",
    "CryptUnprotectData",
    "PCP_EKPUB",
    "PCP_SRKPUB",
    "swift_addon.node",
];

/// Default threshold in kilobytes for unexplained native addon size growth.
pub const DEFAULT_MAX_ADDON_GROWTH_KB: u64 = 250;

#[derive(Debug, Error)]
pub enum NativeInspectError {
    #[error("I/O error reading native binary: {0}")]
    Io(#[from] std::io::Error),
    #[error("binary parse error via goblin: {0}")]
    Goblin(#[from] goblin::error::Error),
    #[error("unsupported or unrecognized binary format")]
    UnsupportedFormat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BinaryFormat {
    MachO,
    MachOFat,
    Pe,
    Elf,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BinaryHardening {
    pub pie_or_aslr: bool,
    pub nx_or_dep: bool,
    pub relro_or_cfg: bool,
    pub code_signed: Option<bool>,
    pub insecure_rpaths: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SensitiveApiHit {
    pub marker: String,
    pub risk_domain: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SectionEntropy {
    pub name: String,
    pub offset: usize,
    pub size: usize,
    pub shannon_entropy: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NativeBinaryReport {
    pub name: String,
    pub format: BinaryFormat,
    pub size_bytes: usize,
    pub sha256: String,
    pub hardening: BinaryHardening,
    pub libraries: Vec<String>,
    pub imports: Vec<String>,
    pub exports: Vec<String>,
    pub symbols: Vec<String>,
    pub sections: Vec<SectionEntropy>,
    pub sensitive_markers_found: Vec<String>,
    pub sensitive_api_hits: Vec<SensitiveApiHit>,
    pub embedded_https_urls: Vec<String>,
    pub non_allowlisted_urls: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AddonGrowthFinding {
    pub name: String,
    pub baseline_bytes: usize,
    pub candidate_bytes: usize,
    pub growth_kb: u64,
    pub threshold_kb: u64,
}

/// Inspect a native binary file on disk strictly read-only.
pub fn inspect_native_file(
    path: &Path,
    extra_sensitive_markers: &[String],
    allowed_first_party_endpoints: &[String],
) -> Result<NativeBinaryReport, NativeInspectError> {
    let bytes = fs::read(path)?;
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("native.bin")
        .to_string();
    inspect_native_bytes(
        &name,
        &bytes,
        extra_sensitive_markers,
        allowed_first_party_endpoints,
    )
}

/// Inspect raw Mach-O, PE, or ELF binary bytes via `goblin::Object::parse`.
pub fn inspect_native_bytes(
    name: &str,
    bytes: &[u8],
    extra_sensitive_markers: &[String],
    allowed_first_party_endpoints: &[String],
) -> Result<NativeBinaryReport, NativeInspectError> {
    let mut libraries = BTreeSet::new();
    let mut imports = BTreeSet::new();
    let mut exports = BTreeSet::new();
    let mut symbols = BTreeSet::new();
    let mut sections = Vec::new();
    let mut hardening = BinaryHardening::default();

    let format = match Object::parse(bytes)? {
        Object::Mach(Mach::Binary(macho)) => {
            hardening = inspect_macho_hardening(&macho);
            collect_macho(
                &macho,
                bytes,
                &mut libraries,
                &mut imports,
                &mut exports,
                &mut symbols,
                &mut sections,
            );
            BinaryFormat::MachO
        }
        Object::Mach(Mach::Fat(fat)) => {
            let mut set_hardening = false;
            for arch in fat.iter_arches().flatten() {
                let start = arch.offset as usize;
                let end = start.saturating_add(arch.size as usize);
                if end <= bytes.len() {
                    let slice = &bytes[start..end];
                    if let Ok(goblin::mach::Mach::Binary(macho)) = Mach::parse(slice) {
                        if !set_hardening {
                            hardening = inspect_macho_hardening(&macho);
                            set_hardening = true;
                        }
                        collect_macho(
                            &macho,
                            slice,
                            &mut libraries,
                            &mut imports,
                            &mut exports,
                            &mut symbols,
                            &mut sections,
                        );
                    }
                }
            }
            BinaryFormat::MachOFat
        }
        Object::PE(pe) => {
            hardening = inspect_pe_hardening(&pe);
            for lib in &pe.libraries {
                libraries.insert((*lib).to_string());
            }
            for imp in &pe.imports {
                imports.insert(imp.name.to_string());
                if !imp.dll.is_empty() {
                    libraries.insert(imp.dll.to_string());
                }
            }
            for exp in &pe.exports {
                if let Some(exp_name) = exp.name {
                    exports.insert(exp_name.to_string());
                }
            }
            for sec in &pe.sections {
                let sec_name = String::from_utf8_lossy(&sec.name)
                    .trim_end_matches('\0')
                    .to_string();
                let start = sec.pointer_to_raw_data as usize;
                let size = sec.size_of_raw_data as usize;
                let entropy = slice_entropy(bytes, start, size);
                sections.push(SectionEntropy {
                    name: sec_name,
                    offset: start,
                    size,
                    shannon_entropy: entropy,
                });
            }
            BinaryFormat::Pe
        }
        Object::Elf(elf) => {
            hardening = inspect_elf_hardening(&elf);
            for lib in &elf.libraries {
                libraries.insert((*lib).to_string());
            }
            for sym in &elf.dynsyms {
                if let Some(sym_name) = elf.dynstrtab.get_at(sym.st_name) {
                    if !sym_name.is_empty() {
                        if sym.is_import() {
                            imports.insert(sym_name.to_string());
                        } else {
                            exports.insert(sym_name.to_string());
                        }
                        symbols.insert(sym_name.to_string());
                    }
                }
            }
            for sym in &elf.syms {
                if let Some(sym_name) = elf.strtab.get_at(sym.st_name) {
                    if !sym_name.is_empty() {
                        if sym.is_import() {
                            imports.insert(sym_name.to_string());
                        }
                        symbols.insert(sym_name.to_string());
                    }
                }
            }
            for sh in &elf.section_headers {
                let sec_name = elf
                    .shdr_strtab
                    .get_at(sh.sh_name)
                    .unwrap_or("")
                    .to_string();
                let start = sh.sh_offset as usize;
                let size = sh.sh_size as usize;
                let entropy = slice_entropy(bytes, start, size);
                if !sec_name.is_empty() || size > 0 {
                    sections.push(SectionEntropy {
                        name: sec_name,
                        offset: start,
                        size,
                        shannon_entropy: entropy,
                    });
                }
            }
            BinaryFormat::Elf
        }
        _ => return Err(NativeInspectError::UnsupportedFormat),
    };

    // Combine default sensitive APIs/markers with policy-configured markers.
    let mut marker_candidates: BTreeSet<String> = DEFAULT_SENSITIVE_MARKERS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    for m in extra_sensitive_markers {
        marker_candidates.insert(m.clone());
    }

    let mut sensitive_markers_found = BTreeSet::new();
    for marker in &marker_candidates {
        let matched_in_tables = imports
            .iter()
            .chain(symbols.iter())
            .chain(exports.iter())
            .chain(libraries.iter())
            .any(|sym| normalize_symbol(sym) == marker.as_str() || sym.contains(marker.as_str()));

        let matched_in_name = name.contains(marker.as_str());
        let matched_in_bytes = contains_subslice(bytes, marker.as_bytes());

        if matched_in_tables || matched_in_name || matched_in_bytes {
            sensitive_markers_found.insert(marker.clone());
        }
    }

    let sensitive_api_hits: Vec<SensitiveApiHit> = sensitive_markers_found
        .iter()
        .map(|m| SensitiveApiHit {
            marker: m.clone(),
            risk_domain: classify_marker_domain(m).to_string(),
        })
        .collect();

    let embedded_https_urls = extract_https_urls(bytes);
    let non_allowlisted_urls = embedded_https_urls
        .iter()
        .filter(|url| !is_url_allowlisted(url, allowed_first_party_endpoints))
        .cloned()
        .collect();

    Ok(NativeBinaryReport {
        name: name.to_string(),
        format,
        size_bytes: bytes.len(),
        sha256: sha256_hex(bytes),
        hardening,
        libraries: libraries.into_iter().collect(),
        imports: imports.into_iter().collect(),
        exports: exports.into_iter().collect(),
        symbols: symbols.into_iter().collect(),
        sections,
        sensitive_markers_found: sensitive_markers_found.into_iter().collect(),
        sensitive_api_hits,
        embedded_https_urls,
        non_allowlisted_urls,
    })
}

fn classify_marker_domain(marker: &str) -> &'static str {
    match marker {
        "IORegistryEntrySearchCFProperty" => "HardwareFingerprinting",
        "SecKeyCreateRandomKey" | "CryptUnprotectData" => "KeychainAndCrypto",
        "proc_pidinfo" | "getifaddrs" => "ProcessAndNetworkRecon",
        "PCP_EKPUB" | "PCP_SRKPUB" => "TpmAttestation",
        "swift_addon.node" => "NativeSwiftBridge",
        _ => "CustomPolicyMarker",
    }
}

fn inspect_macho_hardening(macho: &goblin::mach::MachO<'_>) -> BinaryHardening {
    const MH_PIE: u32 = 0x0020_0000;
    const MH_ALLOW_STACK_EXECUTION: u32 = 0x0002_0000;

    let pie = (macho.header.flags & MH_PIE) != 0 || macho.header.filetype == goblin::mach::header::MH_DYLIB;
    let allow_stack_exec = (macho.header.flags & MH_ALLOW_STACK_EXECUTION) != 0;
    let nx = !allow_stack_exec;

    let mut has_code_sig = false;
    let mut insecure_rpaths = Vec::new();
    for lc in &macho.load_commands {
        if matches!(lc.command, CommandVariant::CodeSignature(_)) {
            has_code_sig = true;
        }
    }
    for rp in &macho.rpaths {
        if rp.starts_with("/tmp") || rp.starts_with("/var/tmp") || *rp == "." {
            insecure_rpaths.push((*rp).to_string());
        }
    }

    let mut warnings = Vec::new();
    if !nx {
        warnings.push("Mach-O enables executable stack (MH_ALLOW_STACK_EXECUTION)".to_string());
    }
    if !has_code_sig {
        warnings.push("Mach-O lacks LC_CODE_SIGNATURE load command".to_string());
    }
    if !insecure_rpaths.is_empty() {
        warnings.push(format!("Mach-O has writable/relative rpaths: {insecure_rpaths:?}"));
    }

    BinaryHardening {
        pie_or_aslr: pie,
        nx_or_dep: nx,
        relro_or_cfg: true,
        code_signed: Some(has_code_sig),
        insecure_rpaths,
        warnings,
    }
}

fn inspect_pe_hardening(pe: &goblin::pe::PE<'_>) -> BinaryHardening {
    const IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE: u16 = 0x0040;
    const IMAGE_DLLCHARACTERISTICS_NX_COMPAT: u16 = 0x0100;
    const IMAGE_DLLCHARACTERISTICS_GUARD_CF: u16 = 0x4000;

    let dll_chars = pe
        .header
        .optional_header
        .map(|o| o.windows_fields.dll_characteristics)
        .unwrap_or(0);

    let aslr = (dll_chars & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE) != 0;
    let dep = (dll_chars & IMAGE_DLLCHARACTERISTICS_NX_COMPAT) != 0;
    let cfg = (dll_chars & IMAGE_DLLCHARACTERISTICS_GUARD_CF) != 0;

    let mut warnings = Vec::new();
    if !aslr {
        warnings.push("PE lacks DYNAMIC_BASE (ASLR)".to_string());
    }
    if !dep {
        warnings.push("PE lacks NX_COMPAT (DEP)".to_string());
    }

    BinaryHardening {
        pie_or_aslr: aslr,
        nx_or_dep: dep,
        relro_or_cfg: cfg,
        code_signed: None,
        insecure_rpaths: Vec::new(),
        warnings,
    }
}

fn inspect_elf_hardening(elf: &goblin::elf::Elf<'_>) -> BinaryHardening {
    let pie = elf.header.e_type == goblin::elf::header::ET_DYN;
    let mut nx = true;
    let mut relro = false;

    for ph in &elf.program_headers {
        if ph.p_type == goblin::elf::program_header::PT_GNU_STACK && (ph.p_flags & 1) != 0 {
            nx = false;
        }
        if ph.p_type == goblin::elf::program_header::PT_GNU_RELRO {
            relro = true;
        }
    }

    let mut insecure_rpaths = Vec::new();
    for rp in elf.rpaths.iter().chain(elf.runpaths.iter()) {
        if rp.starts_with("/tmp") || rp.starts_with("/var/tmp") || *rp == "." {
            insecure_rpaths.push((*rp).to_string());
        }
    }

    let mut warnings = Vec::new();
    if !nx {
        warnings.push("ELF requests executable stack (PT_GNU_STACK PF_X)".to_string());
    }
    if !insecure_rpaths.is_empty() {
        warnings.push(format!("ELF contains insecure RPATH/RUNPATH: {insecure_rpaths:?}"));
    }

    BinaryHardening {
        pie_or_aslr: pie,
        nx_or_dep: nx,
        relro_or_cfg: relro,
        code_signed: None,
        insecure_rpaths,
        warnings,
    }
}

/// Evaluate whether a native addon's byte size grew beyond `max_growth_kb` relative to baseline.
pub fn check_addon_size_growth(
    name: &str,
    baseline_bytes: usize,
    candidate_bytes: usize,
    max_growth_kb: u64,
) -> Option<AddonGrowthFinding> {
    if candidate_bytes <= baseline_bytes {
        return None;
    }
    let delta_bytes = (candidate_bytes - baseline_bytes) as u64;
    let growth_kb = delta_bytes / 1024;
    if growth_kb > max_growth_kb {
        Some(AddonGrowthFinding {
            name: name.to_string(),
            baseline_bytes,
            candidate_bytes,
            growth_kb,
            threshold_kb: max_growth_kb,
        })
    } else {
        None
    }
}

/// Check if an `https://` URL matches any allowlisted first-party domain or URL prefix.
pub fn is_url_allowlisted(url: &str, allowlist: &[String]) -> bool {
    if allowlist.is_empty() {
        return false;
    }
    let host = extract_url_host(url);
    for allowed in allowlist {
        let allowed_norm = allowed
            .trim()
            .trim_start_matches("https://")
            .trim_end_matches('/')
            .to_ascii_lowercase();
        if allowed_norm.is_empty() {
            continue;
        }
        if let Some(ref h) = host {
            let allowed_host = allowed_norm.split('/').next().unwrap_or(&allowed_norm);
            if h == allowed_host || h.ends_with(&format!(".{allowed_host}")) {
                return true;
            }
        }
        if url
            .to_ascii_lowercase()
            .starts_with(&allowed.to_ascii_lowercase())
        {
            return true;
        }
    }
    false
}

fn collect_macho(
    macho: &goblin::mach::MachO<'_>,
    bytes: &[u8],
    libraries: &mut BTreeSet<String>,
    imports: &mut BTreeSet<String>,
    exports: &mut BTreeSet<String>,
    symbols: &mut BTreeSet<String>,
    sections: &mut Vec<SectionEntropy>,
) {
    for lib in &macho.libs {
        if !lib.is_empty() {
            libraries.insert((*lib).to_string());
        }
    }
    if let Ok(imps) = macho.imports() {
        for imp in imps {
            if !imp.name.is_empty() {
                imports.insert(imp.name.to_string());
            }
        }
    }
    if let Ok(exps) = macho.exports() {
        for exp in exps {
            if !exp.name.is_empty() {
                exports.insert(exp.name);
            }
        }
    }
    for (sym_name, _) in macho.symbols().flatten() {
        if !sym_name.is_empty() {
            symbols.insert(sym_name.to_string());
        }
    }
    for seg in &macho.segments {
        if let Ok(seg_sections) = seg.sections() {
            for (sec, _) in seg_sections {
                let sec_name = sec.name().unwrap_or("").to_string();
                let start = sec.offset as usize;
                let size = sec.size as usize;
                let entropy = slice_entropy(bytes, start, size);
                sections.push(SectionEntropy {
                    name: sec_name,
                    offset: start,
                    size,
                    shannon_entropy: entropy,
                });
            }
        }
    }
}

fn normalize_symbol(sym: &str) -> &str {
    sym.strip_prefix('_').unwrap_or(sym)
}

fn slice_entropy(bytes: &[u8], start: usize, size: usize) -> f64 {
    if size == 0 || start >= bytes.len() {
        return 0.0;
    }
    let end = start.saturating_add(size).min(bytes.len());
    shannon_entropy(&bytes[start..end])
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Build a real, spec-compliant 64-bit little-endian ELF shared object in memory containing
/// `.symtab` (`SHT_SYMTAB`), `.strtab`, `.rodata` (for embedded URLs/markers), and `.shstrtab`
/// so `goblin::Object::parse` parses its symbol/import tables and section entropies natively.
pub fn build_synthetic_elf64(import_symbols: &[&str], rodata_payload: &[u8]) -> Vec<u8> {
    let mut strtab: Vec<u8> = vec![0];
    let mut sym_name_offsets = Vec::with_capacity(import_symbols.len());
    for sym in import_symbols {
        sym_name_offsets.push(strtab.len() as u32);
        strtab.extend_from_slice(sym.as_bytes());
        strtab.push(0);
    }

    let mut symtab: Vec<u8> = vec![0u8; 24];
    for &name_off in &sym_name_offsets {
        let mut entry = [0u8; 24];
        entry[0..4].copy_from_slice(&name_off.to_le_bytes());
        entry[4] = (1 << 4) | 2;
        entry[5] = 0;
        entry[6..8].copy_from_slice(&0u16.to_le_bytes());
        symtab.extend_from_slice(&entry);
    }

    let shstrtab: Vec<u8> = b"\0.strtab\0.symtab\0.rodata\0.shstrtab\0".to_vec();
    let off_sh_strtab = 1u32;
    let off_sh_symtab = 9u32;
    let off_sh_rodata = 17u32;
    let off_sh_shstrtab = 25u32;

    let ehdr_size = 64usize;
    let strtab_off = ehdr_size;
    let symtab_off = align8(strtab_off + strtab.len());
    let rodata_off = align8(symtab_off + symtab.len());
    let shstrtab_off = align8(rodata_off + rodata_payload.len());
    let shoff = align8(shstrtab_off + shstrtab.len());

    let mut out = vec![0u8; shoff + 5 * 64];

    out[0..4].copy_from_slice(b"\x7fELF");
    out[4] = 2;
    out[5] = 1;
    out[6] = 1;
    out[16..18].copy_from_slice(&3u16.to_le_bytes());
    out[18..20].copy_from_slice(&62u16.to_le_bytes());
    out[20..24].copy_from_slice(&1u32.to_le_bytes());
    out[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
    out[52..54].copy_from_slice(&64u16.to_le_bytes());
    out[58..60].copy_from_slice(&64u16.to_le_bytes());
    out[60..62].copy_from_slice(&5u16.to_le_bytes());
    out[62..64].copy_from_slice(&4u16.to_le_bytes());

    out[strtab_off..strtab_off + strtab.len()].copy_from_slice(&strtab);
    out[symtab_off..symtab_off + symtab.len()].copy_from_slice(&symtab);
    out[rodata_off..rodata_off + rodata_payload.len()].copy_from_slice(rodata_payload);
    out[shstrtab_off..shstrtab_off + shstrtab.len()].copy_from_slice(&shstrtab);

    write_shdr(
        &mut out[shoff + 64..shoff + 128],
        off_sh_strtab,
        3,
        0,
        strtab_off as u64,
        strtab.len() as u64,
        0,
        0,
        1,
        0,
    );
    write_shdr(
        &mut out[shoff + 128..shoff + 192],
        off_sh_symtab,
        2,
        0,
        symtab_off as u64,
        symtab.len() as u64,
        1,
        1,
        8,
        24,
    );
    write_shdr(
        &mut out[shoff + 192..shoff + 256],
        off_sh_rodata,
        1,
        2,
        rodata_off as u64,
        rodata_payload.len() as u64,
        0,
        0,
        1,
        0,
    );
    write_shdr(
        &mut out[shoff + 256..shoff + 320],
        off_sh_shstrtab,
        3,
        0,
        shstrtab_off as u64,
        shstrtab.len() as u64,
        0,
        0,
        1,
        0,
    );

    out
}

/// Build a real, spec-compliant 64-bit little-endian Mach-O (`MH_MAGIC_64`) dylib binary in memory
/// with `LC_SYMTAB` and optional `LC_CODE_SIGNATURE` so `goblin::Object::parse` extracts real
/// Mach-O symbols and code-signing hardening flags natively.
pub fn build_synthetic_macho64(
    symbols: &[&str],
    extra_payload: &[u8],
    include_code_signature: bool,
) -> Vec<u8> {
    // Mach-O 64 header = 32 bytes
    // LC_SYMTAB = 24 bytes
    // Optional LC_CODE_SIGNATURE = 16 bytes
    let ncmds: u32 = if include_code_signature { 2 } else { 1 };
    let sizeofcmds: u32 = 24 + if include_code_signature { 16 } else { 0 };
    let header_and_cmds = 32 + sizeofcmds as usize;

    let mut strtab: Vec<u8> = vec![0];
    let mut name_offsets = Vec::with_capacity(symbols.len());
    for sym in symbols {
        name_offsets.push(strtab.len() as u32);
        strtab.extend_from_slice(sym.as_bytes());
        strtab.push(0);
    }

    // nlist_64 = 16 bytes each: n_strx(4), n_type(1), n_sect(1), n_desc(2), n_value(8)
    let mut nlists = Vec::with_capacity(symbols.len() * 16);
    for &strx in &name_offsets {
        let mut nl = [0u8; 16];
        nl[0..4].copy_from_slice(&strx.to_le_bytes());
        nl[4] = 0x01; // N_EXT | N_UNDF
        nlists.extend_from_slice(&nl);
    }

    let symoff = align8(header_and_cmds);
    let stroff = align8(symoff + nlists.len());
    let payload_off = align8(stroff + strtab.len());
    let sig_off = align8(payload_off + extra_payload.len());
    let sig_size = if include_code_signature { 16usize } else { 0usize };
    let total_len = sig_off + sig_size;

    let mut out = vec![0u8; total_len];

    // mach_header_64
    out[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes()); // MH_MAGIC_64
    out[4..8].copy_from_slice(&0x0100_000Cu32.to_le_bytes()); // CPU_TYPE_ARM64
    out[8..12].copy_from_slice(&0u32.to_le_bytes()); // CPU_SUBTYPE_ARM64_ALL
    out[12..16].copy_from_slice(&6u32.to_le_bytes()); // MH_DYLIB
    out[16..20].copy_from_slice(&ncmds.to_le_bytes());
    out[20..24].copy_from_slice(&sizeofcmds.to_le_bytes());
    out[24..28].copy_from_slice(&0x0020_0000u32.to_le_bytes()); // MH_PIE

    // LC_SYMTAB (cmd = 0x02, cmdsize = 24)
    let lc0 = 32;
    out[lc0..lc0 + 4].copy_from_slice(&0x02u32.to_le_bytes());
    out[lc0 + 4..lc0 + 8].copy_from_slice(&24u32.to_le_bytes());
    out[lc0 + 8..lc0 + 12].copy_from_slice(&(symoff as u32).to_le_bytes());
    out[lc0 + 12..lc0 + 16].copy_from_slice(&(symbols.len() as u32).to_le_bytes());
    out[lc0 + 16..lc0 + 20].copy_from_slice(&(stroff as u32).to_le_bytes());
    out[lc0 + 20..lc0 + 24].copy_from_slice(&(strtab.len() as u32).to_le_bytes());

    if include_code_signature {
        // LC_CODE_SIGNATURE (cmd = 0x1d, cmdsize = 16)
        let lc1 = lc0 + 24;
        out[lc1..lc1 + 4].copy_from_slice(&0x1du32.to_le_bytes());
        out[lc1 + 4..lc1 + 8].copy_from_slice(&16u32.to_le_bytes());
        out[lc1 + 8..lc1 + 12].copy_from_slice(&(sig_off as u32).to_le_bytes());
        out[lc1 + 12..lc1 + 16].copy_from_slice(&(sig_size as u32).to_le_bytes());
    }

    out[symoff..symoff + nlists.len()].copy_from_slice(&nlists);
    out[stroff..stroff + strtab.len()].copy_from_slice(&strtab);
    out[payload_off..payload_off + extra_payload.len()].copy_from_slice(extra_payload);

    out
}


/// Build a real, spec-compliant 64-bit PE32+ (`IMAGE_NT_OPTIONAL_HDR64_MAGIC`) DLL in memory
/// with configurable `DllCharacteristics` (ASLR / DEP / CFG) and a `.rdata` section containing
/// embedded strings/markers so `goblin::Object::parse` parses it natively as `BinaryFormat::Pe`.
pub fn build_synthetic_pe64(
    rdata_payload: &[u8],
    enable_aslr: bool,
    enable_dep: bool,
    enable_cfg: bool,
) -> Vec<u8> {
    let pe_offset: usize = 0x80;
    // DOS header (64 bytes) + stub padding up to 0x80
    // PE signature (4) + COFF header (20) + Optional header PE32+ (240) + 1 Section header (40) = 304 bytes
    let headers_end = pe_offset + 4 + 20 + 240 + 40;
    let raw_data_ptr: usize = 0x200; // 512-byte file alignment
    assert!(headers_end <= raw_data_ptr);
    let raw_data_size = rdata_payload.len().max(1).div_ceil(0x200) * 0x200;

    let mut out = vec![0u8; raw_data_ptr + raw_data_size];

    // DOS Header
    out[0..2].copy_from_slice(b"MZ");
    out[0x3C..0x40].copy_from_slice(&(pe_offset as u32).to_le_bytes());

    // PE   signature
    out[pe_offset..pe_offset + 4].copy_from_slice(b"PE\0\0");

    // COFF File Header (20 bytes at pe_offset + 4)
    let coff = pe_offset + 4;
    out[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes()); // IMAGE_FILE_MACHINE_AMD64
    out[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes()); // NumberOfSections = 1
    out[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes()); // SizeOfOptionalHeader
    out[coff + 18..coff + 20].copy_from_slice(&0x2022u16.to_le_bytes()); // EXECUTABLE | LARGE_ADDRESS | DLL

    // Optional Header PE32+ (240 bytes at coff + 20)
    let opt = coff + 20;
    out[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes()); // PE32+ magic
    out[opt + 24..opt + 32].copy_from_slice(&0x0000_0001_8000_0000u64.to_le_bytes()); // ImageBase
    out[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
    out[opt + 36..opt + 40].copy_from_slice(&0x0200u32.to_le_bytes()); // FileAlignment
    out[opt + 40..opt + 42].copy_from_slice(&6u16.to_le_bytes()); // MajorOperatingSystemVersion
    out[opt + 48..opt + 50].copy_from_slice(&6u16.to_le_bytes()); // MajorSubsystemVersion
    out[opt + 56..opt + 60].copy_from_slice(&0x3000u32.to_le_bytes()); // SizeOfImage
    out[opt + 60..opt + 64].copy_from_slice(&(raw_data_ptr as u32).to_le_bytes()); // SizeOfHeaders
    out[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes()); // Subsystem = WINDOWS_CUI

    let mut dll_chars: u16 = 0;
    if enable_aslr {
        dll_chars |= 0x0040;
    }
    if enable_dep {
        dll_chars |= 0x0100;
    }
    if enable_cfg {
        dll_chars |= 0x4000;
    }
    out[opt + 70..opt + 72].copy_from_slice(&dll_chars.to_le_bytes());
    out[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes

    // Section Header 0: .rdata (40 bytes at opt + 240)
    let sh = opt + 240;
    out[sh..sh + 6].copy_from_slice(b".rdata");
    out[sh + 8..sh + 12].copy_from_slice(&(rdata_payload.len() as u32).to_le_bytes()); // VirtualSize
    out[sh + 12..sh + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // VirtualAddress
    out[sh + 16..sh + 20].copy_from_slice(&(raw_data_size as u32).to_le_bytes()); // SizeOfRawData
    out[sh + 20..sh + 24].copy_from_slice(&(raw_data_ptr as u32).to_le_bytes()); // PointerToRawData
    out[sh + 36..sh + 40].copy_from_slice(&0x4000_0040u32.to_le_bytes()); // CNT_INITIALIZED_DATA | MEM_READ

    out[raw_data_ptr..raw_data_ptr + rdata_payload.len()].copy_from_slice(rdata_payload);
    out
}

fn align8(n: usize) -> usize {
    (n + 7) & !7
}

#[allow(clippy::too_many_arguments)]
fn write_shdr(
    buf: &mut [u8],
    sh_name: u32,
    sh_type: u32,
    sh_flags: u64,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_info: u32,
    sh_addralign: u64,
    sh_entsize: u64,
) {
    buf[0..4].copy_from_slice(&sh_name.to_le_bytes());
    buf[4..8].copy_from_slice(&sh_type.to_le_bytes());
    buf[8..16].copy_from_slice(&sh_flags.to_le_bytes());
    buf[24..32].copy_from_slice(&sh_offset.to_le_bytes());
    buf[32..40].copy_from_slice(&sh_size.to_le_bytes());
    buf[40..44].copy_from_slice(&sh_link.to_le_bytes());
    buf[44..48].copy_from_slice(&sh_info.to_le_bytes());
    buf[48..56].copy_from_slice(&sh_addralign.to_le_bytes());
    buf[56..64].copy_from_slice(&sh_entsize.to_le_bytes());
}
