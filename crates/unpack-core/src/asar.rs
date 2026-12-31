use crate::{extract_https_urls, sha256_hex, shannon_entropy};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use thiserror::Error;

/// Default Shannon entropy threshold (bits/byte) for flagging opaque blobs.
pub const HIGH_ENTROPY_THRESHOLD: f64 = 7.5;
/// Maximum permitted ASAR JSON header size (64 MiB) to prevent memory exhaustion DoS.
pub const MAX_ASAR_HEADER_BYTES: usize = 64 * 1024 * 1024;
/// Maximum directory nesting depth inside an ASAR virtual filesystem tree.
pub const MAX_ASAR_DEPTH: usize = 64;

#[derive(Debug, Error)]
pub enum AsarError {
    #[error("I/O error reading ASAR archive: {0}")]
    Io(#[from] std::io::Error),
    #[error("ASAR archive too small ({0} bytes; minimum 16-byte Chromium Pickle header required)")]
    TruncatedHeader(usize),
    #[error("invalid Chromium Pickle outer size: expected 4, got {0}")]
    InvalidPickleSize(u32),
    #[error("ASAR header bounds invalid: json_end={json_end}, base_data_offset={base_data_offset}, archive_len={archive_len}")]
    InvalidHeaderBounds {
        json_end: usize,
        base_data_offset: usize,
        archive_len: usize,
    },
    #[error("ASAR header JSON is not valid UTF-8: {0}")]
    InvalidUtf8(#[from] std::str::Utf8Error),
    #[error("ASAR header JSON parse error: {0}")]
    InvalidJson(#[from] serde_json::Error),
    #[error("ASAR header root missing \"files\" object")]
    MissingFilesRoot,
    #[error("ASAR entry \"{path}\" has invalid or missing offset/size")]
    InvalidEntryMetadata { path: String },
    #[error("ASAR header size {0} exceeds maximum permitted limit ({MAX_ASAR_HEADER_BYTES} bytes)")]
    HeaderTooLarge(usize),
    #[error("ASAR tree depth exceeds maximum permitted depth ({MAX_ASAR_DEPTH}) at \"{path}\"")]
    MaxDepthExceeded { path: String },
    #[error("ASAR entry \"{path}\" contains unsafe path traversal or invalid characters")]
    UnsafeEntryPath { path: String },
    #[error("ASAR entry \"{path}\" out of bounds: base={base} + offset={offset} + size={size} > archive_len={archive_len}")]
    EntryOutOfBounds {
        path: String,
        base: usize,
        offset: usize,
        size: usize,
        archive_len: usize,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AsarHeader {
    pub pickle_size_1: u32,
    pub header_size: u32,
    pub header_object_size: u32,
    pub json_string_len: u32,
    pub base_data_offset: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IntegrityMismatch {
    pub path: String,
    pub expected_sha256: String,
    pub actual_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BehavioralIndicator {
    pub path: String,
    pub category: String,
    pub marker: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AsarEntry {
    pub path: String,
    pub size: usize,
    pub offset: Option<usize>,
    pub unpacked: bool,
    pub executable: bool,
    pub sha256: Option<String>,
    pub declared_integrity_sha256: Option<String>,
    pub integrity_verified: Option<bool>,
    pub shannon_entropy: f64,
    pub high_entropy_blob: bool,
    pub wasm_loaders: Vec<String>,
    pub feature_gates: Vec<String>,
    pub behavioral_indicators: Vec<BehavioralIndicator>,
    pub embedded_https_urls: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AsarReport {
    pub archive_name: String,
    pub archive_size: usize,
    pub archive_sha256: String,
    pub detected_package_version: Option<String>,
    pub header: AsarHeader,
    pub total_files: usize,
    pub unpacked_files: usize,
    pub entries: Vec<AsarEntry>,
    pub high_entropy_blobs: Vec<HighEntropyBlob>,
    pub wasm_loaders: Vec<WasmLoaderFinding>,
    pub feature_gates: Vec<FeatureGateFinding>,
    pub behavioral_indicators: Vec<BehavioralIndicator>,
    pub integrity_mismatches: Vec<IntegrityMismatch>,
    pub embedded_https_urls: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HighEntropyBlob {
    pub path: String,
    pub size: usize,
    pub shannon_entropy: f64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WasmLoaderFinding {
    pub path: String,
    pub marker: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FeatureGateFinding {
    pub path: String,
    pub identifier: String,
}

struct RawEntryMeta {
    path: String,
    size: usize,
    offset: Option<usize>,
    unpacked: bool,
    executable: bool,
    declared_sha256: Option<String>,
}

/// Read-only inspection of an ASAR file on disk without extracting or mutating any files.
pub fn inspect_asar_file(path: &Path) -> Result<AsarReport, AsarError> {
    let bytes = fs::read(path)?;
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("app.asar")
        .to_string();
    parse_asar_bytes(&name, &bytes)
}

/// Parse an ASAR archive strictly in memory from its raw bytes using the exact Chromium Pickle layout,
/// verifying embedded SHA-256 integrity hashes, computing exact Shannon entropy, and scanning
/// entries in parallel across available CPU cores.
pub fn parse_asar_bytes(archive_name: &str, bytes: &[u8]) -> Result<AsarReport, AsarError> {
    if bytes.len() < 16 {
        return Err(AsarError::TruncatedHeader(bytes.len()));
    }

    let pickle_size_1 = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if pickle_size_1 != 4 {
        return Err(AsarError::InvalidPickleSize(pickle_size_1));
    }
    let header_size = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let header_object_size = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    let json_string_len = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);

    let base_data_offset =
        8usize
            .checked_add(header_size as usize)
            .ok_or(AsarError::InvalidHeaderBounds {
                json_end: 16,
                base_data_offset: usize::MAX,
                archive_len: bytes.len(),
            })?;
    let json_end =
        16usize
            .checked_add(json_string_len as usize)
            .ok_or(AsarError::InvalidHeaderBounds {
                json_end: usize::MAX,
                base_data_offset,
                archive_len: bytes.len(),
            })?;

    if (header_size as usize) > MAX_ASAR_HEADER_BYTES {
        return Err(AsarError::HeaderTooLarge(header_size as usize));
    }
    if json_end > base_data_offset || base_data_offset > bytes.len() {
        return Err(AsarError::InvalidHeaderBounds {
            json_end,
            base_data_offset,
            archive_len: bytes.len(),
        });
    }

    let header = AsarHeader {
        pickle_size_1,
        header_size,
        header_object_size,
        json_string_len,
        base_data_offset,
    };

    let json_str = std::str::from_utf8(&bytes[16..json_end])?;
    let root: Value = serde_json::from_str(json_str)?;
    let files_obj = root
        .get("files")
        .and_then(|v| v.as_object())
        .ok_or(AsarError::MissingFilesRoot)?;

    // Collect metadata & validate bounds first (deterministic sorted traversal).
    let mut metas = Vec::new();
    collect_metadata("", 0, files_obj, bytes.len(), base_data_offset, &mut metas)?;

    // Parallel analysis using zero-dependency std::thread::scope for large archives.
    let worker_count = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(8);

    let entries: Vec<AsarEntry> = if metas.len() >= 32 && worker_count > 1 {
        let chunk_size = metas.len().div_ceil(worker_count);
        std::thread::scope(|scope| {
            let handles: Vec<_> = metas
                .chunks(chunk_size)
                .map(|chunk| {
                    scope.spawn(move || {
                        chunk
                            .iter()
                            .map(|m| analyze_entry(m, bytes, base_data_offset))
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            let mut merged = Vec::with_capacity(metas.len());
            for h in handles {
                if let Ok(mut part) = h.join() {
                    merged.append(&mut part);
                }
            }
            merged
        })
    } else {
        metas
            .iter()
            .map(|m| analyze_entry(m, bytes, base_data_offset))
            .collect()
    };

    let mut detected_package_version = None;
    let mut high_entropy_blobs = Vec::new();
    let mut wasm_loaders = Vec::new();
    let mut feature_gates = Vec::new();
    let mut behavioral_indicators = Vec::new();
    let mut integrity_mismatches = Vec::new();
    let mut all_urls = BTreeSet::new();

    for entry in &entries {
        if detected_package_version.is_none() && entry.path == "package.json" {
            if let Some(off) = entry.offset {
                let slice = &bytes[base_data_offset + off..base_data_offset + off + entry.size];
                if let Ok(val) = serde_json::from_slice::<Value>(slice) {
                    if let Some(ver) = val.get("version").and_then(|v| v.as_str()) {
                        detected_package_version = Some(ver.to_string());
                    }
                }
            }
        }
        if entry.high_entropy_blob {
            if let Some(ref digest) = entry.sha256 {
                high_entropy_blobs.push(HighEntropyBlob {
                    path: entry.path.clone(),
                    size: entry.size,
                    shannon_entropy: entry.shannon_entropy,
                    sha256: digest.clone(),
                });
            }
        }
        if entry.integrity_verified == Some(false) {
            if let (Some(expected), Some(actual)) = (&entry.declared_integrity_sha256, &entry.sha256)
            {
                integrity_mismatches.push(IntegrityMismatch {
                    path: entry.path.clone(),
                    expected_sha256: expected.clone(),
                    actual_sha256: actual.clone(),
                });
            }
        }
        for marker in &entry.wasm_loaders {
            wasm_loaders.push(WasmLoaderFinding {
                path: entry.path.clone(),
                marker: marker.clone(),
            });
        }
        for id in &entry.feature_gates {
            feature_gates.push(FeatureGateFinding {
                path: entry.path.clone(),
                identifier: id.clone(),
            });
        }
        behavioral_indicators.extend(entry.behavioral_indicators.clone());
        for url in &entry.embedded_https_urls {
            all_urls.insert(url.clone());
        }
    }

    let unpacked_files = entries.iter().filter(|e| e.unpacked).count();
    let total_files = entries.len();

    Ok(AsarReport {
        archive_name: archive_name.to_string(),
        archive_size: bytes.len(),
        archive_sha256: sha256_hex(bytes),
        detected_package_version,
        header,
        total_files,
        unpacked_files,
        entries,
        high_entropy_blobs,
        wasm_loaders,
        feature_gates,
        behavioral_indicators,
        integrity_mismatches,
        embedded_https_urls: all_urls.into_iter().collect(),
    })
}

fn collect_metadata(
    prefix: &str,
    depth: usize,
    files: &Map<String, Value>,
    archive_len: usize,
    base_data_offset: usize,
    out: &mut Vec<RawEntryMeta>,
) -> Result<(), AsarError> {
    if depth > MAX_ASAR_DEPTH {
        return Err(AsarError::MaxDepthExceeded {
            path: prefix.to_string(),
        });
    }
    let mut keys: Vec<&String> = files.keys().collect();
    keys.sort();

    for name in keys {
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.contains('/')
            || name.contains('\\')
            || name.contains('\0')
        {
            return Err(AsarError::UnsafeEntryPath {
                path: if prefix.is_empty() {
                    name.clone()
                } else {
                    format!("{prefix}/{name}")
                },
            });
        }
        let node = &files[name];
        let full_path = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };

        if let Some(child_files) = node.get("files").and_then(|v| v.as_object()) {
            collect_metadata(
                &full_path,
                depth + 1,
                child_files,
                archive_len,
                base_data_offset,
                out,
            )?;
            continue;
        }

        let size = node
            .get("size")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| AsarError::InvalidEntryMetadata {
                path: full_path.clone(),
            })? as usize;
        let unpacked = node
            .get("unpacked")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let executable = node
            .get("executable")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let declared_sha256 = node.get("integrity").and_then(|integ| {
            let algo = integ.get("algorithm")?.as_str()?;
            if algo.eq_ignore_ascii_case("SHA256") {
                integ
                    .get("hash")?
                    .as_str()
                    .map(|s| s.to_ascii_lowercase())
            } else {
                None
            }
        });

        if unpacked {
            out.push(RawEntryMeta {
                path: full_path,
                size,
                offset: None,
                unpacked: true,
                executable,
                declared_sha256,
            });
            continue;
        }

        let offset = parse_offset(node.get("offset")).ok_or_else(|| {
            AsarError::InvalidEntryMetadata {
                path: full_path.clone(),
            }
        })?;

        let start = base_data_offset.checked_add(offset).ok_or_else(|| {
            AsarError::EntryOutOfBounds {
                path: full_path.clone(),
                base: base_data_offset,
                offset,
                size,
                archive_len,
            }
        })?;
        let end = start.checked_add(size).ok_or_else(|| {
            AsarError::EntryOutOfBounds {
                path: full_path.clone(),
                base: base_data_offset,
                offset,
                size,
                archive_len,
            }
        })?;
        if end > archive_len {
            return Err(AsarError::EntryOutOfBounds {
                path: full_path.clone(),
                base: base_data_offset,
                offset,
                size,
                archive_len,
            });
        }

        out.push(RawEntryMeta {
            path: full_path,
            size,
            offset: Some(offset),
            unpacked: false,
            executable,
            declared_sha256,
        });
    }

    Ok(())
}

fn analyze_entry(meta: &RawEntryMeta, archive: &[u8], base_data_offset: usize) -> AsarEntry {
    if meta.unpacked {
        return AsarEntry {
            path: meta.path.clone(),
            size: meta.size,
            offset: None,
            unpacked: true,
            executable: meta.executable,
            sha256: None,
            declared_integrity_sha256: meta.declared_sha256.clone(),
            integrity_verified: None,
            shannon_entropy: 0.0,
            high_entropy_blob: false,
            wasm_loaders: Vec::new(),
            feature_gates: Vec::new(),
            behavioral_indicators: Vec::new(),
            embedded_https_urls: Vec::new(),
        };
    }

    let offset = meta.offset.unwrap_or(0);
    let start = base_data_offset + offset;
    let slice = &archive[start..start + meta.size];
    let digest = sha256_hex(slice);
    let entropy = shannon_entropy(slice);
    let is_high_entropy = meta.size > 0 && entropy > HIGH_ENTROPY_THRESHOLD;
    let integrity_verified = meta.declared_sha256.as_ref().map(|decl| decl == &digest);

    let mut entry_wasm = Vec::new();
    let mut entry_gates = Vec::new();
    let mut entry_indicators = Vec::new();
    let mut entry_urls = Vec::new();

    if is_scannable_text_entry(&meta.path, slice) {
        if let Ok(text) = std::str::from_utf8(slice) {
            entry_wasm = scan_wasm_loaders(text);
            entry_gates = scan_feature_gates(text);
            entry_indicators = scan_behavioral_indicators(&meta.path, text);
        }
        entry_urls = extract_https_urls(slice);
    }

    AsarEntry {
        path: meta.path.clone(),
        size: meta.size,
        offset: Some(offset),
        unpacked: false,
        executable: meta.executable,
        sha256: Some(digest),
        declared_integrity_sha256: meta.declared_sha256.clone(),
        integrity_verified,
        shannon_entropy: entropy,
        high_entropy_blob: is_high_entropy,
        wasm_loaders: entry_wasm,
        feature_gates: entry_gates,
        behavioral_indicators: entry_indicators,
        embedded_https_urls: entry_urls,
    }
}

fn parse_offset(val: Option<&Value>) -> Option<usize> {
    match val? {
        Value::String(s) => s.parse::<usize>().ok(),
        Value::Number(n) => n.as_u64().map(|v| v as usize),
        _ => None,
    }
}

fn is_scannable_text_entry(path: &str, data: &[u8]) -> bool {
    let lower = path.to_ascii_lowercase();
    let ext_match = lower.ends_with(".js")
        || lower.ends_with(".mjs")
        || lower.ends_with(".cjs")
        || lower.ends_with(".ts")
        || lower.ends_with(".jsx")
        || lower.ends_with(".tsx")
        || lower.ends_with(".json")
        || lower.ends_with(".html")
        || lower.ends_with(".map");
    ext_match || (!data.is_empty() && data.len() <= 2 * 1024 * 1024 && !data.contains(&0))
}

fn scan_wasm_loaders(text: &str) -> Vec<String> {
    const MARKERS: &[&str] = &[
        "WebAssembly.instantiateStreaming",
        "WebAssembly.instantiate",
        "WebAssembly.compileStreaming",
        "WebAssembly.compile",
    ];
    let mut found = BTreeSet::new();
    for &marker in MARKERS {
        if text.contains(marker) {
            found.insert(marker.to_string());
        }
    }
    found.into_iter().collect()
}

fn scan_behavioral_indicators(path: &str, text: &str) -> Vec<BehavioralIndicator> {
    const RULES: &[(&str, &str)] = &[
        ("native_addon_loader", "process.dlopen("),
        ("shell_execution", "child_process"),
        ("shell_execution", "execSync("),
        ("shell_execution", "osascript"),
        ("credential_access", "safeStorage.decryptString"),
        ("credential_access", "find-generic-password"),
        ("credential_access", ".aws/credentials"),
        ("dynamic_code_eval", "new Function("),
    ];

    let mut out = Vec::new();
    for &(category, marker) in RULES {
        if text.contains(marker) {
            out.push(BehavioralIndicator {
                path: path.to_string(),
                category: category.to_string(),
                marker: marker.to_string(),
            });
        }
    }
    out
}

fn scan_feature_gates(text: &str) -> Vec<String> {
    const CALL_PREFIXES: &[&str] = &[
        "checkGate(",
        "useGate(",
        "getFeatureGate(",
        "getDynamicConfig(",
        "getExperiment(",
        "isFeatureEnabled(",
        "evaluateGate(",
    ];
    const LITERAL_MARKERS: &[&str] = &[
        "umber-finch",
        "umber_finch",
        "statsig.anthropic.com",
        "featuregates.org",
        "client-sdk-key",
        "launchdarkly",
        "growthbook",
    ];

    let mut found = BTreeSet::new();

    for &prefix in CALL_PREFIXES {
        let mut search_start = 0usize;
        while let Some(rel) = text[search_start..].find(prefix) {
            let arg_start = search_start + rel + prefix.len();
            let rest = text[arg_start..].trim_start();
            if let Some(quote) = rest.chars().next().filter(|&c| c == '"' || c == '\'' || c == '`') {
                let inner = &rest[quote.len_utf8()..];
                if let Some(end_q) = inner.find(quote) {
                    let gate_id = &inner[..end_q];
                    if !gate_id.is_empty() && gate_id.len() <= 128 {
                        found.insert(gate_id.to_string());
                    }
                }
            }
            search_start = arg_start;
        }
    }

    let lower = text.to_ascii_lowercase();
    for &marker in LITERAL_MARKERS {
        if lower.contains(marker) {
            found.insert(marker.to_string());
        }
    }

    found.into_iter().collect()
}

/// Deterministically construct a valid Chromium Pickle ASAR archive in memory with SHA-256
/// integrity metadata on every entry (matching Electron's real ASAR v2 format).
pub fn build_asar_archive(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut root_files = Map::new();
    let mut data_buf = Vec::new();

    for &(raw_path, content) in entries {
        let offset = data_buf.len();
        data_buf.extend_from_slice(content);
        let digest = sha256_hex(content);
        let parts: Vec<&str> = raw_path
            .trim_start_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();
        insert_file_node(&mut root_files, &parts, offset, content.len(), &digest);
    }

    let header_json = serde_json::to_string(&serde_json::json!({ "files": root_files }))
        .expect("serializing ASAR header JSON cannot fail");
    let json_bytes = header_json.as_bytes();
    let json_len = json_bytes.len() as u32;

    // Chromium Pickle 4-byte alignment padding for string payload.
    let padded_json_len = (json_bytes.len() + 3) & !3;
    let header_object_size = (4 + padded_json_len) as u32;
    let header_size = header_object_size + 4;

    let mut out = Vec::with_capacity(8 + header_size as usize + data_buf.len());
    out.extend_from_slice(&4u32.to_le_bytes());
    out.extend_from_slice(&header_size.to_le_bytes());
    out.extend_from_slice(&header_object_size.to_le_bytes());
    out.extend_from_slice(&json_len.to_le_bytes());
    out.extend_from_slice(json_bytes);
    out.resize(16 + padded_json_len, 0u8);
    out.extend_from_slice(&data_buf);
    out
}

fn insert_file_node(
    current: &mut Map<String, Value>,
    parts: &[&str],
    offset: usize,
    size: usize,
    sha256: &str,
) {
    if parts.is_empty() {
        return;
    }
    if parts.len() == 1 {
        current.insert(
            parts[0].to_string(),
            serde_json::json!({
                "size": size,
                "offset": offset.to_string(),
                "integrity": {
                    "algorithm": "SHA256",
                    "hash": sha256,
                    "blockSize": 4_194_304,
                    "blocks": [sha256]
                }
            }),
        );
        return;
    }

    let dir_name = parts[0].to_string();
    let dir_entry = current
        .entry(dir_name)
        .or_insert_with(|| serde_json::json!({ "files": {} }));
    if let Some(child_map) = dir_entry.get_mut("files").and_then(|v| v.as_object_mut()) {
        insert_file_node(child_map, &parts[1..], offset, size, sha256);
    }
}
