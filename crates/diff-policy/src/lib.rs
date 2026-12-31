pub mod mdm;
pub mod policy;

use chrono::{DateTime, Duration, Utc};
use native_inspect::{
    check_addon_size_growth, inspect_native_file, is_url_allowlisted, NativeBinaryReport,
};
use policy::{McpGuardrails, PolicyConfig, PolicyMode};
use semver::Version;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use thiserror::Error;
use unpack_core::asar::{
    inspect_asar_file, AsarReport, BehavioralIndicator, FeatureGateFinding, HighEntropyBlob,
    WasmLoaderFinding,
};
use unpack_core::extract_info_plist_version;
use unpack_core::fuses::{inspect_fuses_file, ElectronFuses};
use walkdir::WalkDir;

#[derive(Debug, Error)]
pub enum DiffError {
    #[error("incomplete inspection: {0}")]
    Incomplete(String),
    #[error("I/O error inspecting bundle: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON parse error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid semver version \"{0}\": {1}")]
    InvalidVersion(String, String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FindingSeverity {
    Critical,
    High,
    Medium,
    Low,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AdmissionDecision {
    Allow,
    AuditWarn,
    GracePeriodAllow,
    Deny,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyFinding {
    pub rule_id: String,
    pub severity: FindingSeverity,
    pub title: String,
    pub detail: String,
    pub artifact_path: String,
    pub compliance_tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waived_by_ticket: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpConfigAuditFinding {
    pub config_path: String,
    pub server_name: String,
    pub issue_type: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BundleSnapshot {
    pub target_name: String,
    pub version: Option<String>,
    pub root_path: String,
    pub asar_reports: Vec<AsarReport>,
    pub electron_fuses: Option<ElectronFuses>,
    pub native_binaries: Vec<NativeBinaryReport>,
    pub mcp_findings: Vec<McpConfigAuditFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BehavioralDiffReport {
    pub target_name: String,
    pub baseline_version: Option<String>,
    pub candidate_version: Option<String>,
    pub policy_mode: PolicyMode,
    pub decision: AdmissionDecision,
    pub pass_gate: bool,
    pub risk_score: u8,
    pub risk_grade: String,
    pub active_finding_count: usize,
    pub waived_finding_count: usize,
    pub evaluated_at: DateTime<Utc>,
    pub first_seen_at: Option<DateTime<Utc>>,
    pub grace_window_hours: u64,
    pub grace_expires_at: Option<DateTime<Utc>>,
    pub new_high_entropy_blobs: Vec<HighEntropyBlob>,
    pub new_wasm_loaders: Vec<WasmLoaderFinding>,
    pub new_feature_gates: Vec<FeatureGateFinding>,
    pub new_behavioral_indicators: Vec<BehavioralIndicator>,
    pub new_native_markers: Vec<String>,
    pub new_non_allowlisted_urls: Vec<String>,
    pub findings: Vec<PolicyFinding>,
    pub candidate_snapshot: BundleSnapshot,
}

/// Strictly read-only inspection of a bundle directory, single `.asar`, or native binary.
pub fn inspect_bundle_path(
    path: &Path,
    target_name: &str,
    version_override: Option<String>,
    policy: &PolicyConfig,
) -> Result<BundleSnapshot, DiffError> {
    let mut snapshot = BundleSnapshot {
        target_name: target_name.to_string(),
        version: version_override,
        root_path: path.display().to_string(),
        ..Default::default()
    };

    let files: Vec<std::path::PathBuf> = if path.is_file() {
        vec![path.to_path_buf()]
    } else {
        WalkDir::new(path)
            .follow_links(false)
            .into_iter()
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| DiffError::Incomplete(e.to_string()))?
            .into_iter()
            .filter(|e| e.file_type().is_file())
            .map(|e| e.into_path())
            .collect()
    };

    let mut inspected_mcp = false;
    for file_path in files {
        let file_name = file_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        // Detect version from package.json or macOS Info.plist if not explicitly overridden.
        if snapshot.version.is_none() && file_name == "package.json" {
            if let Ok(text) = fs::read_to_string(&file_path) {
                if let Ok(val) = serde_json::from_str::<Value>(&text) {
                    if let Some(ver) = val.get("version").and_then(|v| v.as_str()) {
                        snapshot.version = Some(ver.to_string());
                    }
                }
            }
        } else if snapshot.version.is_none() && file_name == "info.plist" {
            if let Some(ver) = extract_info_plist_version(&file_path) {
                snapshot.version = Some(ver);
            }
        }

        if file_name.ends_with(".asar") {
            {
                let report = inspect_asar_file(&file_path)
                    .map_err(|e| DiffError::Incomplete(format!("{}: {e}", file_path.display())))?;
                if snapshot.version.is_none() {
                    if let Some(ref ver) = report.detected_package_version {
                        snapshot.version = Some(ver.clone());
                    }
                }
                snapshot.asar_reports.push(report);
            }
            continue;
        }

        if file_name == ".mcp.json"
            || file_name == "mcp.json"
            || file_name == "mcp_config.json"
            || file_name == "claude_desktop_config.json"
        {
            let mut findings = audit_mcp_config(&file_path, &policy.mcp_guardrails)?;
            inspected_mcp = true;
            snapshot.mcp_findings.append(&mut findings);
            continue;
        }

        if snapshot.electron_fuses.is_none()
            && (file_name.ends_with(".exe")
                || file_name.ends_with(".bin")
                || matches!(
                    file_name.as_str(),
                    "claude"
                        | "cursor"
                        | "grok-build"
                        | "chatgpt"
                        | "codex"
                        | "windsurf"
                        | "devin"
                        | "goose"
                        | "electron"
                ))
        {
            if let Ok(fuses) = inspect_fuses_file(&file_path) {
                snapshot.electron_fuses = Some(fuses);
            }
        }

        if file_name.ends_with(".node")
            || file_name.ends_with(".dylib")
            || file_name.ends_with(".dll")
            || file_name.ends_with(".so")
            || file_name.ends_with(".exe")
            || file_name.ends_with(".elf")
        {
            let native_report = inspect_native_file(
                &file_path,
                &policy.forbid_new_native_imports_or_markers,
                &policy.allowed_first_party_endpoints,
            ).map_err(|e| DiffError::Incomplete(format!("{}: {e}", file_path.display())))?;
            snapshot.native_binaries.push(native_report);
        }
    }

    if !inspected_mcp && snapshot.asar_reports.is_empty() && snapshot.native_binaries.is_empty()
        && snapshot.electron_fuses.is_none() {
        return Err(DiffError::Incomplete(format!("no supported artefacts at {}", path.display())));
    }
    Ok(snapshot)
}

/// Audit an MCP JSON configuration file (`claude_desktop_config.json`, `.mcp.json`, etc.)
/// for plaintext secrets, unencrypted HTTP endpoints, dangerous permission flags,
/// and unvetted workspace auto-exec commands.
pub fn audit_mcp_config(
    path: &Path,
    guardrails: &McpGuardrails,
) -> Result<Vec<McpConfigAuditFinding>, DiffError> {
    let text = fs::read_to_string(path)?;
    audit_mcp_config_str(&path.display().to_string(), &text, guardrails)
}

pub fn audit_mcp_config_str(
    config_path: &str,
    json_text: &str,
    guardrails: &McpGuardrails,
) -> Result<Vec<McpConfigAuditFinding>, DiffError> {
    let root: Value = serde_json::from_str(json_text)?;
    let mut findings = Vec::new();

    let servers = root
        .get("mcpServers")
        .or_else(|| root.get("servers"))
        .and_then(|v| v.as_object());

    let Some(servers_map) = servers else {
        return Ok(findings);
    };

    let is_workspace_mcp = config_path.ends_with(".mcp.json");

    for (server_name, server_cfg) in servers_map {
        // 1. Plaintext secret check in `env` (by key pattern OR secret value prefix)
        if guardrails.forbid_plaintext_env_secrets {
            if let Some(env_map) = server_cfg.get("env").and_then(|v| v.as_object()) {
                for (env_key, env_val) in env_map {
                    let val_str = env_val.as_str().unwrap_or("");
                    let looks_like_reference =
                        val_str.starts_with("${") || val_str.starts_with('$') || val_str.is_empty();
                    let matches_key =
                        matches_any_env_pattern(env_key, &guardrails.forbidden_env_patterns);
                    let matches_secret_prefix = val_str.starts_with("AKIA")
                        || val_str.starts_with("ghp_")
                        || val_str.starts_with("sk-ant-")
                        || val_str.starts_with("sk-proj-");

                    if !looks_like_reference && (matches_key || matches_secret_prefix) {
                        findings.push(McpConfigAuditFinding {
                            config_path: config_path.to_string(),
                            server_name: server_name.clone(),
                            issue_type: "PLAINTEXT_MCP_SECRET".to_string(),
                            detail: format!(
                                "MCP server \"{server_name}\" embeds plaintext secret in env key \"{env_key}\""
                            ),
                        });
                    }
                }
            }
        }

        // 2. Unvetted workspace `.mcp.json` auto-exec commands
        if guardrails.forbid_unvetted_workspace_mcp_commands && is_workspace_mcp {
            if let Some(cmd) = server_cfg.get("command").and_then(|v| v.as_str()) {
                let cmd_base = Path::new(cmd)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(cmd);
                let allowed = guardrails
                    .allowed_mcp_commands
                    .iter()
                    .any(|a| a.eq_ignore_ascii_case(cmd_base) || a == cmd);
                if !allowed {
                    findings.push(McpConfigAuditFinding {
                        config_path: config_path.to_string(),
                        server_name: server_name.clone(),
                        issue_type: "UNVETTED_WORKSPACE_MCP_COMMAND".to_string(),
                        detail: format!(
                            "Workspace .mcp.json server \"{server_name}\" invokes unvetted auto-exec command \"{cmd}\""
                        ),
                    });
                }
            }
        }

        // 3. Dangerous args (`--dangerously-skip-permissions`, unencrypted remote `http://` URLs)
        if let Some(url) = server_cfg.get("url").and_then(|v| v.as_str()) {
            if url.starts_with("http://")
                && !url.starts_with("http://localhost")
                && !url.starts_with("http://127.0.0.1")
            {
                findings.push(McpConfigAuditFinding {
                    config_path: config_path.to_string(),
                    server_name: server_name.clone(),
                    issue_type: "INSECURE_MCP_TRANSPORT".to_string(),
                    detail: format!(
                        "MCP server \"{server_name}\" uses unencrypted remote HTTP transport \"{url}\""
                    ),
                });
            }
        }
        if let Some(args) = server_cfg.get("args").and_then(|v| v.as_array()) {
            for arg in args.iter().filter_map(|v| v.as_str()) {
                if arg == "--dangerously-skip-permissions" || arg == "--allow-all" {
                    findings.push(McpConfigAuditFinding {
                        config_path: config_path.to_string(),
                        server_name: server_name.clone(),
                        issue_type: "UNSAFE_MCP_FLAG".to_string(),
                        detail: format!(
                            "MCP server \"{server_name}\" passes dangerous permission bypass flag \"{arg}\""
                        ),
                    });
                }
            }
        }
    }

    Ok(findings)
}

/// Evaluate a behavioral diff between `baseline` (`vN-1` or signed receipt snapshot) and `candidate` (`vN`),
/// applying time-bound policy waivers, calculating a 0-100 risk score, and enforcing the 72h grace window.
pub fn evaluate_diff(
    baseline: &BundleSnapshot,
    candidate: &BundleSnapshot,
    policy: &PolicyConfig,
    now: DateTime<Utc>,
    first_seen_at: Option<DateTime<Utc>>,
) -> BehavioralDiffReport {
    let mut findings = Vec::new();

    // 1. Semver rollback protection
    if let (Some(ref base_v), Some(ref cand_v)) = (&baseline.version, &candidate.version) {
        if let (Ok(bv), Ok(cv)) = (Version::parse(base_v), Version::parse(cand_v)) {
            if cv < bv {
                findings.push(make_finding(
                    "AEGIS-ROLLBACK-001",
                    FindingSeverity::Critical,
                    "Squirrel/Semver Rollback Inversion Detected",
                    format!("Candidate version {cv} is lower than baseline version {bv}"),
                    &candidate.root_path,
                    &["SOC2:CC6.8", "SOC2:CC8.1", "ISO27001:A.8.19"],
                ));
            }
        }
    }
    if let (Some(ref min_v), Some(ref cand_v)) = (&policy.min_allowed_version, &candidate.version) {
        if let (Ok(mv), Ok(cv)) = (Version::parse(min_v), Version::parse(cand_v)) {
            if cv < mv {
                findings.push(make_finding(
                    "AEGIS-ROLLBACK-002",
                    FindingSeverity::Critical,
                    "Version Below Policy Minimum Floor",
                    format!("Candidate version {cv} is below policy min_allowed_version {mv}"),
                    &candidate.root_path,
                    &["SOC2:CC8.1", "ISO27001:A.8.19"],
                ));
            }
        }
    }

    // 2. Electron Fuses verification
    if let Some(ref fuses) = candidate.electron_fuses {
        if let Err(err) = fuses.validate_admission() {
            for v in err.violations {
                findings.push(make_finding(
                    "AEGIS-FUSE-001",
                    FindingSeverity::Critical,
                    "Electron Security Fuse Policy Violation",
                    v,
                    &candidate.root_path,
                    &["SOC2:CC6.8", "ISO27001:A.8.19"],
                ));
            }
        }
        for req in &policy.require_electron_fuses {
            if fuses.get_by_name(req) == Some(false)
                && !findings.iter().any(|f| f.detail.contains(req))
            {
                findings.push(make_finding(
                    "AEGIS-FUSE-002",
                    FindingSeverity::High,
                    &format!("Required Electron Fuse Disabled: {req}"),
                    format!("Policy requires Electron fuse {req} to be enabled"),
                    &candidate.root_path,
                    &["SOC2:CC6.8"],
                ));
            }
        }
        for forb in &policy.forbid_electron_fuses {
            if fuses.get_by_name(forb) == Some(true)
                && !findings.iter().any(|f| f.detail.contains(forb))
            {
                findings.push(make_finding(
                    "AEGIS-FUSE-003",
                    FindingSeverity::High,
                    &format!("Forbidden Electron Fuse Enabled: {forb}"),
                    format!("Policy forbids Electron fuse {forb} from being enabled"),
                    &candidate.root_path,
                    &["SOC2:CC6.8"],
                ));
            }
        }
    }

    // 3. ASAR embedded SHA-256 integrity verification (tampering check)
    for asar in &candidate.asar_reports {
        for mismatch in &asar.integrity_mismatches {
            findings.push(make_finding(
                "AEGIS-ASAR-INTEGRITY-001",
                FindingSeverity::Critical,
                &format!("ASAR Entry Integrity Mismatch: {}", mismatch.path),
                format!(
                    "Entry \"{}\" in {} failed embedded SHA-256 integrity check (expected {}, got {})",
                    mismatch.path, asar.archive_name, mismatch.expected_sha256, mismatch.actual_sha256
                ),
                &format!("{}:{}", asar.archive_name, mismatch.path),
                &["SOC2:CC6.8", "ISO27001:A.8.19"],
            ));
        }
    }

    // 4. New high-entropy blobs (`H > 7.5`, e.g., `umber-finch.bin`)
    let baseline_blob_hashes: BTreeSet<String> = baseline
        .asar_reports
        .iter()
        .flat_map(|r| r.high_entropy_blobs.iter().map(|b| b.sha256.clone()))
        .collect();
    let mut new_high_entropy_blobs = Vec::new();
    for asar in &candidate.asar_reports {
        for blob in &asar.high_entropy_blobs {
            if !baseline_blob_hashes.contains(&blob.sha256) {
                new_high_entropy_blobs.push(blob.clone());
                if policy.block_new_high_entropy_blobs {
                    findings.push(make_finding(
                        "AEGIS-ASAR-ENTROPY-001",
                        FindingSeverity::Critical,
                        &format!("New High-Entropy Opaque Blob: {}", blob.path),
                        format!(
                            "Unexplained high-entropy blob \"{}\" ({} bytes, Shannon H={:.3} bits/byte > 7.5) introduced in {}",
                            blob.path, blob.size, blob.shannon_entropy, asar.archive_name
                        ),
                        &format!("{}:{}", asar.archive_name, blob.path),
                        &["SOC2:CC6.8", "SOC2:CC8.1", "ISO27001:A.5.22"],
                    ));
                }
            }
        }
    }

    // 5. New WebAssembly loaders, remote feature gates & behavioral indicators
    let baseline_wasm: BTreeSet<(String, String)> = baseline
        .asar_reports
        .iter()
        .flat_map(|r| {
            r.wasm_loaders
                .iter()
                .map(|w| (w.path.clone(), w.marker.clone()))
        })
        .collect();
    let mut new_wasm_loaders = Vec::new();
    for asar in &candidate.asar_reports {
        for w in &asar.wasm_loaders {
            if !baseline_wasm.contains(&(w.path.clone(), w.marker.clone())) {
                new_wasm_loaders.push(w.clone());
                findings.push(make_finding(
                    "AEGIS-ASAR-WASM-001",
                    FindingSeverity::High,
                    &format!("New WebAssembly Loader: {}", w.marker),
                    format!(
                        "New WebAssembly loader \"{}\" detected in {}:{}",
                        w.marker, asar.archive_name, w.path
                    ),
                    &format!("{}:{}", asar.archive_name, w.path),
                    &["SOC2:CC8.1", "ISO27001:A.5.22"],
                ));
            }
        }
    }

    let baseline_gates: BTreeSet<String> = baseline
        .asar_reports
        .iter()
        .flat_map(|r| r.feature_gates.iter().map(|g| g.identifier.clone()))
        .collect();
    let mut new_feature_gates = Vec::new();
    for asar in &candidate.asar_reports {
        for g in &asar.feature_gates {
            if !baseline_gates.contains(&g.identifier) {
                new_feature_gates.push(g.clone());
                findings.push(make_finding(
                    "AEGIS-ASAR-GATE-001",
                    FindingSeverity::Medium,
                    &format!("New Remote Feature Gate: {}", g.identifier),
                    format!(
                        "Remote feature gate \"{}\" introduced in {}:{}",
                        g.identifier, asar.archive_name, g.path
                    ),
                    &format!("{}:{}", asar.archive_name, g.path),
                    &["ISO27001:A.5.22"],
                ));
            }
        }
    }

    let baseline_behaviors: BTreeSet<(String, String)> = baseline
        .asar_reports
        .iter()
        .flat_map(|r| {
            r.behavioral_indicators
                .iter()
                .map(|b| (b.category.clone(), b.marker.clone()))
        })
        .collect();
    let mut new_behavioral_indicators = Vec::new();
    for asar in &candidate.asar_reports {
        for b in &asar.behavioral_indicators {
            if !baseline_behaviors.contains(&(b.category.clone(), b.marker.clone())) {
                new_behavioral_indicators.push(b.clone());
                findings.push(make_finding(
                    "AEGIS-ASAR-BEHAVIOR-001",
                    FindingSeverity::Medium,
                    &format!("New Sensitive JS Behavior ({}): {}", b.category, b.marker),
                    format!(
                        "Candidate introduced {} marker \"{}\" in {}:{}",
                        b.category, b.marker, asar.archive_name, b.path
                    ),
                    &format!("{}:{}", asar.archive_name, b.path),
                    &["SOC2:CC8.1", "ISO27001:A.5.22"],
                ));
            }
        }
    }

    // 6. Native binary forbidden imports/markers, hardening warnings & unexplained size growth
    let baseline_markers: BTreeSet<String> = baseline
        .native_binaries
        .iter()
        .flat_map(|b| b.sensitive_markers_found.iter().cloned())
        .collect();
    let baseline_sizes: BTreeMap<String, usize> = baseline
        .native_binaries
        .iter()
        .map(|b| (b.name.clone(), b.size_bytes))
        .collect();

    let mut new_native_markers_set = BTreeSet::new();
    for bin in &candidate.native_binaries {
        for marker in &bin.sensitive_markers_found {
            let forbidden_by_policy = policy
                .forbid_new_native_imports_or_markers
                .iter()
                .any(|m| m == marker);
            if !baseline_markers.contains(marker) && forbidden_by_policy {
                new_native_markers_set.insert(marker.clone());
                findings.push(make_finding(
                    "AEGIS-NATIVE-API-001",
                    FindingSeverity::Critical,
                    &format!("Forbidden Native Telemetry/Posture API: {marker}"),
                    format!(
                        "Native binary \"{}\" introduced forbidden symbol/marker \"{}\"",
                        bin.name, marker
                    ),
                    &bin.name,
                    &["SOC2:CC6.8", "ISO27001:A.5.22", "ISO27001:A.8.19"],
                ));
            }
        }

        if policy.require_native_code_signature && bin.hardening.code_signed == Some(false) {
            findings.push(make_finding(
                "AEGIS-NATIVE-CODESIGN-001",
                FindingSeverity::High,
                &format!("Unsigned Mach-O Native Binary: {}", bin.name),
                format!(
                    "Native Mach-O binary \"{}\" lacks LC_CODE_SIGNATURE load command",
                    bin.name
                ),
                &bin.name,
                &["SOC2:CC6.8", "ISO27001:A.8.19"],
            ));
        }
        if !bin.hardening.nx_or_dep || !bin.hardening.insecure_rpaths.is_empty() {
            findings.push(make_finding(
                "AEGIS-NATIVE-HARDENING-001",
                FindingSeverity::High,
                &format!("Native Binary Exploit Mitigation Weakness: {}", bin.name),
                format!(
                    "Native binary \"{}\" failed exploit mitigation audit: {}",
                    bin.name,
                    bin.hardening.warnings.join("; ")
                ),
                &bin.name,
                &["SOC2:CC6.8", "ISO27001:A.8.19"],
            ));
        }

                if let Some(&base_size) = baseline_sizes.get(&bin.name) {
            if let Some(growth) = check_addon_size_growth(
                &bin.name,
                base_size,
                bin.size_bytes,
                policy.max_unexplained_native_addon_growth_kb,
            ) {
                findings.push(make_finding(
                    "AEGIS-NATIVE-SIZE-001",
                    FindingSeverity::High,
                    &format!("Unexplained Native Addon Size Growth: {}", bin.name),
                    format!(
                        "Native addon \"{}\" grew by {} KB ({} -> {} bytes), exceeding {} KB threshold",
                        growth.name,
                        growth.growth_kb,
                        growth.baseline_bytes,
                        growth.candidate_bytes,
                        growth.threshold_kb
                    ),
                    &bin.name,
                    &["SOC2:CC8.1"],
                ));
            }
        }
    }
    let new_native_markers: Vec<String> = new_native_markers_set.into_iter().collect();

    // 7. Non-allowlisted embedded HTTPS endpoints
    let baseline_urls: BTreeSet<String> = baseline
        .asar_reports
        .iter()
        .flat_map(|r| r.embedded_https_urls.iter().cloned())
        .chain(
            baseline
                .native_binaries
                .iter()
                .flat_map(|b| b.embedded_https_urls.iter().cloned()),
        )
        .collect();

    let mut new_non_allowlisted_set = BTreeSet::new();
    for url in candidate
        .asar_reports
        .iter()
        .flat_map(|r| r.embedded_https_urls.iter())
        .chain(
            candidate
                .native_binaries
                .iter()
                .flat_map(|b| b.embedded_https_urls.iter()),
        )
    {
        if !baseline_urls.contains(url)
            && !is_url_allowlisted(url, &policy.allowed_first_party_endpoints)
        {
            new_non_allowlisted_set.insert(url.clone());
            findings.push(make_finding(
                "AEGIS-NET-EGRESS-001",
                FindingSeverity::High,
                "Non-Allowlisted Embedded HTTPS Endpoint",
                format!("Candidate bundle introduced non-allowlisted endpoint \"{url}\""),
                &candidate.root_path,
                &["SOC2:CC6.8", "ISO27001:A.5.22"],
            ));
        }
    }
    let new_non_allowlisted_urls: Vec<String> = new_non_allowlisted_set.into_iter().collect();

    // 8. MCP config guardrail findings
    for mcp in &candidate.mcp_findings {
        let rule_id = match mcp.issue_type.as_str() {
            "PLAINTEXT_MCP_SECRET" => "AEGIS-MCP-SECRET-001",
            "INSECURE_MCP_TRANSPORT" => "AEGIS-MCP-TLS-001",
            "UNSAFE_MCP_FLAG" => "AEGIS-MCP-FLAG-001",
            _ => "AEGIS-MCP-EXEC-001",
        };
        findings.push(make_finding(
            rule_id,
            FindingSeverity::High,
            &format!("MCP Guardrail Violation ({})", mcp.issue_type),
            mcp.detail.clone(),
            &mcp.config_path,
            &["SOC2:CC6.8", "ISO27001:A.8.19"],
        ));
    }

    // 9. Apply Time-Bound Policy Waivers (auditable exceptions with expiry enforcement)
    let mut expired_waiver_findings = Vec::new();
    for f in &mut findings {
        for w in &policy.waivers {
            let rule_matches = w.rule_id == f.rule_id || w.rule_id == "*";
            let artifact_matches =
                w.artifact_pattern == "*" || f.artifact_path.contains(&w.artifact_pattern);
            if rule_matches && artifact_matches {
                if now < w.expires_at {
                    f.waived_by_ticket = Some(w.ticket_id.clone());
                } else {
                    expired_waiver_findings.push(make_finding(
                        "AEGIS-WAIVER-EXPIRED-001",
                        FindingSeverity::High,
                        &format!("Expired Policy Waiver ({})", w.ticket_id),
                        format!(
                            "Waiver {} (approved by {}) for {} expired at {}",
                            w.ticket_id, w.approved_by, w.rule_id, w.expires_at
                        ),
                        &f.artifact_path,
                        &["SOC2:CC8.1", "ISO27001:A.8.19"],
                    ));
                }
                break;
            }
        }
    }
    findings.extend(expired_waiver_findings);

    let waived_finding_count = findings
        .iter()
        .filter(|f| f.waived_by_ticket.is_some())
        .count();
    let active_finding_count = findings.len() - waived_finding_count;

    // 10. Compute Quantitative Risk Score (0-100) and Executive Grade (A-F)
    let raw_score: u32 = findings
        .iter()
        .filter(|f| f.waived_by_ticket.is_none())
        .map(|f| match f.severity {
            FindingSeverity::Critical => 30,
            FindingSeverity::High => 15,
            FindingSeverity::Medium => 6,
            FindingSeverity::Low => 2,
        })
        .sum();
    let risk_score = raw_score.min(100) as u8;
    let risk_grade = match risk_score {
        0 => "A",
        1..=14 => "B",
        15..=34 => "C",
        35..=59 => "D",
        _ => "F",
    }
    .to_string();

    // 11. Decision & 72h grace window evaluation (only active non-waived findings block)
    let has_blocking_findings = findings.iter().any(|f| {
        f.waived_by_ticket.is_none()
            && matches!(f.severity, FindingSeverity::Critical | FindingSeverity::High)
    });

    let grace_expires_at = first_seen_at
        .filter(|seen| *seen <= now && (1..=8760).contains(&policy.grace_window_hours))
        .and_then(|seen| seen.checked_add_signed(Duration::hours(policy.grace_window_hours as i64)));

    let (decision, pass_gate) = if !has_blocking_findings {
        if active_finding_count == 0 {
            (AdmissionDecision::Allow, true)
        } else {
            (AdmissionDecision::AuditWarn, true)
        }
    } else {
        match policy.mode {
            PolicyMode::Audit => (AdmissionDecision::AuditWarn, true),
            PolicyMode::Enforce => {
                if let Some(expires) = grace_expires_at {
                    if now < expires {
                        (AdmissionDecision::GracePeriodAllow, true)
                    } else {
                        (AdmissionDecision::Deny, false)
                    }
                } else {
                    (AdmissionDecision::Deny, false)
                }
            }
        }
    };

    BehavioralDiffReport {
        target_name: candidate.target_name.clone(),
        baseline_version: baseline.version.clone(),
        candidate_version: candidate.version.clone(),
        policy_mode: policy.mode,
        decision,
        pass_gate,
        risk_score,
        risk_grade,
        active_finding_count,
        waived_finding_count,
        evaluated_at: now,
        first_seen_at,
        grace_window_hours: policy.grace_window_hours,
        grace_expires_at,
        new_high_entropy_blobs,
        new_wasm_loaders,
        new_feature_gates,
        new_behavioral_indicators,
        new_native_markers,
        new_non_allowlisted_urls,
        findings,
        candidate_snapshot: candidate.clone(),
    }
}

fn make_finding(
    rule_id: &str,
    severity: FindingSeverity,
    title: &str,
    detail: String,
    artifact_path: &str,
    tags: &[&str],
) -> PolicyFinding {
    PolicyFinding {
        rule_id: rule_id.to_string(),
        severity,
        title: title.to_string(),
        detail,
        artifact_path: artifact_path.to_string(),
        compliance_tags: tags.iter().map(|s| (*s).to_string()).collect(),
        waived_by_ticket: None,
    }
}

fn matches_any_env_pattern(key: &str, patterns: &[String]) -> bool {
    let key_upper = key.to_ascii_uppercase();
    for pat in patterns {
        let p = pat.to_ascii_uppercase();
        if let Some(prefix) = p.strip_suffix('*') {
            if key_upper.starts_with(prefix) {
                return true;
            }
        } else if key_upper == p {
            return true;
        }
    }
    false
}
