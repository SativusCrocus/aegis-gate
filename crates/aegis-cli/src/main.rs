use attest_verify::{
    append_ledger_entry, build_receipt, cosign_envelope,
    emit_cyclonedx_1_5, emit_sarif_2_1_0, load_signing_key, load_verifying_key, sign_receipt,
    verify_envelope_quorum, verify_envelope_with_policy, verify_ledger, wrap_unsigned_receipt,
    write_keypair_files,
    DsseEnvelope,
};
use chrono::{DateTime, Utc};
use clap::{Parser, Subcommand};
use diff_policy::mdm::{generate_mdm_locks, write_mdm_locks};
use diff_policy::policy::PolicyConfig;
use diff_policy::{
    audit_mcp_config, evaluate_diff, inspect_bundle_path, BundleSnapshot, PolicyFinding,
};
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;
use native_inspect::inspect_native_file;
use unpack_core::asar::inspect_asar_file;
use unpack_core::discovery::auto_discover;

#[derive(Parser)]
#[command(
    name = "aegis-gate",
    version,
    about = "Pre-Execution AI Desktop Update Attestation & Behavioral-Diff Admission Gate"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate an offline Ed25519 DSSE signing keypair (aegis.key / aegis.pub)
    Keygen {
        /// Output directory for keypair files
        #[arg(long)]
        out_dir: PathBuf,
    },

    /// Offline read-only posture scan of installed AI desktop clients or a target path
    Scan {
        /// Automatically discover Claude Desktop, Grok Build (Cursor), ChatGPT/Codex, Devin/Windsurf, Goose, and extensions
        #[arg(long, default_value_t = false)]
        auto_discover: bool,

        /// Optional explicit directory or bundle path to scan
        #[arg(long)]
        path: Option<PathBuf>,

        /// Optional policy.toml path (uses built-in strict defaults if omitted)
        #[arg(long)]
        policy: Option<PathBuf>,

        /// Write structured JSON posture report to file
        #[arg(long)]
        json_report: Option<PathBuf>,

        /// Write SARIF 2.1.0 report to file
        #[arg(long)]
        sarif: Option<PathBuf>,

        /// Write CycloneDX 1.5 JSON SBOM to file
        #[arg(long)]
        sbom: Option<PathBuf>,
    },

    /// Behavioral-diff candidate bundle vN against baseline vN-1 or a signed receipt
    Diff {
        /// Baseline bundle directory/file OR path to a prior DSSE receipt JSON
        #[arg(long)]
        baseline: PathBuf,

        /// Trusted public keys for a signed JSON baseline (repeat to meet policy quorum)
        #[arg(long = "baseline-pubkey")]
        baseline_pubkeys: Vec<PathBuf>,

        /// Candidate bundle directory or file (vN)
        #[arg(long)]
        candidate: PathBuf,

        /// Path to policy.toml
        #[arg(long)]
        policy: PathBuf,

        /// Optional Ed25519 private key (aegis.key) to sign the DSSE Behavior Change Receipt
        #[arg(long)]
        sign_key: Option<PathBuf>,

        /// Optional path to write DSSE receipt JSON (prints to stdout if omitted)
        #[arg(long)]
        out: Option<PathBuf>,

        /// Optional path to write SARIF 2.1.0 findings
        #[arg(long)]
        sarif: Option<PathBuf>,

        /// Optional path to write CycloneDX 1.5 JSON SBOM for the candidate bundle
        #[arg(long)]
        sbom: Option<PathBuf>,

        /// Optional path to append a tamper-evident hash-chained JSONL audit ledger entry
        #[arg(long)]
        ledger: Option<PathBuf>,

        /// Optional explicit baseline semver override
        #[arg(long)]
        baseline_version: Option<String>,

        /// Optional explicit candidate semver override
        #[arg(long)]
        candidate_version: Option<String>,

        /// Optional RFC 3339 first-seen timestamp for 72h grace window evaluation
        #[arg(long)]
        first_seen: Option<String>,

        /// Target display name (defaults to candidate directory name)
        #[arg(long)]
        target_name: Option<String>,
    },

    /// Append an additional Ed25519 co-signature to an existing DSSE receipt (M-of-N quorum)
    Cosign {
        /// Path to existing DSSE receipt JSON
        #[arg(long)]
        receipt: PathBuf,

        /// Path to co-signer Ed25519 private key
        #[arg(long)]
        sign_key: PathBuf,

        /// Output path for co-signed receipt (overwrites --receipt if omitted)
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Offline air-gapped cryptographic verification of a signed DSSE Behavior Change Receipt
    Verify {
        /// Path to signed DSSE receipt JSON
        #[arg(long)]
        receipt: PathBuf,

        /// One or more trusted Ed25519 public key files (repeat --pubkey for M-of-N quorum)
        #[arg(long = "pubkey", required = true)]
        pubkeys: Vec<PathBuf>,

        /// Minimum number of distinct trusted signers required (overridden by --policy if higher)
        #[arg(long, default_value_t = 1)]
        min_signers: usize,

        /// Optional policy.toml to enforce allowed_signers, revoked_signers, and min_quorum_signers
        #[arg(long)]
        policy: Option<PathBuf>,

        /// Exit non-zero if the verified receipt decision did not pass the admission gate
        #[arg(long, default_value_t = false)]
        require_allow: bool,
    },

    /// Standalone read-only forensic inspection of an ASAR archive (Chromium Pickle + entropy + integrity)
    InspectAsar {
        /// Path to app.asar or ion-dist.asar
        #[arg(long)]
        file: PathBuf,
        /// Output full JSON report
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Standalone read-only forensic inspection of a Mach-O, PE, or ELF native binary
    InspectNative {
        /// Path to .node, .dylib, .dll, .so, or executable binary
        #[arg(long)]
        file: PathBuf,
        /// Output full JSON report
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Verify cryptographic hash-chain integrity of an offline JSONL audit ledger
    LedgerVerify {
        /// Path to audit-ledger.jsonl
        #[arg(long)]
        ledger: PathBuf,
    },

    /// Generate macOS .mobileconfig, Windows .reg, Linux managed-settings.json, and MDM manifest
    MdmLock {
        /// Target slug (claude_desktop, grok_build_cursor, chatgpt_codex_desktop, devin_desktop_windsurf, goose)
        #[arg(long)]
        target: String,

        /// Minimum allowed semver version floor (e.g. 20.3155.2)
        #[arg(long)]
        min_version: String,

        /// Output directory for MDM lock artifacts
        #[arg(long)]
        out_dir: PathBuf,

        /// Optional comma-separated list of AllowedDomains overriding target defaults
        #[arg(long)]
        allowed_domains: Option<String>,
    },
}

#[derive(Debug, Serialize)]
struct PostureRow {
    target: String,
    root_path: String,
    asar_count: usize,
    high_entropy_blobs: usize,
    fuses_status: String,
    native_flags: usize,
    mcp_flags: usize,
    risk_score: u8,
    risk_grade: String,
    decision: String,
}

#[derive(Debug, Serialize)]
struct PostureReport {
    scanned_at: DateTime<Utc>,
    platform: String,
    elapsed_ms: u128,
    rows: Vec<PostureRow>,
    extension_dirs: Vec<PathBuf>,
    findings: Vec<PolicyFinding>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(1)
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode, String> {
    match cli.command {
        Commands::Keygen { out_dir } => {
            let keys = write_keypair_files(&out_dir).map_err(|e| e.to_string())?;
            println!("Generated Ed25519 DSSE keypair:");
            println!("  Key ID      : {}", keys.key_id);
            println!("  Private Key : {}", keys.private_key_path.display());
            println!("  Public Key  : {}", keys.public_key_path.display());
            Ok(ExitCode::SUCCESS)
        }

        Commands::Scan {
            auto_discover: do_auto,
            path,
            policy: policy_path,
            json_report,
            sarif,
            sbom,
        } => {
            let started = Instant::now();
            let policy = match policy_path {
                Some(p) => PolicyConfig::from_file(&p).map_err(|e| e.to_string())?,
                None => PolicyConfig::default(),
            };

            let mut rows = Vec::new();
            let mut all_findings = Vec::new();
            let mut extension_dirs = Vec::new();
            let mut last_snapshot = BundleSnapshot {
                target_name: "host-ai-desktop-fleet".to_string(),
                ..Default::default()
            };
            let empty_baseline = BundleSnapshot::default();
            let now = Utc::now();

            if let Some(target_path) = path {
                let target_name = target_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("target")
                    .to_string();
                let snap = inspect_bundle_path(&target_path, &target_name, None, &policy)
                    .map_err(|e| e.to_string())?;
                let diff = evaluate_diff(&empty_baseline, &snap, &policy, now, None);
                rows.push(snapshot_to_row(&snap, &diff));
                all_findings.extend(diff.findings);
                last_snapshot = snap;
            }

            if do_auto || rows.is_empty() {
                let disc = auto_discover();
                extension_dirs = disc.extension_dirs.clone();
                for t in &disc.targets {
                    let snap = inspect_bundle_path(&t.root_path, &t.display_name, None, &policy)
                        .map_err(|e| e.to_string())?;
                    let diff = evaluate_diff(&empty_baseline, &snap, &policy, now, None);
                    rows.push(snapshot_to_row(&snap, &diff));
                    all_findings.extend(diff.findings);
                    last_snapshot = snap;
                }

                for cfg_path in &disc.workspace_mcp_configs {
                    {
                        let mcp_findings = audit_mcp_config(cfg_path, &policy.mcp_guardrails).map_err(|e| e.to_string())?;
                        let count = mcp_findings.len();
                        let fake_snap = BundleSnapshot {
                            target_name: "MCP Config".to_string(),
                            root_path: cfg_path.display().to_string(),
                            mcp_findings,
                            ..Default::default()
                        };
                        let diff = evaluate_diff(&empty_baseline, &fake_snap, &policy, now, None);
                        rows.push(PostureRow {
                            target: "MCP Config".to_string(),
                            root_path: cfg_path.display().to_string(),
                            asar_count: 0,
                            high_entropy_blobs: 0,
                            fuses_status: "N/A".to_string(),
                            native_flags: 0,
                            mcp_flags: count,
                            risk_score: diff.risk_score,
                            risk_grade: diff.risk_grade.clone(),
                            decision: format!("{:?}", diff.decision).to_ascii_uppercase(),
                        });
                        all_findings.extend(diff.findings);
                    }
                }
            }

            let elapsed_ms = started.elapsed().as_millis();
            print_posture_table(&rows, &extension_dirs, all_findings.len(), elapsed_ms);

            if let Some(json_out) = json_report {
                let report = PostureReport {
                    scanned_at: now,
                    platform: std::env::consts::OS.to_string(),
                    elapsed_ms,
                    rows,
                    extension_dirs,
                    findings: all_findings.clone(),
                };
                write_json_file(&json_out, &report)?;
                println!("Wrote JSON posture report : {}", json_out.display());
            }

            if let Some(sarif_out) = sarif {
                let sarif_doc = emit_sarif_2_1_0(&all_findings);
                write_json_file(&sarif_out, &sarif_doc)?;
                println!("Wrote SARIF 2.1.0 report  : {}", sarif_out.display());
            }

            if let Some(sbom_out) = sbom {
                let sbom_doc = emit_cyclonedx_1_5(&last_snapshot);
                write_json_file(&sbom_out, &sbom_doc)?;
                println!("Wrote CycloneDX 1.5 SBOM  : {}", sbom_out.display());
            }

            Ok(ExitCode::SUCCESS)
        }

        Commands::Diff {
            baseline,
            baseline_pubkeys,
            candidate,
            policy: policy_path,
            sign_key,
            out,
            sarif,
            sbom,
            ledger,
            baseline_version,
            candidate_version,
            first_seen,
            target_name,
        } => {
            let policy = PolicyConfig::from_file(&policy_path).map_err(|e| e.to_string())?;
            let resolved_target = target_name.unwrap_or_else(|| {
                candidate
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("ai-desktop-bundle")
                    .to_string()
            });

            let baseline_snap =
                load_baseline_snapshot(&baseline, &resolved_target, baseline_version, &policy, &baseline_pubkeys)?;
            let candidate_snap =
                inspect_bundle_path(&candidate, &resolved_target, candidate_version, &policy)
                    .map_err(|e| e.to_string())?;

            let first_seen_dt = match first_seen {
                Some(ref ts) => Some(
                    DateTime::parse_from_rfc3339(ts)
                        .map_err(|e| format!("invalid --first-seen RFC3339 timestamp: {e}"))?
                        .with_timezone(&Utc),
                ),
                None => None,
            };

            if first_seen_dt.is_some_and(|seen| seen > Utc::now()) {
                return Err("--first-seen cannot be in the future".into());
            }
            let diff = evaluate_diff(
                &baseline_snap,
                &candidate_snap,
                &policy,
                Utc::now(),
                first_seen_dt,
            );
            let pass_gate = diff.pass_gate;
            let sarif_findings = diff.findings.clone();
            let receipt = build_receipt(diff);

            let envelope = match sign_key {
                Some(key_path) => {
                    let sk = load_signing_key(&key_path).map_err(|e| e.to_string())?;
                    sign_receipt(&receipt, &sk).map_err(|e| e.to_string())?
                }
                None => wrap_unsigned_receipt(&receipt).map_err(|e| e.to_string())?,
            };

            let envelope_json =
                serde_json::to_string_pretty(&envelope).map_err(|e| e.to_string())?;

            if let Some(out_path) = out {
                write_text_file(&out_path, &envelope_json)?;
                println!(
                    "Decision: {:?} | Risk: {}/100 (Grade {}) | Active Findings: {} (Waived: {}) | Receipt: {}",
                    receipt.diff.decision,
                    receipt.diff.risk_score,
                    receipt.diff.risk_grade,
                    receipt.diff.active_finding_count,
                    receipt.diff.waived_finding_count,
                    out_path.display()
                );
            } else {
                println!("{envelope_json}");
            }

            if let Some(sarif_out) = sarif {
                let sarif_doc = emit_sarif_2_1_0(&sarif_findings);
                write_json_file(&sarif_out, &sarif_doc)?;
            }

            if let Some(sbom_out) = sbom {
                let sbom_doc = emit_cyclonedx_1_5(&candidate_snap);
                write_json_file(&sbom_out, &sbom_doc)?;
            }

            if let Some(ledger_path) = ledger {
                let entry =
                    append_ledger_entry(&ledger_path, &envelope, &receipt).map_err(|e| e.to_string())?;
                println!(
                    "Appended Audit Ledger seq={} hash={} -> {}",
                    entry.seq,
                    &entry.entry_hash[..16],
                    ledger_path.display()
                );
            }

            if pass_gate {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(2))
            }
        }

        Commands::Cosign {
            receipt: receipt_path,
            sign_key,
            out,
        } => {
            let envelope_str = fs::read_to_string(&receipt_path).map_err(|e| e.to_string())?;
            let mut envelope: DsseEnvelope =
                serde_json::from_str(&envelope_str).map_err(|e| e.to_string())?;
            let sk = load_signing_key(&sign_key).map_err(|e| e.to_string())?;
            let kid = cosign_envelope(&mut envelope, &sk).map_err(|e| e.to_string())?;

            let target_out = out.unwrap_or(receipt_path);
            let json_str = serde_json::to_string_pretty(&envelope).map_err(|e| e.to_string())?;
            write_text_file(&target_out, &json_str)?;
            println!(
                "Co-signed DSSE receipt with Key ID {} (total signatures: {}) -> {}",
                kid,
                envelope.signatures.len(),
                target_out.display()
            );
            Ok(ExitCode::SUCCESS)
        }

        Commands::Verify {
            receipt: receipt_path,
            pubkeys,
            min_signers,
            policy: policy_path,
            require_allow,
        } => {
            let envelope_str = fs::read_to_string(&receipt_path).map_err(|e| e.to_string())?;
            let envelope: DsseEnvelope =
                serde_json::from_str(&envelope_str).map_err(|e| e.to_string())?;
            let mut trusted = Vec::with_capacity(pubkeys.len());
            for pk in &pubkeys {
                trusted.push(load_verifying_key(pk).map_err(|e| e.to_string())?);
            }

            let (verified, signers, effective_min) = if let Some(p_path) = policy_path {
                let pol = PolicyConfig::from_file(&p_path).map_err(|e| e.to_string())?;
                let req = min_signers.max(pol.min_quorum_signers);
                let (r, s) = verify_envelope_with_policy(
                    &envelope,
                    &trusted,
                    req,
                    &pol.allowed_signers,
                    &pol.revoked_signers,
                )
                .map_err(|e| e.to_string())?;
                (r, s, req)
            } else {
                let (r, s) = verify_envelope_quorum(&envelope, &trusted, min_signers)
                    .map_err(|e| e.to_string())?;
                (r, s, min_signers)
            };

            println!("VERIFIED DSSE RECEIPT ({})", verified.receipt_schema);
            println!("  Target      : {}", verified.diff.target_name);
            println!(
                "  Versions    : {} -> {}",
                verified.diff.baseline_version.as_deref().unwrap_or("none"),
                verified.diff.candidate_version.as_deref().unwrap_or("unknown")
            );
            println!(
                "  Risk Score  : {}/100 (Grade {})",
                verified.diff.risk_score, verified.diff.risk_grade
            );
            println!("  Decision    : {:?}", verified.diff.decision);
            println!(
                "  Findings    : {} active, {} waived",
                verified.diff.active_finding_count, verified.diff.waived_finding_count
            );
            println!(
                "  Quorum      : {}/{} verified signers ({})",
                signers.len(),
                effective_min,
                signers.join(", ")
            );
            println!(
                "  Compliance  : {}",
                verified.compliance_controls.join(", ")
            );

            if require_allow && !admissible(&verified.diff) {
                return Err(format!(
                    "verified receipt decision {:?} did not pass admission gate",
                    verified.diff.decision
                ));
            }
            Ok(ExitCode::SUCCESS)
        }


        Commands::InspectAsar { file, json } => {
            let report = inspect_asar_file(&file).map_err(|e| e.to_string())?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            } else {
                println!("ASAR FORENSIC REPORT: {}", report.archive_name);
                println!("  Archive SHA-256 : {}", report.archive_sha256);
                println!("  Size / Files    : {} bytes / {} files ({} unpacked)", report.archive_size, report.total_files, report.unpacked_files);
                println!("  Base Data Offset: {}", report.header.base_data_offset);
                println!("  Package Version : {}", report.detected_package_version.as_deref().unwrap_or("unknown"));
                println!("  Integrity Errors: {}", report.integrity_mismatches.len());
                println!("  High-Entropy >7.5: {}", report.high_entropy_blobs.len());
                println!("  WASM Loaders    : {}", report.wasm_loaders.len());
                println!("  Feature Gates   : {}", report.feature_gates.len());
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::InspectNative { file, json } => {
            let report = inspect_native_file(&file, &[], &[]).map_err(|e| e.to_string())?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            } else {
                println!("NATIVE BINARY FORENSIC REPORT: {} ({:?})", report.name, report.format);
                println!("  SHA-256         : {}", report.sha256);
                println!("  Size            : {} bytes", report.size_bytes);
                println!("  Hardening       : PIE/ASLR={} NX/DEP={} RELRO/CFG={} CodeSigned={:?}", report.hardening.pie_or_aslr, report.hardening.nx_or_dep, report.hardening.relro_or_cfg, report.hardening.code_signed);
                println!("  Imports / Syms  : {} imports, {} symbols, {} libs", report.imports.len(), report.symbols.len(), report.libraries.len());
                println!("  Sensitive APIs  : {}", report.sensitive_markers_found.join(", "));
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::LedgerVerify { ledger } => {
            let entries = verify_ledger(&ledger).map_err(|e| e.to_string())?;
            println!(
                "AUDIT LEDGER VERIFIED: {} chained entries intact ({})",
                entries.len(),
                ledger.display()
            );
            if let Some(last) = entries.last() {
                println!("  Chain Head  : seq={} hash={}", last.seq, last.entry_hash);
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::MdmLock {
            target,
            min_version,
            out_dir,
            allowed_domains,
        } => {
            let domain_list: Option<Vec<String>> = allowed_domains.map(|s| {
                s.split(',')
                    .map(|d| d.trim().to_string())
                    .filter(|d| !d.is_empty())
                    .collect()
            });
            let bundle = generate_mdm_locks(&target, &min_version, domain_list.as_deref())
                .map_err(|e| e.to_string())?;
            let written = write_mdm_locks(&bundle, &out_dir).map_err(|e| e.to_string())?;

            println!(
                "Generated MDM update locks for {} (min_version >= {}):",
                bundle.target.display_name, bundle.min_version
            );
            println!("  macOS    : {}", written.macos_mobileconfig_path.display());
            println!("  Windows  : {}", written.windows_reg_path.display());
            println!("  Linux    : {}", written.linux_managed_settings_path.display());
            println!("  Manifest : {}", written.deployment_manifest_path.display());
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn write_json_file<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    write_text_file(path, &text)
}

fn write_text_file(path: &Path, text: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    fs::write(path, text).map_err(|e| e.to_string())
}

fn admissible(report: &diff_policy::BehavioralDiffReport) -> bool {
    use diff_policy::AdmissionDecision;
    report.pass_gate && match report.decision {
        AdmissionDecision::Deny => false,
        AdmissionDecision::GracePeriodAllow => report.grace_expires_at.is_some_and(|t| t > Utc::now()),
        _ => true,
    }
}

fn load_baseline_snapshot(
    baseline: &Path,
    target_name: &str,
    version_override: Option<String>,
    policy: &PolicyConfig,
    baseline_pubkeys: &[PathBuf],
) -> Result<BundleSnapshot, String> {
    if baseline.is_file()
        && baseline
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| s.eq_ignore_ascii_case("json"))
            .unwrap_or(false)
    {
        let text = fs::read_to_string(baseline).map_err(|e| e.to_string())?;
        let env: DsseEnvelope = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        let trusted = baseline_pubkeys.iter().map(|p| load_verifying_key(p))
            .collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?;
        let (receipt, _) = verify_envelope_with_policy(
            &env, &trusted, policy.min_quorum_signers, &policy.allowed_signers, &policy.revoked_signers,
        ).map_err(|e| format!("baseline requires trusted --baseline-pubkey values: {e}"))?;
        if !admissible(&receipt.diff) || receipt.diff.target_name != target_name
            || receipt.diff.candidate_snapshot.target_name != target_name
            || version_override.is_some() {
            return Err("baseline must pass the gate and match --target-name without version overrides".into());
        }
        return Ok(receipt.diff.candidate_snapshot);
    }
    if !baseline_pubkeys.is_empty() {
        return Err("--baseline-pubkey requires a JSON receipt baseline".into());
    }
    inspect_bundle_path(baseline, target_name, version_override, policy).map_err(|e| e.to_string())
}

fn snapshot_to_row(
    snap: &BundleSnapshot,
    diff: &diff_policy::BehavioralDiffReport,
) -> PostureRow {
    let high_entropy_blobs: usize = snap
        .asar_reports
        .iter()
        .map(|r| r.high_entropy_blobs.len())
        .sum();
    let fuses_status = match &snap.electron_fuses {
        Some(f) => match f.validate_admission() {
            Ok(()) => "PASS".to_string(),
            Err(_) => "FAIL".to_string(),
        },
        None => "N/A".to_string(),
    };
    let native_flags: usize = snap
        .native_binaries
        .iter()
        .map(|b| b.sensitive_markers_found.len())
        .sum();

    PostureRow {
        target: snap.target_name.clone(),
        root_path: snap.root_path.clone(),
        asar_count: snap.asar_reports.len(),
        high_entropy_blobs,
        fuses_status,
        native_flags,
        mcp_flags: snap.mcp_findings.len(),
        risk_score: diff.risk_score,
        risk_grade: diff.risk_grade.clone(),
        decision: format!("{:?}", diff.decision).to_ascii_uppercase(),
    }
}

fn print_posture_table(
    rows: &[PostureRow],
    extension_dirs: &[PathBuf],
    total_findings: usize,
    elapsed_ms: u128,
) {
    println!("AEGIS-GATE OFFLINE AI DESKTOP POSTURE SCAN ({elapsed_ms} ms)");
    println!(
        "{:<22} {:<5} {:<6} {:<6} {:<6} {:<4} {:<8} {:<16} PATH",
        "TARGET", "ASAR", "BLOB>", "FUSES", "NATIV", "MCP", "RISK", "DECISION"
    );
    println!("{}", "-".repeat(110));
    if rows.is_empty() {
        println!("(no installed AI desktop targets or MCP configs found on this host)");
    } else {
        for r in rows {
            println!(
                "{:<22} {:<5} {:<6} {:<6} {:<6} {:<4} {:>3}/{}    {:<16} {}",
                truncate(&r.target, 22),
                r.asar_count,
                r.high_entropy_blobs,
                r.fuses_status,
                r.native_flags,
                r.mcp_flags,
                r.risk_score,
                r.risk_grade,
                r.decision,
                r.root_path
            );
        }
    }
    if !extension_dirs.is_empty() {
        println!("\nDiscovered Extension Directories:");
        for d in extension_dirs {
            println!("  - {}", d.display());
        }
    }
    println!("\nTotal policy findings: {total_findings}");
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        s.chars().take(max.saturating_sub(1)).collect::<String>() + "…"
    }
}
