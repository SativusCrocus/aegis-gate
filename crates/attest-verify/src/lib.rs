use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use chrono::{DateTime, Utc};
use diff_policy::{BehavioralDiffReport, BundleSnapshot, FindingSeverity, PolicyFinding};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Canonical DSSE payloadType for Aegis-Gate Behavior Change Receipts.
pub const RECEIPT_PAYLOAD_TYPE: &str = "application/vnd.aegisgate.behavior-diff+json;v=1";

/// Standard compliance control mappings embedded on every Behavior Change Receipt.
pub const COMPLIANCE_CONTROLS: &[&str] = &[
    "SOC2:CC6.8",
    "SOC2:CC8.1",
    "ISO27001:A.5.22",
    "ISO27001:A.8.19",
];

#[derive(Debug, Error)]
pub enum AttestError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization/deserialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("base64 decode error: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("invalid Ed25519 key material: {0}")]
    InvalidKey(String),
    #[error("unexpected DSSE payloadType \"{0}\" (expected \"{RECEIPT_PAYLOAD_TYPE}\")")]
    UnexpectedPayloadType(String),
    #[error("DSSE envelope contains no signatures")]
    MissingSignature,
    #[error("DSSE cryptographic signature verification failed")]
    SignatureVerificationFailed,
    #[error("DSSE quorum not met: verified {verified} distinct trusted signer(s), required {required}")]
    QuorumNotMet { verified: usize, required: usize },
    #[error("DSSE signer key ID \"{0}\" is explicitly revoked by policy")]
    SignerRevoked(String),
    #[error("audit ledger integrity violation at sequence {seq}: {reason}")]
    LedgerTampered { seq: u64, reason: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DsseSignature {
    pub keyid: String,
    pub sig: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DsseEnvelope {
    #[serde(rename = "payloadType")]
    pub payload_type: String,
    pub payload: String,
    pub signatures: Vec<DsseSignature>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BehaviorChangeReceipt {
    pub receipt_schema: String,
    pub issued_at: DateTime<Utc>,
    pub compliance_controls: Vec<String>,
    pub diff: BehavioralDiffReport,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratedKeypairFiles {
    pub private_key_path: PathBuf,
    pub public_key_path: PathBuf,
    pub key_id: String,
    pub public_key_base64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLedgerEntry {
    pub seq: u64,
    pub timestamp: DateTime<Utc>,
    pub prev_hash: String,
    pub entry_hash: String,
    pub receipt_sha256: String,
    pub target_name: String,
    pub candidate_version: Option<String>,
    pub decision: String,
    pub risk_score: u8,
    pub risk_grade: String,
    pub signer_key_ids: Vec<String>,
}

/// Generate a fresh Ed25519 keypair using OS CSPRNG.
pub fn generate_keypair() -> (SigningKey, VerifyingKey) {
    let signing = SigningKey::generate(&mut OsRng);
    let verifying = signing.verifying_key();
    (signing, verifying)
}

/// Compute a deterministic 16-hex-char Key ID from the SHA-256 of the 32-byte Ed25519 public key.
pub fn compute_key_id(verifying_key: &VerifyingKey) -> String {
    let mut hasher = Sha256::new();
    hasher.update(verifying_key.as_bytes());
    let digest = hex::encode(hasher.finalize());
    digest[..16].to_string()
}

/// Write `aegis.key` and `aegis.pub` into `out_dir` in clean PEM-armored 32-byte base64 format.
pub fn write_keypair_files(out_dir: &Path) -> Result<GeneratedKeypairFiles, AttestError> {
    fs::create_dir_all(out_dir)?;
    let (signing, verifying) = generate_keypair();
    let priv_b64 = BASE64.encode(signing.to_bytes());
    let pub_b64 = BASE64.encode(verifying.to_bytes());
    let key_id = compute_key_id(&verifying);

    let priv_pem = format!(
        "-----BEGIN AEGIS ED25519 PRIVATE KEY-----\n{priv_b64}\n-----END AEGIS ED25519 PRIVATE KEY-----\n"
    );
    let pub_pem = format!(
        "-----BEGIN AEGIS ED25519 PUBLIC KEY-----\n{pub_b64}\n-----END AEGIS ED25519 PUBLIC KEY-----\n"
    );

    let private_key_path = out_dir.join("aegis.key");
    let public_key_path = out_dir.join("aegis.pub");
    // Create exclusively and restrict access before writing any private bytes.
    let mut private = OpenOptions::new();
    private.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        private.mode(0o600);
    }
    let mut private_file = private.open(&private_key_path)?;
    let mut public_file = match OpenOptions::new().write(true).create_new(true).open(&public_key_path) {
        Ok(file) => file,
        Err(err) => {
            drop(private_file);
            fs::remove_file(&private_key_path)?;
            return Err(err.into());
        }
    };
    private_file.write_all(priv_pem.as_bytes())?;
    public_file.write_all(pub_pem.as_bytes())?;

    Ok(GeneratedKeypairFiles {
        private_key_path,
        public_key_path,
        key_id,
        public_key_base64: pub_b64,
    })
}

/// Load a 32-byte Ed25519 signing key from PEM-armored or raw base64/hex file.
pub fn load_signing_key(path: &Path) -> Result<SigningKey, AttestError> {
    let text = fs::read_to_string(path)?;
    let raw = decode_key_material(&text)?;
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| AttestError::InvalidKey("expected 32-byte Ed25519 private key".to_string()))?;
    Ok(SigningKey::from_bytes(&arr))
}

/// Load a 32-byte Ed25519 verifying key from PEM-armored or raw base64/hex file.
pub fn load_verifying_key(path: &Path) -> Result<VerifyingKey, AttestError> {
    let text = fs::read_to_string(path)?;
    parse_verifying_key_str(&text)
}

/// Parse a 32-byte Ed25519 verifying key from PEM-armored, base64, or hex string.
pub fn parse_verifying_key_str(text: &str) -> Result<VerifyingKey, AttestError> {
    let raw = decode_key_material(text)?;
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| AttestError::InvalidKey("expected 32-byte Ed25519 public key".to_string()))?;
    VerifyingKey::from_bytes(&arr).map_err(|e| AttestError::InvalidKey(e.to_string()))
}

fn decode_key_material(text: &str) -> Result<Vec<u8>, AttestError> {
    let body: String = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("-----"))
        .collect();
    if body.len() == 64 && body.chars().all(|c| c.is_ascii_hexdigit()) {
        hex::decode(&body).map_err(|e| AttestError::InvalidKey(e.to_string()))
    } else {
        Ok(BASE64.decode(body)?)
    }
}

/// Exact DSSE v1 Pre-Authentication Encoding (PAE):
/// `"DSSEv1 " + len(type) + " " + type + " " + len(payload) + " " + payload`
pub fn dsse_pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let header = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload.len()
    );
    let mut out = Vec::with_capacity(header.len() + payload.len());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(payload);
    out
}

/// Wrap a `BehavioralDiffReport` into a `BehaviorChangeReceipt` with standard compliance tags.
pub fn build_receipt(diff: BehavioralDiffReport) -> BehaviorChangeReceipt {
    BehaviorChangeReceipt {
        receipt_schema: RECEIPT_PAYLOAD_TYPE.to_string(),
        issued_at: Utc::now(),
        compliance_controls: COMPLIANCE_CONTROLS.iter().map(|s| (*s).to_string()).collect(),
        diff,
    }
}

/// Sign a `BehaviorChangeReceipt` into a DSSE v1 in-toto envelope using Ed25519.
pub fn sign_receipt(
    receipt: &BehaviorChangeReceipt,
    signing_key: &SigningKey,
) -> Result<DsseEnvelope, AttestError> {
    let payload_bytes = serde_json::to_vec(receipt)?;
    let pae_bytes = dsse_pae(RECEIPT_PAYLOAD_TYPE, &payload_bytes);
    let sig: Signature = signing_key.sign(&pae_bytes);
    let keyid = compute_key_id(&signing_key.verifying_key());

    Ok(DsseEnvelope {
        payload_type: RECEIPT_PAYLOAD_TYPE.to_string(),
        payload: BASE64.encode(&payload_bytes),
        signatures: vec![DsseSignature {
            keyid,
            sig: BASE64.encode(sig.to_bytes()),
        }],
    })
}

/// Append a co-signature from an additional Ed25519 signer (for M-of-N enterprise quorum)
/// without modifying the existing payload bytes.
pub fn cosign_envelope(
    envelope: &mut DsseEnvelope,
    signing_key: &SigningKey,
) -> Result<String, AttestError> {
    if envelope.payload_type != RECEIPT_PAYLOAD_TYPE {
        return Err(AttestError::UnexpectedPayloadType(
            envelope.payload_type.clone(),
        ));
    }
    let payload_bytes = BASE64.decode(&envelope.payload)?;
    let pae_bytes = dsse_pae(&envelope.payload_type, &payload_bytes);
    let sig: Signature = signing_key.sign(&pae_bytes);
    let keyid = compute_key_id(&signing_key.verifying_key());

    if !envelope.signatures.iter().any(|s| s.keyid == keyid) {
        envelope.signatures.push(DsseSignature {
            keyid: keyid.clone(),
            sig: BASE64.encode(sig.to_bytes()),
        });
    }
    Ok(keyid)
}

/// Build an unsigned DSSE envelope (e.g. when `--sign-key` is omitted in audit mode).
pub fn wrap_unsigned_receipt(receipt: &BehaviorChangeReceipt) -> Result<DsseEnvelope, AttestError> {
    let payload_bytes = serde_json::to_vec(receipt)?;
    Ok(DsseEnvelope {
        payload_type: RECEIPT_PAYLOAD_TYPE.to_string(),
        payload: BASE64.encode(&payload_bytes),
        signatures: Vec::new(),
    })
}

/// Offline air-gapped verification of a DSSE envelope against a single Ed25519 verifying key.
pub fn verify_envelope(
    envelope: &DsseEnvelope,
    verifying_key: &VerifyingKey,
) -> Result<BehaviorChangeReceipt, AttestError> {
    let (receipt, _) = verify_envelope_quorum(envelope, &[*verifying_key], 1).map_err(|e| {
        match e {
            AttestError::QuorumNotMet { .. } => AttestError::SignatureVerificationFailed,
            other => other,
        }
    })?;
    Ok(receipt)
}

/// Offline M-of-N threshold quorum verification: verifies that at least `min_signatures`
/// distinct trusted Ed25519 keys have validly signed the exact DSSE PAE bytes.
pub fn verify_envelope_quorum(
    envelope: &DsseEnvelope,
    trusted_keys: &[VerifyingKey],
    min_signatures: usize,
) -> Result<(BehaviorChangeReceipt, Vec<String>), AttestError> {
    verify_envelope_with_policy(envelope, trusted_keys, min_signatures, &[], &[])
}

/// Offline M-of-N quorum verification enforcing `allowed_signers` pinning and `revoked_signers`
/// key-ID revocation from `policy.toml`.
pub fn verify_envelope_with_policy(
    envelope: &DsseEnvelope,
    trusted_keys: &[VerifyingKey],
    min_signatures: usize,
    allowed_signers: &[String],
    revoked_signers: &[String],
) -> Result<(BehaviorChangeReceipt, Vec<String>), AttestError> {
    if min_signatures == 0 {
        return Err(AttestError::InvalidKey("minimum quorum must be positive".into()));
    }
    if envelope.payload_type != RECEIPT_PAYLOAD_TYPE {
        return Err(AttestError::UnexpectedPayloadType(
            envelope.payload_type.clone(),
        ));
    }
    if envelope.signatures.is_empty() {
        return Err(AttestError::MissingSignature);
    }

    let payload_bytes = BASE64.decode(&envelope.payload)?;
    let pae_bytes = dsse_pae(&envelope.payload_type, &payload_bytes);

    let mut verified_key_ids = BTreeSet::new();
    for vk in trusted_keys {
        let kid = compute_key_id(vk);
        for sig_entry in &envelope.signatures {
            let Ok(sig_bytes) = BASE64.decode(&sig_entry.sig) else {
                continue;
            };
            if let Ok(sig_arr) = <[u8; 64]>::try_from(sig_bytes.as_slice()) {
                let sig = Signature::from_bytes(&sig_arr);
                if vk.verify_strict(&pae_bytes, &sig).is_ok() {
                    if revoked_signers
                        .iter()
                        .any(|r| r.eq_ignore_ascii_case(&kid))
                    {
                        return Err(AttestError::SignerRevoked(kid));
                    }
                    if !allowed_signers.is_empty()
                        && !allowed_signers
                            .iter()
                            .any(|a| a.eq_ignore_ascii_case(&kid))
                    {
                        continue;
                    }
                    verified_key_ids.insert(kid.clone());
                    break;
                }
            }
        }
    }

    if verified_key_ids.len() < min_signatures {
        return Err(AttestError::QuorumNotMet {
            verified: verified_key_ids.len(),
            required: min_signatures,
        });
    }

    let receipt: BehaviorChangeReceipt = serde_json::from_slice(&payload_bytes)?;
    if receipt.receipt_schema != RECEIPT_PAYLOAD_TYPE {
        return Err(AttestError::UnexpectedPayloadType(receipt.receipt_schema));
    }
    Ok((receipt, verified_key_ids.into_iter().collect()))
}

/// Decode a `BehaviorChangeReceipt` from a DSSE envelope without verifying signatures.
pub fn decode_envelope_payload(
    envelope: &DsseEnvelope,
) -> Result<BehaviorChangeReceipt, AttestError> {
    if envelope.payload_type != RECEIPT_PAYLOAD_TYPE {
        return Err(AttestError::UnexpectedPayloadType(
            envelope.payload_type.clone(),
        ));
    }
    let payload_bytes = BASE64.decode(&envelope.payload)?;
    let receipt: BehaviorChangeReceipt = serde_json::from_slice(&payload_bytes)?;
    Ok(receipt)
}

/// Append a tamper-evident hash-chained entry to a local JSONL audit ledger.
pub fn append_ledger_entry(
    ledger_path: &Path,
    envelope: &DsseEnvelope,
    receipt: &BehaviorChangeReceipt,
) -> Result<AuditLedgerEntry, AttestError> {
    let mut seq = 1u64;
    let mut prev_hash = "0".repeat(64);

    if ledger_path.exists() {
        let content = fs::read_to_string(ledger_path)?;
        let last_line = content.lines().rev().find(|l| !l.trim().is_empty());
        if let Some(line) = last_line {
            let last: AuditLedgerEntry = serde_json::from_str(line)?;
            seq = last.seq + 1;
            prev_hash = last.entry_hash;
        }
    } else if let Some(parent) = ledger_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let env_json = serde_json::to_vec(envelope)?;
    let receipt_sha256 = sha256_hex_bytes(&env_json);
    let timestamp = Utc::now();
    let decision = format!("{:?}", receipt.diff.decision).to_ascii_uppercase();
    let signer_key_ids: Vec<String> = envelope.signatures.iter().map(|s| s.keyid.clone()).collect();

    let entry_hash = compute_ledger_hash(
        seq,
        &timestamp,
        &prev_hash,
        &receipt_sha256,
        &receipt.diff.target_name,
        &decision,
        receipt.diff.risk_score,
        &signer_key_ids,
    );

    let entry = AuditLedgerEntry {
        seq,
        timestamp,
        prev_hash,
        entry_hash,
        receipt_sha256,
        target_name: receipt.diff.target_name.clone(),
        candidate_version: receipt.diff.candidate_version.clone(),
        decision,
        risk_score: receipt.diff.risk_score,
        risk_grade: receipt.diff.risk_grade.clone(),
        signer_key_ids,
    };

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(ledger_path)?;
    writeln!(file, "{}", serde_json::to_string(&entry)?)?;

    Ok(entry)
}

/// Verify the cryptographic hash-chain integrity of an entire JSONL audit ledger.
pub fn verify_ledger(ledger_path: &Path) -> Result<Vec<AuditLedgerEntry>, AttestError> {
    let content = fs::read_to_string(ledger_path)?;
    let mut entries = Vec::new();
    let mut expected_prev = "0".repeat(64);

    for (idx, line) in content.lines().filter(|l| !l.trim().is_empty()).enumerate() {
        let expected_seq = (idx as u64) + 1;
        let entry: AuditLedgerEntry = serde_json::from_str(line)?;
        if entry.seq != expected_seq {
            return Err(AttestError::LedgerTampered {
                seq: entry.seq,
                reason: format!("expected sequence {expected_seq}, got {}", entry.seq),
            });
        }
        if entry.prev_hash != expected_prev {
            return Err(AttestError::LedgerTampered {
                seq: entry.seq,
                reason: "prev_hash chain broken".to_string(),
            });
        }
        let recomputed = compute_ledger_hash(
            entry.seq,
            &entry.timestamp,
            &entry.prev_hash,
            &entry.receipt_sha256,
            &entry.target_name,
            &entry.decision,
            entry.risk_score,
            &entry.signer_key_ids,
        );
        if recomputed != entry.entry_hash {
            return Err(AttestError::LedgerTampered {
                seq: entry.seq,
                reason: "entry_hash digest mismatch (tampered record)".to_string(),
            });
        }
        expected_prev = entry.entry_hash.clone();
        entries.push(entry);
    }

    Ok(entries)
}

#[allow(clippy::too_many_arguments)]
fn compute_ledger_hash(
    seq: u64,
    timestamp: &DateTime<Utc>,
    prev_hash: &str,
    receipt_sha256: &str,
    target_name: &str,
    decision: &str,
    risk_score: u8,
    signer_key_ids: &[String],
) -> String {
    let canonical = format!(
        "{seq}|{}|{prev_hash}|{receipt_sha256}|{target_name}|{decision}|{risk_score}|{}",
        timestamp.to_rfc3339(),
        signer_key_ids.join(",")
    );
    sha256_hex_bytes(canonical.as_bytes())
}

fn sha256_hex_bytes(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Emit a valid CycloneDX 1.5 JSON SBOM for a scanned or diffed desktop bundle snapshot.
pub fn emit_cyclonedx_1_5(snapshot: &BundleSnapshot) -> Value {
    let mut components = Vec::new();

    for asar in &snapshot.asar_reports {
        components.push(json!({
            "type": "application",
            "name": asar.archive_name,
            "version": asar.detected_package_version.as_deref().unwrap_or("unknown"),
            "hashes": [{ "alg": "SHA-256", "content": asar.archive_sha256 }],
            "properties": [
                { "name": "aegis:total_files", "value": asar.total_files.to_string() },
                { "name": "aegis:high_entropy_blobs", "value": asar.high_entropy_blobs.len().to_string() }
            ]
        }));
    }

    for bin in &snapshot.native_binaries {
        components.push(json!({
            "type": "library",
            "name": bin.name,
            "hashes": [{ "alg": "SHA-256", "content": bin.sha256 }],
            "properties": [
                { "name": "aegis:binary_format", "value": format!("{:?}", bin.format) },
                { "name": "aegis:pie_or_aslr", "value": bin.hardening.pie_or_aslr.to_string() },
                { "name": "aegis:nx_or_dep", "value": bin.hardening.nx_or_dep.to_string() },
                { "name": "aegis:sensitive_markers", "value": bin.sensitive_markers_found.join(",") }
            ]
        }));
    }

    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": Utc::now().to_rfc3339(),
            "tools": [{
                "vendor": "Aegis-Gate",
                "name": "aegis-gate",
                "version": env!("CARGO_PKG_VERSION")
            }],
            "component": {
                "type": "application",
                "name": snapshot.target_name,
                "version": snapshot.version.as_deref().unwrap_or("unknown")
            }
        },
        "components": components
    })
}

/// Emit a valid SARIF 2.1.0 JSON document from policy findings (with native suppression support for waived findings).
pub fn emit_sarif_2_1_0(findings: &[PolicyFinding]) -> Value {
    let mut rules_map: BTreeMap<String, Value> = BTreeMap::new();
    let mut results = Vec::with_capacity(findings.len());

    for f in findings {
        rules_map.entry(f.rule_id.clone()).or_insert_with(|| {
            json!({
                "id": f.rule_id,
                "name": f.title,
                "shortDescription": { "text": f.title },
                "properties": {
                    "tags": f.compliance_tags
                }
            })
        });

        let level = match f.severity {
            FindingSeverity::Critical | FindingSeverity::High => "error",
            FindingSeverity::Medium => "warning",
            FindingSeverity::Low => "note",
        };

        let mut result_obj = json!({
            "ruleId": f.rule_id,
            "level": level,
            "message": { "text": f.detail },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": f.artifact_path
                    }
                }
            }],
            "properties": {
                "complianceControls": f.compliance_tags
            }
        });

        if let Some(ref ticket) = f.waived_by_ticket {
            result_obj["suppressions"] = json!([{
                "kind": "external",
                "status": "accepted",
                "justification": format!("Waived by approved policy ticket {ticket}")
            }]);
        }

        results.push(result_obj);
    }

    let rules: Vec<Value> = rules_map.into_values().collect();

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "aegis-gate",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/aegis-gate/aegis-gate",
                    "rules": rules
                }
            },
            "results": results
        }]
    })
}
