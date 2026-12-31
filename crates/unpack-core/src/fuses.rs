use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use thiserror::Error;

/// Compact wire sentinel prefix (`dL7p`) per `@electron/fuses`.
pub const FUSE_WIRE_PREFIX: &[u8] = b"dL7p";

/// Full 20-byte Electron runtime sentinel (`dL7pKGNSNz7963[TCqu@`).
pub const FUSE_FULL_SENTINEL: &[u8] = b"dL7pKGNSNz7963[TCqu@";

#[derive(Debug, Error)]
pub enum FuseError {
    #[error("I/O error reading executable for Electron fuses: {0}")]
    Io(#[from] std::io::Error),
    #[error("Electron fuse wire sentinel (dL7p) not found in binary")]
    SentinelNotFound,
    #[error("Malformed Electron fuse sentinel at offset {offset}: {reason}")]
    MalformedSentinel { offset: usize, reason: String },
}

#[derive(Debug, Error, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[error("FusePolicyViolation: {violations:?}")]
pub struct FusePolicyViolation {
    pub violations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ElectronFuses {
    pub sentinel_offset: usize,
    pub wire_version: u8,
    pub fuse_count: u8,
    pub run_as_node: bool,
    pub enable_cookie_encryption: bool,
    pub enable_node_options_environment_variable: bool,
    pub enable_node_cli_inspect_arguments: bool,
    pub enable_embedded_asar_integrity_validation: bool,
    pub only_load_app_from_asar: bool,
    pub raw_flags: String,
}

impl ElectronFuses {
    /// Enforce baseline security admission rules:
    /// fails (`FusePolicyViolation`) if:
    /// - `RunAsNode == true`
    /// - `EnableNodeCliInspectArguments == true`
    /// - `EnableEmbeddedAsarIntegrityValidation == false`
    pub fn validate_admission(&self) -> Result<(), FusePolicyViolation> {
        let mut violations = Vec::new();
        if self.run_as_node {
            violations.push("RunAsNode is enabled (must be disabled)".to_string());
        }
        if self.enable_node_cli_inspect_arguments {
            violations.push("EnableNodeCliInspectArguments is enabled (must be disabled)".to_string());
        }
        if !self.enable_embedded_asar_integrity_validation {
            violations.push(
                "EnableEmbeddedAsarIntegrityValidation is disabled (must be enabled)".to_string(),
            );
        }
        if violations.is_empty() {
            Ok(())
        } else {
            Err(FusePolicyViolation { violations })
        }
    }

    /// Look up a fuse state by canonical Electron fuse name.
    pub fn get_by_name(&self, name: &str) -> Option<bool> {
        match name {
            "RunAsNode" => Some(self.run_as_node),
            "EnableCookieEncryption" => Some(self.enable_cookie_encryption),
            "EnableNodeOptionsEnvironmentVariable" => {
                Some(self.enable_node_options_environment_variable)
            }
            "EnableNodeCliInspectArguments" => Some(self.enable_node_cli_inspect_arguments),
            "EnableEmbeddedAsarIntegrityValidation" => {
                Some(self.enable_embedded_asar_integrity_validation)
            }
            "OnlyLoadAppFromAsar" => Some(self.only_load_app_from_asar),
            _ => None,
        }
    }
}

/// Read-only inspection of an executable file for its `@electron/fuses` wire sentinel.
pub fn inspect_fuses_file(path: &Path) -> Result<ElectronFuses, FuseError> {
    let bytes = fs::read(path)?;
    decode_electron_fuses(&bytes)
}

/// Scan raw executable bytes for the `@electron/fuses` wire sentinel:
/// matches both full Electron sentinel (`dL7pKGNSNz7963[TCqu@`) and compact wire sentinel (`dL7p`)
/// followed by version byte (`0x01`/`0x02`), fuse count byte (`>= 6`), and ASCII `'0'`/`'1'`/`'r'` flags.
pub fn decode_electron_fuses(bytes: &[u8]) -> Result<ElectronFuses, FuseError> {
    let mut i = 0usize;
    while i + FUSE_WIRE_PREFIX.len() + 2 <= bytes.len() {
        if &bytes[i..i + FUSE_WIRE_PREFIX.len()] == FUSE_WIRE_PREFIX {
            // Check full 20-byte Electron sentinel first, then compact 4-byte wire sentinel.
            let payload_start = if bytes[i..].starts_with(FUSE_FULL_SENTINEL) {
                i + FUSE_FULL_SENTINEL.len()
            } else {
                i + FUSE_WIRE_PREFIX.len()
            };

            if payload_start + 2 <= bytes.len() {
                let version = bytes[payload_start];
                let count = bytes[payload_start + 1];
                if (version == 0x01 || version == 0x02) && (6..=32).contains(&count) {
                    let flags_start = payload_start + 2;
                    let flags_end = flags_start + (count as usize);
                    if flags_end <= bytes.len() {
                        let flag_slice = &bytes[flags_start..flags_end];
                        if flag_slice
                            .iter()
                            .all(|&b| b == b'0' || b == b'1' || b == b'r')
                        {
                            let raw_flags = String::from_utf8_lossy(flag_slice).into_owned();
                            return Ok(ElectronFuses {
                                sentinel_offset: i,
                                wire_version: version,
                                fuse_count: count,
                                run_as_node: flag_slice[0] == b'1',
                                enable_cookie_encryption: flag_slice[1] == b'1',
                                enable_node_options_environment_variable: flag_slice[2] == b'1',
                                enable_node_cli_inspect_arguments: flag_slice[3] == b'1',
                                enable_embedded_asar_integrity_validation: flag_slice[4] == b'1',
                                only_load_app_from_asar: flag_slice[5] == b'1',
                                raw_flags,
                            });
                        }
                    }
                }
            }
        }
        i += 1;
    }

    Err(FuseError::SentinelNotFound)
}

/// Build an exact `@electron/fuses` wire sentinel byte sequence for deterministic test fixtures.
pub fn build_fuse_sentinel(version: u8, flags: &[bool], use_full_sentinel: bool) -> Vec<u8> {
    let mut out = Vec::new();
    if use_full_sentinel {
        out.extend_from_slice(FUSE_FULL_SENTINEL);
    } else {
        out.extend_from_slice(FUSE_WIRE_PREFIX);
    }
    out.push(version);
    out.push(flags.len() as u8);
    for &enabled in flags {
        out.push(if enabled { b'1' } else { b'0' });
    }
    out
}
