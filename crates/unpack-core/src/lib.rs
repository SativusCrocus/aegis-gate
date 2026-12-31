pub mod asar;
pub mod discovery;
pub mod fuses;

use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

/// Compute lowercase hex-encoded SHA-256 digest of a byte slice.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Compute exact byte-histogram Shannon entropy:
/// `H = -sum(p_i * log2(p_i))` in bits per byte (range `[0.0, 8.0]`).
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0f64;
    for &count in &counts {
        if count > 0 {
            let p = (count as f64) / len;
            entropy -= p * p.log2();
        }
    }
    if entropy.abs() < 1e-12 {
        0.0
    } else {
        entropy
    }
}

/// Extract version string from a macOS `Info.plist` XML file (`CFBundleShortVersionString` or `CFBundleVersion`).
pub fn extract_info_plist_version(path: &Path) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    extract_plist_key_string(&text, "CFBundleShortVersionString")
        .or_else(|| extract_plist_key_string(&text, "CFBundleVersion"))
}

fn extract_plist_key_string(xml: &str, key: &str) -> Option<String> {
    let needle = format!("<key>{key}</key>");
    let pos = xml.find(&needle)?;
    let rest = &xml[pos + needle.len()..];
    let start_tag = rest.find("<string>")?;
    let after_start = &rest[start_tag + "<string>".len()..];
    let end_tag = after_start.find("</string>")?;
    let val = after_start[..end_tag].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

/// Scan raw bytes for embedded `https://` URLs using a zero-regex deterministic byte scanner.
pub fn extract_https_urls(data: &[u8]) -> Vec<String> {
    const PREFIX: &[u8] = b"https://";
    let mut urls = BTreeSet::new();
    let mut i = 0usize;
    while i + PREFIX.len() < data.len() {
        if &data[i..i + PREFIX.len()] == PREFIX {
            let mut end = i + PREFIX.len();
            while end < data.len() && is_url_byte(data[end]) {
                end += 1;
            }
            if end > i + PREFIX.len() + 3 {
                if let Ok(raw) = std::str::from_utf8(&data[i..end]) {
                    let trimmed = raw.trim_end_matches(['.', ',', ';', ':', ')', ']', '}', '\'', '"']);
                    if is_plausible_https_url(trimmed) {
                        urls.insert(trimmed.to_string());
                    }
                }
            }
            i = end;
        } else {
            i += 1;
        }
    }
    urls.into_iter().collect()
}

/// Extract the lowercase host portion from an `https://` URL.
pub fn extract_url_host(url: &str) -> Option<String> {
    let rest = url.strip_prefix("https://")?;
    let host_port = rest.split(['/', '?', '#']).next()?;
    let host = host_port.split('@').next_back()?;
    let host = host.split(':').next()?;
    if host.is_empty() || !host.contains('.') {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

fn is_url_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'-' | b'.' | b'_' | b'~' | b':' | b'/' | b'?' | b'#' | b'@' | b'!' | b'$' | b'&'
                | b'+' | b',' | b';' | b'=' | b'%'
        )
}

fn is_plausible_https_url(url: &str) -> bool {
    let Some(host) = extract_url_host(url) else {
        return false;
    };
    host.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        && !host.starts_with('.')
        && !host.ends_with('.')
}
