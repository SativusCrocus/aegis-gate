# Aegis-Gate Formal Specification (v1.0)

## 1. Threat Model & Read-Only Invariant
`aegis-gate` inspects AI desktop client update payloads (`app.asar`, `ion-dist.asar`, Electron host executables, native `.node`/`.dylib`/`.dll`/`.so` addons, and MCP config files) **strictly read-only** prior to execution or MDM deployment. It never modifies, extracts to disk, patches, or re-signs target binaries, preserving Apple Gatekeeper notarization and macOS Keychain `safeStorage` ACLs.

## 2. Chromium Pickle ASAR Wire Specification (`unpack-core::asar`)
- Bytes `0..4`: `u32le pickle_size_1` (MUST equal `4`).
- Bytes `4..8`: `u32le header_size` (MUST be `<= 64 MiB`).
- Bytes `8..12`: `u32le header_object_size`.
- Bytes `12..16`: `u32le json_string_len`.
- Bytes `16..(16 + json_string_len)`: UTF-8 JSON index containing root `"files"` map.
- `base_data_offset = 8 + header_size` (checked `16 + json_string_len <= base_data_offset <= archive_len`).
- Path safety: entry names containing `..`, `.`, `/`, `\`, or `\0` are rejected (`UnsafeEntryPath`); nesting depth is capped at `64` (`MaxDepthExceeded`).
- Every packed file slice is bounds-checked (`base_data_offset + offset + size <= archive_len`), verified against its embedded ASAR v2 `integrity.hash` (SHA-256) when present, and scored with exact byte-histogram Shannon entropy:
  $$H = -\sum_{i=0}^{255} p_i \log_2(p_i), \quad p_i = \frac{\text{count}_i}{N}$$
  Blobs with $H > 7.5$ bits/byte are flagged as opaque high-entropy payloads.

## 3. `@electron/fuses` Wire Sentinel (`unpack-core::fuses`)
Scans executable bytes for either the full 20-byte Electron sentinel (`dL7pKGNSNz7963[TCqu@`) or compact wire prefix (`dL7p`) followed by:
- 1-byte wire version (`0x01` or `0x02`)
- 1-byte fuse count (`6..=32`)
- `count` ASCII state bytes (`'0'` = disabled, `'1'` = enabled, `'r'` = removed):
  0. `RunAsNode` (MUST be `'0'`)
  1. `EnableCookieEncryption`
  2. `EnableNodeOptionsEnvironmentVariable`
  3. `EnableNodeCliInspectArguments` (MUST be `'0'`)
  4. `EnableEmbeddedAsarIntegrityValidation` (MUST be `'1'`)
  5. `OnlyLoadAppFromAsar`

## 4. DSSE v1 In-Toto Attestation & M-of-N Quorum (`attest-verify`)
- `payloadType`: `"application/vnd.aegisgate.behavior-diff+json;v=1"`
- Pre-Authentication Encoding (PAE):
  ```text
  PAE(type, payload) = "DSSEv1 " || len(type) || " " || type || " " || len(payload) || " " || payload
  ```
- Signature algorithm: Ed25519 (`ed25519-dalek` / WebCrypto `Ed25519`), `keyid = hex(SHA-256(pubkey_32bytes))[0..16]`.
- Quorum & Revocation: `verify_envelope_with_policy` counts distinct trusted keys that validly sign `PAE(type, payload)`, rejects any signer in `revoked_signers` immediately (`SignerRevoked`), enforces `allowed_signers` when non-empty, and requires `verified_count >= min_quorum_signers`.

## 5. Tamper-Evident Hash-Chained Audit Ledger
Each line in `audit-ledger.jsonl` links to the previous entry via:
```text
entry_hash = hex(SHA-256(
  "{seq}|{timestamp_rfc3339}|{prev_hash}|{receipt_sha256}|{target_name}|{decision}|{risk_score}|{signer_key_ids}"
))
```
with genesis `prev_hash = "0" * 64`. `aegis-gate ledger-verify` replays and validates every link from `seq = 1`.

## 6. CLI Exit Code Contract
- `0`: Gate passed (`ALLOW`, `AUDIT_WARN`, `GRACE_PERIOD_ALLOW`) or verification/command succeeded.
- `1`: Operational, I/O, parse, revocation, quorum, or cryptographic verification error.
- `2`: Admission gate returned `DENY` in `enforce` mode (blocking CI/MDM rollout).
