# Security

Aegis Gate measures software it is pointed at. It does not take custody of that software.

## Reporting

Report a vulnerability privately to the repository owner. Please include the crate, a minimal input that reproduces the issue, and whether the bug breaks the read-only invariant, the DSSE verification rules, or the ledger hash chain. Give a reasonable window before any public write-up.

## What this project promises

- Inspection of ASAR archives and native binaries is read-only. A bug that writes, patches, or re-signs a target is a vulnerability.
- DSSE verification must fail closed: verification rejects unknown payload types and a short quorum. Pass the signer policy and all relevant public keys to check for revoked signers.
- `ledger-verify` checks sequence numbers, previous hashes and covered fields. Retain an independent trusted head to detect suffix deletion or a complete rewrite.
- Private keys (`aegis.key`) are never logged, never embedded in receipts, and never required by the verifier.

## What it does not promise

The tool does not attest the host it runs on. A compromised runner can lie about the bytes it hashed. Hold signing keys offline from the build that produced the candidate, and treat a receipt as evidence only of what that binary actually measured.

## Secrets in policy and CI

`sign-key` in the GitHub Action is a path to a key supplied by the runner. Do not commit `aegis.key`, and do not place private key material in `policy.toml`. Public keys, receipts, SARIF, and the SBOM are the artifacts that should leave the machine.

## Console

Treat imported reports as untrusted. Use public verification keys only. Obtain keys independently of the receipt and check the decision and freshness separately. The sample signing and ledger tools demonstrate local checks. Do not grant access or push a fleet update based on the browser display alone.
