# Aegis Gate

**Pre-execution admission for AI desktop updates.**

Aegis Gate is a zero-cloud, single-binary Rust workspace. It inspects an update to Claude Desktop, Grok Build (Cursor), ChatGPT / Codex, Devin Desktop (Windsurf), or Goose **before anything executes**. The inspection is strictly read-only: no extraction to disk, no patching, no re-signing. Apple Gatekeeper notarization and the macOS Keychain `safeStorage` ACL are left alone.

If the candidate is clean, two people sign a DSSE receipt and the fleet may move. If it is not, enforce mode exits `2` and the update does not ship.

[![License](https://img.shields.io/badge/license-Apache--2.0-8d4528)](LICENSE)
[![CI](https://github.com/SativusCrocus/aegis-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/SativusCrocus/aegis-gate/actions/workflows/ci.yml)

## What it decides

| Question | How the gate answers |
| --- | --- |
| Did a new opaque blob appear? | In-memory ASAR parse, SHA-256 integrity, Shannon entropy. `H > 7.5` is opaque. |
| Are the Electron fuses still closed? | Wire sentinel `dL7p`. `RunAsNode` off. Embedded ASAR integrity on. |
| What changed in the native binary? | Mach-O, PE, and ELF via `goblin`. Hardening, sensitive imports, addon growth. |
| Is this a rollback? | Semver inversion against the baseline and `min_allowed_version`. |
| Who approved it? | Ed25519 DSSE v1, M-of-N quorum, revocation fail-closed. |
| Can the record be edited later? | Hash-chained `audit-ledger.jsonl`. `ledger-verify` replays every link. |
| Will the fleet stay on the floor? | macOS profile, Windows `.reg`, Linux managed settings, Jamf / Intune / FleetDM manifest. |

Exit `0` admits (or the command succeeded). Exit `1` is an operational or cryptographic failure. Exit `2` is a denial in enforce mode — the code CI should fail on.

## Corridor

```mermaid
flowchart LR
  A[Discover] --> B[Unpack ASAR]
  B --> C[Electron fuses]
  C --> D[Native inspect]
  D --> E[Behavioral diff]
  E --> F[policy.toml]
  F --> G[M-of-N DSSE]
  G --> H[Hash-chained ledger]
  H --> I[MDM lock]
```

Every station is read-only. The candidate is not written out at any of them.

| Crate | Responsibility |
| --- | --- |
| `crates/unpack-core` | Chromium Pickle ASAR parser, parallel scan, integrity block, entropy, fuse sentinel, fleet discovery. |
| `crates/native-inspect` | Mach-O / PE / ELF imports, exports, section entropy, PIE, NX, RELRO, CFG, code signature, sensitive APIs. |
| `crates/diff-policy` | `policy.toml` v1, risk score and A–F grade, grace window, waivers, MCP guardrails, MDM lock generators. |
| `crates/attest-verify` | Offline Ed25519 DSSE, quorum and revocation, hash-chained ledger, CycloneDX 1.5 SBOM, SARIF 2.1.0. |
| `crates/aegis-cli` | One binary: `keygen`, `scan`, `diff`, `cosign`, `verify`, `ledger-verify`, `mdm-lock`, plus standalone inspect commands. |

The formal wire formats, PAE, fuse layout, and ledger hash are in [SPEC.md](SPEC.md).

## Quick start

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release -p aegis-cli
```

```bash
./target/release/aegis-gate keygen --out-dir ./keys/appsec
./target/release/aegis-gate keygen --out-dir ./keys/release

./target/release/aegis-gate diff \
  --baseline /path/to/vN-1 \
  --candidate /path/to/vN \
  --policy ./policy.toml \
  --sign-key ./keys/appsec/aegis.key \
  --out ./receipt.json \
  --sarif ./diff.sarif \
  --sbom ./candidate.cdx.json \
  --ledger ./audit-ledger.jsonl

./target/release/aegis-gate cosign \
  --receipt ./receipt.json \
  --sign-key ./keys/release/aegis.key

./target/release/aegis-gate verify \
  --receipt ./receipt.json \
  --pubkey ./keys/appsec/aegis.pub \
  --pubkey ./keys/release/aegis.pub \
  --min-signers 2 \
  --policy ./policy.toml \
  --require-allow

./target/release/aegis-gate ledger-verify --ledger ./audit-ledger.jsonl
```

A posture scan of whatever is already installed, still read-only:

```bash
./target/release/aegis-gate scan --auto-discover \
  --json-report ./ai-posture.json \
  --sarif ./aegis.sarif \
  --sbom ./ai-fleet.cdx.json
```

Hold the fleet at a version floor:

```bash
./target/release/aegis-gate mdm-lock \
  --target claude_desktop \
  --min-version 20.3155.2 \
  --out-dir ./mdm
```

Targets: `claude_desktop`, `grok_build_cursor`, `chatgpt_codex_desktop`, `devin_desktop_windsurf`, `goose`.

## Policy

`policy.toml` is the contract. The checked-in file is enforce mode, a 72-hour grace window, quorum of 2, and a version floor. Waivers are explicit `[[waivers]]` entries with a ticket, an approver, and an expiry. When the expiry passes, the rule arms again by itself.

MCP guardrails refuse plaintext cloud and model-provider secrets, and they refuse workspace `.mcp.json` commands that are not on the allowlist.

Do not commit `aegis.key`. Public keys and receipts are the artifacts that travel. Private keys stay with the signer.

## GitHub Action

Write the signing key to a file the runner owns. Do not echo it into the log.

```yaml
- name: Materialize signing key
  run: printf '%s\n' "$AEGIS_SIGN_KEY" > "$RUNNER_TEMP/aegis.key"
  env:
    AEGIS_SIGN_KEY: ${{ secrets.AEGIS_SIGN_KEY }}

- uses: SativusCrocus/aegis-gate@main
  with:
    mode: diff
    baseline: ./baseline
    candidate: ./candidate
    policy: ./policy.toml
    sign-key: ${{ runner.temp }}/aegis.key
    receipt: ./aegis-receipt.json
    sarif-out: ./aegis-gate.sarif
```

Upload `aegis-gate.sarif` to code scanning if you want the findings in the pull request. A denial in enforce mode is exit code 2, which fails the job.

## Container

The `Dockerfile` builds the release binary with a thin LTO profile (`panic = abort`, symbols stripped). It does not add a network client. There is nothing to phone home with.

## Compliance mapping

Receipts carry `SOC2:CC6.8`, `SOC2:CC8.1`, `ISO27001:A.5.22`, and `ISO27001:A.8.19`. The ledger is the evidence trail: each line commits to the previous line, the receipt hash, the decision, and the signer key ids. `aegis-gate ledger-verify` is the replay.

## Threat model, in one paragraph

The attacker is an update, or a diff against the last admitted update, that introduces an opaque payload, a weakened Electron fuse, a native collection API, a rollback, an off-list endpoint, or an MCP config holding a live secret. Aegis Gate assumes the binary you point it at is the binary you intend to measure, and it assumes the Ed25519 private keys are held by the people named in policy. It does not attest the machine it runs on, and it does not replace application-layer authorization inside the desktop client.

## License

Apache-2.0. See [LICENSE](LICENSE).
