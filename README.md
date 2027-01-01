[![Aegis Gate — compare desktop releases before rollout](docs/readme-cover.svg)](https://aegis-gate-three.vercel.app/)

<p align="center">
  <a href="https://aegis-gate-three.vercel.app/#gate"><strong>Review a release</strong></a> &nbsp; · &nbsp;
  <a href="https://aegis-gate-three.vercel.app/media/launch.mp4">Watch the launch film</a> &nbsp; · &nbsp;
  <a href="https://aegis-gate-three.vercel.app/media/walkthrough.mp4">Follow the walkthrough</a>
</p>

**Should this desktop update reach the fleet?** Compare the candidate with the last approved build. The Rust CLI inspects archives, Electron settings, native modules and MCP configuration without launching the candidate. Reviewers can sign the resulting receipt before rollout.

[Build the CLI](#build-and-run) · [Policy](#policy) · [GitHub Action](#github-action) · [Trust boundaries](#trust-boundaries) · [Interactive architecture](https://aegis-gate-three.vercel.app/#flow)

<a id="try-it-in-a-minute"></a>

## Review a release in three steps

[![Open the fictional Umber Finch release in Aegis Gate](docs/overview.jpg)](https://aegis-gate-three.vercel.app/#gate)

The browser reads receipts locally. Its four fictional cases use synthetic evidence and temporary signing keys. Use the CLI for real scans and ledger verification. The console leaves installed software and device settings untouched.

1. Open [Admission](https://aegis-gate-three.vercel.app/#gate) and select **Umber Finch**. Filter the six sample findings by severity and inspect the file paths. These examples do not describe actual vendor incidents.
2. Choose **Clean build**, go to [Attest](https://aegis-gate-three.vercel.app/#attest) and select **Sign sample · 2 of 2**. Verify the quorum and test an altered copy. Signing uses temporary demo keys.
3. Open [Controls](https://aegis-gate-three.vercel.app/#controls) and select **Ledger**. Change the second decision to test replay, then restore it. Use the CLI to verify real ledgers.

## Read the decision before rollout

| CLI exit | Meaning for `diff` | Pipeline action |
| --- | --- | --- |
| `0` | `ALLOW`, `AUDIT_WARN` or `GRACE_PERIOD_ALLOW` | For strict rollout, verify the signed receipt and require `ALLOW` |
| `1` | Operational or signature error | Stop and resolve the error |
| `2` | Policy denial | Block rollout and review findings |

## What it decides

| Question | How the gate answers |
| --- | --- |
| Did a new opaque blob appear? | In-memory ASAR parse, SHA-256 integrity, Shannon entropy. `H > 7.5` is opaque. |
| Are the Electron fuses still closed? | Wire sentinel `dL7p`. `RunAsNode` off. Embedded ASAR integrity on. |
| What changed in the native binary? | Mach-O, PE, and ELF via `goblin`. Hardening, sensitive imports, addon growth. |
| Is this a rollback? | Semver inversion against the baseline and `min_allowed_version`. |
| Who approved it? | Ed25519 DSSE v1, distinct trusted signer quorum and policy-based revocation. |
| How do I check the decision history? | Hash-chained `audit-ledger.jsonl`. `ledger-verify` replays every link. |
| Which templates can I generate? | macOS profile, Windows `.reg`, Linux managed settings, Jamf / Intune / FleetDM manifest. |

## Architecture

[![Inspection and comparison lead to policy evaluation, receipt verification and evidence retention](docs/workflow.svg)](https://aegis-gate-three.vercel.app/#flow)

The signed payload records the decision. A signature alone cannot approve a release. Supply the trusted public keys and policy separately. The ledger and fleet templates are optional outputs.

| Crate | Responsibility |
| --- | --- |
| `crates/unpack-core` | Chromium Pickle ASAR parser, parallel scan, integrity block, entropy, fuse sentinel, fleet discovery. |
| `crates/native-inspect` | Mach-O / PE / ELF imports, exports, section entropy, PIE, NX, RELRO, CFG, code signature, sensitive APIs. |
| `crates/diff-policy` | `policy.toml` v1, risk score and A–F grade, grace window, waivers, MCP guardrails, MDM lock generators. |
| `crates/attest-verify` | Offline Ed25519 DSSE, quorum and revocation, hash-chained ledger, CycloneDX 1.5 SBOM, SARIF 2.1.0. |
| `crates/aegis-cli` | Commands include `keygen`, `scan`, `diff`, `cosign`, `verify`, `ledger-verify`, `mdm-lock`, plus standalone inspect commands. |

The formal wire formats, PAE, fuse layout, and ledger hash are in [SPEC.md](SPEC.md).

## Build and run

Use stable Rust and Cargo. The following commands use disposable local keys to demonstrate the flow. Put production signers in separate trust domains. Review the sample version floor and host list in [policy.toml](policy.toml) before running a comparison. Keep reports and keys outside both inspected directories.


```bash
cargo test --locked --workspace
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo build --locked --release -p aegis-cli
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

To use a signed JSON baseline, give `diff` one `--baseline-pubkey` per trusted key and the original `--target-name`. The CLI checks policy quorum, revocation, target and admission before reusing the snapshot. Do not override its baseline version.

For an inventory scan, use the following command. For a per-target SBOM, scan each path separately with `--path`.

```bash
./target/release/aegis-gate scan --auto-discover \
  --json-report ./ai-posture.json \
  --sarif ./aegis.sarif \
  --sbom ./ai-fleet.cdx.json
```

Generate templates and test them in a lab. Enforcement depends on vendor and management platform support.

```bash
./target/release/aegis-gate mdm-lock \
  --target claude_desktop \
  --min-version 20.3155.2 \
  --out-dir ./mdm
```

Supported target names include `claude_desktop`, `grok_build_cursor`, `chatgpt_codex_desktop`, `devin_desktop_windsurf`, `goose`.

## Policy

`policy.toml` is the contract. The checked-in file is enforce mode, a 72-hour grace window, quorum of 2, and a version floor. Waivers are explicit `[[waivers]]` entries with a ticket, an approver, and an expiry. When the expiry passes, the rule arms again by itself.

MCP guardrails flag plaintext cloud and model-provider secrets, and workspace `.mcp.json` commands that are not on the allowlist.

Do not commit `aegis.key`. Public keys and receipts are the artifacts that travel. Private keys stay with the signer.

## Console and deployment

Serve only [web/](web/) over HTTPS or localhost. The checked-in static build needs no backend, API token, database or analytics SDK. The Vercel configuration restricts output to this directory and blocks script connections and framing. For sensitive reports, run a reviewed copy on a trusted machine. The hosted page still requires network access to fetch its assets.

```bash
python3 -m http.server 8080 --bind 127.0.0.1 --directory web
```

Use Node 24 with npm to test and rebuild the React source. The build script uses esbuild 0.28.2. The supplied utility styles are in `web/base.css` and the custom theme is in `web/theme.css`.

```bash
cd console
npm ci --ignore-scripts
npm test
npm run build
```

The console accepts receipts up to 16 MiB and 2,500 findings. Imported data stays unverified until you supply trusted keys in Attest. The browser verifies signatures and basic report consistency. Use CLI verification with `--policy` to apply the allowlist and revocations. Review any grace deadline and the actual build identity before deploying.

## GitHub Action

Pin the action to a reviewed commit and use a trusted runner. This example verifies an existing receipt with two independently provisioned public keys. The consuming workflow supplies the receipt and policy.

```yaml
- uses: SativusCrocus/aegis-gate@9cb048b44eb78c0bf3cc05aeab397da0a994c42a
  with:
    mode: verify
    policy: ./policy.toml
    receipt: ./receipt.json
    pubkey: |
      ./trust/appsec.pub
      ./trust/release.pub
    require-allow: "true"
```

The action also supports `mode: diff`. Keep private keys away from untrusted builds. Use an independent step to upload SARIF or archive the signed envelope.

## Trust boundaries

- Static indicators warrant investigation. High entropy can also come from compression. A signature marker cannot establish the vendor’s identity.
- Inspect only controlled, read-only input directories. Review coverage of unsupported file types, symlinks and missing version or fuse information. Enforce your own artifact identity and freshness checks at deployment.
- Save the ledger head separately in trusted storage. A local hash chain alone cannot prove a complete history. The optional diff ledger records signers at creation, before subsequent cosigning.
- SOC 2 and ISO 27001 identifiers are control mappings. They confer no certification.

[Security reporting](SECURITY.md) · [Wire formats and CLI contract](SPEC.md) · [Container build](Dockerfile) · [Apache 2.0](LICENSE) · [Third-party notices](web/NOTICE.txt)
