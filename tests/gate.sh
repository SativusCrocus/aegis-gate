#!/usr/bin/env bash
set -euo pipefail
gate=target/release/aegis-gate
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/app"
echo '{}' > "$tmp/app/mcp.json"
printf "schema_version='1.0'\nmode='enforce'\nmin_quorum_signers=2\n" > "$tmp/policy.toml"
for i in a b; do "$gate" keygen --out-dir "$tmp/$i"; done
args=(diff --candidate "$tmp/app" --policy "$tmp/policy.toml" --target-name Test)
"$gate" "${args[@]}" --baseline "$tmp/app" --sign-key "$tmp/a/aegis.key" --out "$tmp/base.json"
"$gate" cosign --receipt "$tmp/base.json" --sign-key "$tmp/b/aegis.key"
args+=(--baseline "$tmp/base.json" --out "$tmp/out.json")
if "$gate" "${args[@]}"; then exit 1; fi
args+=(--baseline-pubkey "$tmp/a/aegis.pub")
if "$gate" "${args[@]}"; then exit 1; fi
"$gate" "${args[@]}" --baseline-pubkey "$tmp/b/aegis.pub"
