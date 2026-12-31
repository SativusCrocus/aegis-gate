export type PolicyDraft = {
  mode: "enforce" | "audit";
  quorum: number;
  grace: number;
  minVersion: string;
  growthKb: number;
  endpoints: string;
  blockEntropy: boolean;
  mcpSecrets: boolean;
  mcpExec: boolean;
  waiver: boolean;
  waiverRule: string;
  waiverTicket: string;
  waiverApprover: string;
  waiverExpires: string;
};

export const DEFAULT_POLICY: PolicyDraft = {
  mode: "enforce",
  quorum: 2,
  grace: 72,
  minVersion: "20.3155.1",
  growthKb: 250,
  endpoints:
    "anthropic.com, claude.ai, openai.com, chatgpt.com, cursor.sh, cursor.com, x.ai, codeium.com, windsurf.com",
  blockEntropy: true,
  mcpSecrets: true,
  mcpExec: true,
  waiver: false,
  waiverRule: "AEGIS-ASAR-GATE-001",
  waiverTicket: "",
  waiverApprover: "",
  waiverExpires: "",
};

function validFields(version: string, hosts: string) {
  return (
    /^(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})$/.test(version) &&
    hosts.split(",").every(
      (h) =>
        h.trim().length <= 253 &&
        h
          .trim()
          .split(".")
          .every((l) => /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/i.test(l)),
    )
  );
}
export function renderPolicy(draft: PolicyDraft): string {
  if (
    !validFields(draft.minVersion, draft.endpoints) ||
    !Number.isInteger(draft.quorum) ||
    draft.quorum < 1 ||
    draft.quorum > 5 ||
    !Number.isInteger(draft.grace) ||
    draft.grace < 0 ||
    draft.grace > 8760 ||
    !Number.isSafeInteger(draft.growthKb) ||
    draft.growthKb < 1
  )
    return "";
  if (
    draft.waiver &&
    (!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(draft.waiverExpires) ||
      !(Date.parse(draft.waiverExpires) > Date.now()) ||
      ![draft.waiverRule, draft.waiverTicket, draft.waiverApprover].every((v) =>
        /^[\w@.+-]{1,150}$/.test(v),
      ))
  )
    return "";
  const endpoints = draft.endpoints
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean)
    .map((item) => `  "${item}",`)
    .join("\n");
  const waiver = draft.waiver
    ? `
[[waivers]]
rule_id = "${draft.waiverRule}"
artifact_pattern = "app.asar"
ticket_id = "${draft.waiverTicket}"
approved_by = "${draft.waiverApprover}"
expires_at = "${draft.waiverExpires}"
reason = "Approved time-bound exception"
`
    : "";
  return `schema_version = "1.0"
mode = "${draft.mode}"
grace_window_hours = ${draft.grace}
min_quorum_signers = ${draft.quorum}
allowed_signers = []
min_allowed_version = "${draft.minVersion}"

require_electron_fuses = [
  "EnableCookieEncryption",
  "EnableEmbeddedAsarIntegrityValidation",
  "OnlyLoadAppFromAsar",
]

forbid_electron_fuses = [
  "RunAsNode",
  "EnableNodeOptionsEnvironmentVariable",
  "EnableNodeCliInspectArguments",
]

block_new_high_entropy_blobs = ${draft.blockEntropy}
max_unexplained_native_addon_growth_kb = ${draft.growthKb}

forbid_new_native_imports_or_markers = [
  "IORegistryEntrySearchCFProperty",
  "SecKeyCreateRandomKey",
  "proc_pidinfo",
  "getifaddrs",
  "CryptUnprotectData",
  "PCP_EKPUB",
  "PCP_SRKPUB",
  "swift_addon.node",
]

allowed_first_party_endpoints = [
${endpoints}
]

[mcp_guardrails]
forbid_plaintext_env_secrets = ${draft.mcpSecrets}
forbid_unvetted_workspace_mcp_commands = ${draft.mcpExec}
allowed_mcp_commands = ["uvx", "docker"]
forbidden_env_patterns = [
  "AWS_*",
  "GITHUB_TOKEN",
  "NPM_TOKEN",
  "ANTHROPIC_API_KEY",
  "OPENAI_API_KEY",
  "SLACK_TOKEN",
  "STRIPE_SECRET_KEY",
]
${waiver}`;
}

export type MdmTarget = {
  slug: string;
  name: string;
  bundle: string;
  reg: string;
  dir: string;
  domains: string;
};

export const MDM_TARGETS: MdmTarget[] = [
  {
    slug: "claude_desktop",
    name: "Claude Desktop",
    bundle: "com.anthropic.claudefordesktop",
    reg: "HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Anthropic\\ClaudeDesktop",
    dir: "/etc/aegis-gate/policies/claude-desktop",
    domains: "claude.ai, api.anthropic.com",
  },
  {
    slug: "grok_build_cursor",
    name: "Grok Build / Cursor",
    bundle: "com.todesktop.230313mzl4w4u92",
    reg: "HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Cursor\\GrokBuild",
    dir: "/etc/aegis-gate/policies/grok-build-cursor",
    domains: "cursor.sh, cursor.com, x.ai",
  },
  {
    slug: "chatgpt_codex_desktop",
    name: "ChatGPT / Codex Desktop",
    bundle: "com.openai.chat",
    reg: "HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\OpenAI\\ChatGPTDesktop",
    dir: "/etc/aegis-gate/policies/chatgpt-codex",
    domains: "chatgpt.com, openai.com",
  },
  {
    slug: "devin_desktop_windsurf",
    name: "Devin Desktop / Windsurf",
    bundle: "com.exafunction.windsurf",
    reg: "HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Cognition\\Windsurf",
    dir: "/etc/aegis-gate/policies/devin-windsurf",
    domains: "windsurf.com, codeium.com",
  },
  {
    slug: "goose",
    name: "Goose",
    bundle: "com.electron.goose",
    reg: "HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Block\\Goose",
    dir: "/etc/aegis-gate/policies/goose",
    domains: "localhost",
  },
];

export function renderMdm(
  target: MdmTarget,
  minVersion: string,
  domainsRaw: string,
) {
  if (!validFields(minVersion, domainsRaw)) return null;
  const domains = domainsRaw
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
  const macos = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadUUID</key><string>${crypto.randomUUID()}</string>
      <key>PayloadVersion</key><integer>1</integer>
      <key>PayloadType</key><string>${target.bundle}</string>
      <key>PayloadIdentifier</key><string>io.aegisgate.mdm.${target.slug}.policy</string>
      <key>disableAutoUpdates</key><true/>
      <key>SUEnableAutomaticChecks</key><false/>
      <key>MinAllowedVersion</key><string>${minVersion}</string>
      <key>AllowedDomains</key>
      <array>
${domains.map((domain) => `        <string>${domain}</string>`).join("\n")}
      </array>
    </dict>
  </array>
  <key>PayloadType</key><string>Configuration</string>
  <key>PayloadScope</key><string>System</string>
  <key>PayloadUUID</key><string>${crypto.randomUUID()}</string>
  <key>PayloadIdentifier</key><string>io.aegisgate.mdm.${target.slug}</string>
  <key>PayloadVersion</key><integer>1</integer>
</dict>
</plist>`;
  const windows = `Windows Registry Editor Version 5.00

; Aegis Gate MDM update lock (${target.name})
[${target.reg}]
"disableAutoUpdates"=dword:00000001
"MinAllowedVersion"="${minVersion}"
"AllowedDomains"="${domains.join(",")}"
"EnforcedBy"="aegis-gate"
`;
  const linux = JSON.stringify(
    {
      schemaVersion: "1.0",
      enforcedBy: "aegis-gate",
      target: target.slug,
      displayName: target.name,
      disableAutoUpdates: true,
      minAllowedVersion: minVersion,
      allowedDomains: domains,
      policyDirectory: target.dir,
    },
    null,
    2,
  );
  return { macos, windows, linux };
}

export const RUNBOOK = `cargo build --locked --release -p aegis-cli

./target/release/aegis-gate scan --auto-discover \\
  --json-report ./ai-posture.json \\
  --sarif ./aegis.sarif \\
  --sbom ./ai-fleet.cdx.json

./target/release/aegis-gate keygen --out-dir ./keys/appsec
./target/release/aegis-gate keygen --out-dir ./keys/release

./target/release/aegis-gate diff \\
  --baseline /path/to/vN-1 \\
  --candidate /path/to/vN \\
  --policy ./policy.toml \\
  --sign-key ./keys/appsec/aegis.key \\
  --out ./receipt.json \\
  --sarif ./diff.sarif \\
  --sbom ./candidate.cdx.json \\
  --ledger ./audit-ledger.jsonl

./target/release/aegis-gate cosign \\
  --receipt ./receipt.json \\
  --sign-key ./keys/release/aegis.key

./target/release/aegis-gate verify \\
  --receipt ./receipt.json \\
  --pubkey ./keys/appsec/aegis.pub \\
  --pubkey ./keys/release/aegis.pub \\
  --policy ./policy.toml --min-signers 2 \\
  --require-allow

./target/release/aegis-gate ledger-verify --ledger ./audit-ledger.jsonl

./target/release/aegis-gate mdm-lock \\
  --target claude_desktop \\
  --min-version 20.3155.2 \\
  --out-dir ./mdm/`;
