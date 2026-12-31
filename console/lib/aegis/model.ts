export const PAYLOAD_TYPE = "application/vnd.aegisgate.behavior-diff+json;v=1";

export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
export type Decision = "ALLOW" | "DENY" | "GRACE_PERIOD_ALLOW" | "AUDIT_WARN";

export type Finding = {
  rule_id: string;
  severity: Severity;
  title: string;
  detail: string;
  artifact_path: string;
  compliance_tags: string[];
  waived_by_ticket?: string;
};

export type EntropyBar = { label: string; h: number; high: boolean };
export type MatrixCell = { k: string; v: string; ok: boolean };

export type EntropyBlob = {
  path: string;
  size: number;
  shannon_entropy: number;
  sha256: string;
};

export type Receipt = {
  sample?: boolean;
  receipt_schema: string;
  issued_at: string;
  compliance_controls: string[];
  diff: {
    target_name: string;
    baseline_version: string;
    candidate_version: string;
    policy_mode: string;
    decision: Decision;
    pass_gate: boolean;
    risk_score: number;
    risk_grade: string;
    active_finding_count: number;
    waived_finding_count: number;
    evaluated_at: string;
    first_seen_at?: string;
    grace_window_hours: number;
    grace_expires_at?: string;
    new_high_entropy_blobs: EntropyBlob[];
    findings: Finding[];
  };
};

export type Scenario = {
  id: string;
  short: string;
  kicker: string;
  title: string;
  blurb: string;
  entropy: EntropyBar[];
  matrix: MatrixCell[];
  receipt: Receipt;
};

export type ViewId = "brief" | "gate" | "flow" | "attest" | "controls";
export type ControlTab = "policy" | "locks" | "ledger" | "operate";

export type Station = {
  id: string;
  index: string;
  title: string;
  crate: string;
  summary: string;
  detail: string;
};

export type TourStep = {
  view: ViewId;
  control?: ControlTab;
  scenario?: string;
  rehearse?: boolean;
  title: string;
  body: string;
};

export type DsseEnvelope = {
  payloadType: string;
  payload: string;
  signatures: { keyid: string; sig: string }[];
};

const CONTROLS = [
  "SOC2:CC6.8",
  "SOC2:CC8.1",
  "ISO27001:A.5.22",
  "ISO27001:A.8.19",
];

function receipt(partial: Receipt["diff"], issued: string): Receipt {
  return {
    receipt_schema: PAYLOAD_TYPE,
    sample: true,
    issued_at: issued,
    compliance_controls: CONTROLS,
    diff: partial,
  };
}

export const SCENARIOS: Scenario[] = [
  {
    id: "umber",
    short: "Umber Finch",
    kicker: "Deny",
    title: "Umber Finch · Update denied",
    blurb:
      "Six findings include an opaque file, a restricted native API and a sharp increase in module size.",
    entropy: [
      { label: "assets/umber-finch.bin", h: 7.981, high: true },
      { label: "swift_addon.node .text", h: 6.42, high: false },
      { label: "dist/main/attestation-loader.js", h: 5.18, high: false },
      { label: "package.json", h: 4.31, high: false },
    ],
    matrix: [
      { k: "RunAsNode", v: "Off", ok: true },
      { k: "Asar integrity", v: "On", ok: true },
      { k: "Only from ASAR", v: "On", ok: true },
      { k: "Mach-O PIE / NX", v: "Pass", ok: true },
      { k: "swift_addon sig", v: "Unsigned", ok: false },
      { k: "ASAR SHA-256", v: "Verified", ok: true },
    ],
    receipt: receipt(
      {
        target_name: "Example Desktop (macOS arm64)",
        baseline_version: "19.28494.0",
        candidate_version: "19.28495.1",
        policy_mode: "enforce",
        decision: "DENY",
        pass_gate: false,
        risk_score: 100,
        risk_grade: "F",
        active_finding_count: 6,
        waived_finding_count: 0,
        evaluated_at: "2026-12-15T18:42:10Z",
        first_seen_at: "2026-12-12T10:00:00Z",
        grace_window_hours: 72,
        grace_expires_at: "2026-12-15T10:00:00Z",
        new_high_entropy_blobs: [
          {
            path: "assets/umber-finch.bin",
            size: 418816,
            shannon_entropy: 7.981,
            sha256:
              "9f2c1a7e4b88d0c31a6e5f0b9d4c2a8176e5b3f09c1d8a74e2b6f0a193847c2d",
          },
        ],
        findings: [
          {
            rule_id: "AEGIS-ASAR-ENTROPY-001",
            severity: "CRITICAL",
            title: "New high-entropy opaque blob",
            detail:
              "assets/umber-finch.bin is 418,816 bytes at Shannon H = 7.981, above the 7.5 bits/byte line. The archive never writes it out; the gate only measures it.",
            artifact_path: "app.asar:assets/umber-finch.bin",
            compliance_tags: ["SOC2:CC6.8", "SOC2:CC8.1", "ISO27001:A.5.22"],
          },
          {
            rule_id: "AEGIS-NATIVE-API-001",
            severity: "CRITICAL",
            title: "Forbidden native posture API",
            detail:
              "swift_addon.node introduced IORegistryEntrySearchCFProperty, with SecKeyCreateRandomKey and proc_pidinfo beside it. Hardware fingerprinting is not on the allowlist.",
            artifact_path: "swift_addon.node",
            compliance_tags: [
              "SOC2:CC6.8",
              "ISO27001:A.5.22",
              "ISO27001:A.8.19",
            ],
          },
          {
            rule_id: "AEGIS-NATIVE-SIZE-001",
            severity: "HIGH",
            title: "Unexplained native addon growth",
            detail:
              "swift_addon.node grew 412 KB, from 148 KB to 560 KB. Policy stops unexplained growth above 250 KB.",
            artifact_path: "swift_addon.node",
            compliance_tags: ["SOC2:CC8.1"],
          },
          {
            rule_id: "AEGIS-ASAR-WASM-001",
            severity: "HIGH",
            title: "New WebAssembly loader",
            detail:
              "WebAssembly.instantiate appears for the first time in dist/main/attestation-loader.js.",
            artifact_path: "app.asar:dist/main/attestation-loader.js",
            compliance_tags: ["SOC2:CC8.1", "ISO27001:A.5.22"],
          },
          {
            rule_id: "AEGIS-NET-EGRESS-001",
            severity: "HIGH",
            title: "Endpoint outside the first-party list",
            detail:
              "The candidate embeds https://telemetry-posture.unvetted-edge.example/v1/attest. It is not anthropic.com, claude.ai, or any other allowed host.",
            artifact_path: "app.asar:dist/main/attestation-loader.js",
            compliance_tags: ["SOC2:CC6.8", "ISO27001:A.5.22"],
          },
          {
            rule_id: "AEGIS-ASAR-GATE-001",
            severity: "MEDIUM",
            title: "New remote feature gate",
            detail:
              "Remote feature gate umber-finch-device-posture-v1 landed with the candidate. Grace has already expired.",
            artifact_path: "app.asar:dist/main/attestation-loader.js",
            compliance_tags: ["ISO27001:A.5.22"],
          },
        ],
      },
      "2026-12-15T18:42:10Z",
    ),
  },
  {
    id: "rollback",
    short: "Squirrel rollback",
    kicker: "Deny",
    title: "A lower version cannot replace a higher one",
    blurb:
      "19.39 trying to walk back over 20.31, with the Electron fuses opened.",
    entropy: [
      { label: "dist/main/updater.js", h: 5.04, high: false },
      { label: "package.json", h: 4.19, high: false },
    ],
    matrix: [
      { k: "RunAsNode", v: "Enabled", ok: false },
      { k: "Asar integrity", v: "Disabled", ok: false },
      { k: "Only from ASAR", v: "Off", ok: false },
      { k: "Semver floor", v: "Violated", ok: false },
      { k: "Node inspect", v: "Enabled", ok: false },
      { k: "Cookie encryption", v: "On", ok: true },
    ],
    receipt: receipt(
      {
        target_name: "Example Desktop (Windows x64)",
        baseline_version: "20.3155.1",
        candidate_version: "19.39161.8",
        policy_mode: "enforce",
        decision: "DENY",
        pass_gate: false,
        risk_score: 90,
        risk_grade: "F",
        active_finding_count: 3,
        waived_finding_count: 0,
        evaluated_at: "2026-12-20T14:15:00Z",
        grace_window_hours: 72,
        new_high_entropy_blobs: [],
        findings: [
          {
            rule_id: "AEGIS-ROLLBACK-001",
            severity: "CRITICAL",
            title: "Semver rollback inversion",
            detail:
              "Candidate 19.39161.8 is lower than baseline 20.3155.1. Squirrel cannot walk the fleet backwards.",
            artifact_path: "Claude.exe",
            compliance_tags: ["SOC2:CC6.8", "SOC2:CC8.1", "ISO27001:A.8.19"],
          },
          {
            rule_id: "AEGIS-ROLLBACK-002",
            severity: "CRITICAL",
            title: "Below the version floor",
            detail: "19.39161.8 sits under min_allowed_version 20.3155.1.",
            artifact_path: "Claude.exe",
            compliance_tags: ["SOC2:CC8.1", "ISO27001:A.8.19"],
          },
          {
            rule_id: "AEGIS-FUSE-001",
            severity: "CRITICAL",
            title: "Electron fuse wire is open",
            detail:
              "Sentinel dL7p shows RunAsNode enabled and EnableEmbeddedAsarIntegrityValidation disabled. Both contradict policy.",
            artifact_path: "Claude.exe",
            compliance_tags: ["SOC2:CC6.8", "ISO27001:A.8.19"],
          },
        ],
      },
      "2026-12-20T14:15:00Z",
    ),
  },
  {
    id: "clean",
    short: "Clean build",
    kicker: "Allow",
    title: "Clean build · Update allowed",
    blurb: "Floor held, fuses closed, entropy quiet, grade A.",
    entropy: [
      { label: "dist/main/index.js", h: 5.12, high: false },
      { label: "dist/renderer/app.js", h: 5.34, high: false },
      { label: "package.json", h: 4.11, high: false },
    ],
    matrix: [
      { k: "RunAsNode", v: "Off", ok: true },
      { k: "Asar integrity", v: "On", ok: true },
      { k: "Only from ASAR", v: "On", ok: true },
      { k: "Mach-O PIE / NX", v: "Pass", ok: true },
      { k: "Code signature", v: "Signed", ok: true },
      { k: "ASAR SHA-256", v: "Verified", ok: true },
    ],
    receipt: receipt(
      {
        target_name: "Example Desktop (macOS arm64)",
        baseline_version: "20.3155.1",
        candidate_version: "20.3155.2",
        policy_mode: "enforce",
        decision: "ALLOW",
        pass_gate: true,
        risk_score: 0,
        risk_grade: "A",
        active_finding_count: 0,
        waived_finding_count: 0,
        evaluated_at: "2026-12-31T13:00:00Z",
        grace_window_hours: 72,
        new_high_entropy_blobs: [],
        findings: [],
      },
      "2026-12-31T13:00:00Z",
    ),
  },
  {
    id: "grace",
    short: "Grace window",
    kicker: "Temporary",
    title: "Temporary pass · Grace period",
    blurb:
      "At evaluation, 11 hours of a 72-hour exception had elapsed. Recheck the deadline before rollout.",
    entropy: [
      { label: "dist/main/feature-gates.js", h: 4.86, high: false },
      { label: "package.json", h: 4.22, high: false },
    ],
    matrix: [
      { k: "RunAsNode", v: "Off", ok: true },
      { k: "Asar integrity", v: "On", ok: true },
      { k: "Only from ASAR", v: "On", ok: true },
      { k: "Semver floor", v: "Held", ok: true },
      { k: "Grace", v: "11h elapsed", ok: true },
      { k: "Quorum", v: "1 of 2", ok: false },
    ],
    receipt: receipt(
      {
        target_name: "Example Editor (macOS arm64)",
        baseline_version: "20.3155.1",
        candidate_version: "20.3160.0",
        policy_mode: "enforce",
        decision: "GRACE_PERIOD_ALLOW",
        pass_gate: true,
        risk_score: 15,
        risk_grade: "C",
        active_finding_count: 1,
        waived_finding_count: 0,
        evaluated_at: "2026-12-31T13:20:00Z",
        first_seen_at: "2026-12-31T02:20:00Z",
        grace_window_hours: 72,
        grace_expires_at: "2027-01-03T02:20:00Z",
        new_high_entropy_blobs: [],
        findings: [
          {
            rule_id: "AEGIS-ASAR-WASM-001",
            severity: "HIGH",
            title: "WebAssembly loader inside grace",
            detail:
              "The new loader was first seen 11 hours ago. When the window closes, enforce mode denies it unless a named waiver is still in date.",
            artifact_path: "app.asar:dist/main/feature-gates.js",
            compliance_tags: ["ISO27001:A.5.22", "SOC2:CC8.1"],
          },
        ],
      },
      "2026-12-31T13:20:00Z",
    ),
  },
];

export const PIPELINE: Station[] = [
  {
    id: "discover",
    index: "01",
    title: "Discover",
    crate: "unpack-core",
    summary: "Find the fleet. Do not touch it.",
    detail:
      "Read-only discovery of Claude Desktop, Grok Build, ChatGPT / Codex, Windsurf, and Goose. Paths are located. Nothing is extracted, patched, or re-signed, so Gatekeeper notarization and Keychain safeStorage stay intact.",
  },
  {
    id: "asar",
    index: "02",
    title: "Unpack",
    crate: "unpack-core",
    summary: "The pickle stays in memory.",
    detail:
      "Four little-endian words, then the JSON file index. Every slice is bounds-checked. Embedded SHA-256 integrity blocks are verified. Shannon entropy above 7.5 bits/byte is flagged as an opaque blob. Path entries containing .., slashes, or nulls are rejected.",
  },
  {
    id: "fuses",
    index: "03",
    title: "Fuses",
    crate: "unpack-core",
    summary: "Read the Electron sentinel.",
    detail:
      "The wire prefix dL7p carries version, count, and ASCII fuse state. RunAsNode and node-inspect arguments must be off. Embedded ASAR integrity and OnlyLoadAppFromAsar must be on.",
  },
  {
    id: "native",
    index: "04",
    title: "Native",
    crate: "native-inspect",
    summary: "Mach-O, PE, and ELF, still closed.",
    detail:
      "Imports, exports, section entropy, PIE, NX, RELRO, CFG, and the code signature are read with goblin. Sensitive APIs, addon growth over 250 KB, and hosts outside the allowlist become findings. The binary is never rewritten.",
  },
  {
    id: "diff",
    index: "05",
    title: "Diff",
    crate: "diff-policy",
    summary: "Candidate against the last admitted build.",
    detail:
      "Behavioral diff of vN versus vN-1, or versus a prior signed receipt. New Wasm loaders, remote feature gates, dlopen, execSync, and safeStorage.decryptString are the behaviors that matter.",
  },
  {
    id: "policy",
    index: "06",
    title: "Policy",
    crate: "diff-policy",
    summary: "A score, a grade, a decision.",
    detail:
      "policy.toml v1 scores 0–100 and grades A–F. audit records and exits clean. enforce blocks after the grace window. Waivers are time-bound, ticketed, and re-arm themselves when they expire. MCP guardrails refuse plaintext secrets and unvetted commands.",
  },
  {
    id: "quorum",
    index: "07",
    title: "Quorum",
    crate: "attest-verify",
    summary: "Verify distinct trusted signers.",
    detail:
      "DSSE v1, payload type application/vnd.aegisgate.behavior-diff+json;v=1, Ed25519 over the pre-authentication encoding. Revoked signers fail closed. key id is the first 16 hex chars of SHA-256 of the 32-byte public key.",
  },
  {
    id: "ledger",
    index: "08",
    title: "Ledger",
    crate: "attest-verify",
    summary: "Each line holds the line before it.",
    detail:
      "audit-ledger.jsonl chains SHA-256 over sequence, time, previous hash, receipt, target, decision, score, and signer ids. Genesis previous hash is 64 zeroes. ledger-verify replays every link from sequence 1.",
  },
  {
    id: "lock",
    index: "09",
    title: "Lock",
    crate: "diff-policy",
    summary: "Prepare device policy templates.",
    detail:
      "One command writes a macOS configuration profile, a Windows registry lock, Linux managed settings, and a Jamf / Intune / FleetDM manifest. Your endpoint team must validate and deploy the templates.",
  },
];

export const TOUR: TourStep[] = [
  {
    view: "brief",
    title: "The house rule",
    body: "Inspect an AI desktop update locally, then configure your release pipeline to respect the decision.",
  },
  {
    view: "flow",
    title: "Nine stations, one corridor",
    body: "Discover, unpack, fuses, native, diff, policy, quorum, ledger, lock. The bead only moves forward. Click any station to hold it.",
  },
  {
    view: "gate",
    scenario: "umber",
    rehearse: true,
    title: "Umber Finch is refused",
    body: "Entropy 7.981, a forbidden IORegistry symbol, an unsigned addon that grew 412 KB. Grade F. In enforce mode the process exits 2.",
  },
  {
    view: "gate",
    scenario: "rollback",
    rehearse: true,
    title: "Rollbacks do not sneak through",
    body: "19.39 cannot replace 20.31. RunAsNode is on and ASAR integrity is off. The fuse wire is the finding.",
  },
  {
    view: "gate",
    scenario: "clean",
    rehearse: true,
    title: "A clean build is admitted",
    body: "20.3155.2 holds the floor. Fuses match policy. Entropy stays under the line. Decision ALLOW, grade A.",
  },
  {
    view: "attest",
    scenario: "clean",
    title: "Two keys, or it does not count",
    body: "Mint a live 2-of-2 Ed25519 envelope in this browser. Then flip one byte. The quorum must fail.",
  },
  {
    view: "controls",
    control: "ledger",
    title: "The ledger remembers order",
    body: "Each line hashes the previous line. Break the second decision and verification stops on that link.",
  },
  {
    view: "controls",
    control: "locks",
    title: "Prepare fleet settings",
    body: "Review the proposed minimum version. Confirm support with each vendor before deployment.",
  },
];

export const FLEET = [
  { name: "Claude Desktop", id: "com.anthropic.claudefordesktop" },
  { name: "Grok Build", id: "com.todesktop.230313mzl4w4u92" },
  { name: "ChatGPT / Codex", id: "com.openai.chat" },
  { name: "Windsurf", id: "com.exafunction.windsurf" },
  { name: "Goose", id: "com.electron.goose" },
];

export function scenarioById(id: string): Scenario {
  return SCENARIOS.find((item) => item.id === id) ?? SCENARIOS[0];
}

export function decisionTone(decision: Decision): "deny" | "admit" | "hold" {
  if (decision === "DENY") return "deny";
  if (decision === "ALLOW") return "admit";
  return "hold";
}
