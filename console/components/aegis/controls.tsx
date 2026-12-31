import { useEffect, useMemo, useState, type ReactNode } from "react";
import { sha256Hex } from "@/lib/aegis/dsse";
import type { ControlTab } from "@/lib/aegis/model";
import { downloadText } from "@/lib/aegis/dsse";
import {
  DEFAULT_POLICY,
  MDM_TARGETS,
  RUNBOOK,
  renderMdm,
  renderPolicy,
  type PolicyDraft,
} from "@/lib/aegis/studios";

const TABS: { id: ControlTab; label: string }[] = [
  { id: "policy", label: "Policy" },
  { id: "locks", label: "Fleet locks" },
  { id: "ledger", label: "Ledger" },
  { id: "operate", label: "Operate" },
];

const SEED = [
  {
    seq: 1,
    timestamp: "2026-12-15T18:42:10Z",
    receipt_sha256:
      "9f2c1a7e4b88d0c31a6e5f0b9d4c2a8176e5b3f09c1d8a74e2b6f0a193847c2d",
    target_name: "Example Desktop",
    decision: "DENY",
    risk_score: 100,
    signer_key_ids: "appsec,release",
  },
  {
    seq: 2,
    timestamp: "2026-12-20T14:15:00Z",
    receipt_sha256:
      "11ab90c4d77e21a08f6630b91ce44d0a7781a902bb6710de88ac3319bb0011aa",
    target_name: "Example Desktop",
    decision: "DENY",
    risk_score: 90,
    signer_key_ids: "appsec,release",
  },
  {
    seq: 3,
    timestamp: "2026-12-31T13:00:00Z",
    receipt_sha256:
      "c0ffee10a4b87d2291e6540ab1190233dd7719ac88b210de44aa9012cc3344d0",
    target_name: "Example Desktop",
    decision: "ALLOW",
    risk_score: 0,
    signer_key_ids: "appsec,release",
  },
];

type Row = (typeof SEED)[number] & { prev_hash: string; entry_hash: string };

function lineOf(row: Omit<Row, "entry_hash">) {
  return `${row.seq}|${row.timestamp}|${row.prev_hash}|${row.receipt_sha256}|${row.target_name}|${row.decision}|${row.risk_score}|${row.signer_key_ids}`;
}

async function chain(rows: typeof SEED, decisions?: string[]): Promise<Row[]> {
  let prev = "0".repeat(64);
  const out: Row[] = [];
  for (const row of rows) {
    const decision = decisions?.[row.seq - 1] ?? row.decision;
    const next = { ...row, decision, prev_hash: prev };
    const entry_hash = await sha256Hex(new TextEncoder().encode(lineOf(next)));
    out.push({ ...next, entry_hash });
    prev = entry_hash;
  }
  return out;
}

export function Controls({
  tab,
  onTab,
}: {
  tab: ControlTab;
  onTab: (tab: ControlTab) => void;
}) {
  return (
    <div className="mx-auto max-w-6xl px-4 py-8 md:px-8 md:py-12">
      <p className="font-mono text-xs tracking-widest text-copper uppercase">
        Controls
      </p>
      <h1 className="mt-3 max-w-3xl font-serif text-4xl text-bone md:text-6xl">
        Release controls
      </h1>
      <div className="mt-6 flex gap-2 overflow-x-auto">
        {TABS.map((item) => (
          <button
            key={item.id}
            type="button"
            onClick={() => onTab(item.id)}
            className={`min-h-11 shrink-0 rounded-full px-4 text-sm ${
              tab === item.id
                ? "bg-bone text-ink"
                : "border border-line-ink text-haze"
            }`}
          >
            {item.label}
          </button>
        ))}
      </div>
      <div className="mt-6">
        {tab === "policy" ? <PolicyStudio /> : null}
        {tab === "locks" ? <LockStudio /> : null}
        {tab === "ledger" ? <LedgerStudio /> : null}
        {tab === "operate" ? <Operate /> : null}
      </div>
    </div>
  );
}

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <label className="block">
      <span className="font-mono text-xs tracking-widest text-haze uppercase">
        {label}
      </span>
      <div className="mt-2">{children}</div>
    </label>
  );
}

const fieldClass =
  "w-full rounded-2xl border border-line-ink bg-ink px-3 py-3 text-sm text-bone";

function PolicyStudio() {
  const [draft, setDraft] = useState<PolicyDraft>(DEFAULT_POLICY);
  const [copied, setCopied] = useState(false);
  const toml = useMemo(() => renderPolicy(draft), [draft]);

  function patch(partial: Partial<PolicyDraft>) {
    setDraft((current) => ({ ...current, ...partial }));
  }

  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <div className="space-y-4">
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Mode">
            <select
              className={fieldClass}
              value={draft.mode}
              onChange={(event) =>
                patch({ mode: event.target.value as PolicyDraft["mode"] })
              }
            >
              <option value="enforce">enforce</option>
              <option value="audit">audit</option>
            </select>
          </Field>
          <Field label="Quorum">
            <input
              className={fieldClass}
              type="number"
              min={1}
              max={5}
              value={draft.quorum}
              onChange={(event) =>
                patch({ quorum: Number(event.target.value) })
              }
            />
          </Field>
          <Field label="Grace hours">
            <input
              className={fieldClass}
              type="number"
              min={0}
              value={draft.grace}
              onChange={(event) =>
                patch({ grace: Number(event.target.value) || 0 })
              }
            />
          </Field>
          <Field label="Version floor">
            <input
              className={fieldClass}
              value={draft.minVersion}
              onChange={(event) => patch({ minVersion: event.target.value })}
            />
          </Field>
        </div>
        <Field label="Addon growth ceiling, KB">
          <input
            className={fieldClass}
            type="number"
            min={1}
            value={draft.growthKb}
            onChange={(event) =>
              patch({ growthKb: Number(event.target.value) })
            }
          />
        </Field>
        <Field label="First-party hosts">
          <input
            className={fieldClass}
            value={draft.endpoints}
            onChange={(event) => patch({ endpoints: event.target.value })}
          />
        </Field>
        <Check
          checked={draft.blockEntropy}
          onChange={(blockEntropy) => patch({ blockEntropy })}
          label="Block new blobs above 7.5 bits/byte"
        />
        <Check
          checked={draft.mcpSecrets}
          onChange={(mcpSecrets) => patch({ mcpSecrets })}
          label="Refuse plaintext AWS, GitHub, npm, and model keys in MCP config"
        />
        <Check
          checked={draft.mcpExec}
          onChange={(mcpExec) => patch({ mcpExec })}
          label="Refuse unvetted .mcp.json commands"
        />
        <Check
          checked={draft.waiver}
          onChange={(waiver) => patch({ waiver })}
          label="Attach a time-bound waiver"
        />
        {draft.waiver ? (
          <div className="grid gap-3 rounded-card border border-line-ink p-3 sm:grid-cols-2">
            <Field label="Rule">
              <input
                className={fieldClass}
                value={draft.waiverRule}
                onChange={(e) => patch({ waiverRule: e.target.value })}
              />
            </Field>
            <Field label="Ticket">
              <input
                className={fieldClass}
                value={draft.waiverTicket}
                onChange={(e) => patch({ waiverTicket: e.target.value })}
              />
            </Field>
            <Field label="Approver">
              <input
                className={fieldClass}
                value={draft.waiverApprover}
                onChange={(e) => patch({ waiverApprover: e.target.value })}
              />
            </Field>
            <Field label="Expires · YYYY-MM-DDTHH:MM:SSZ">
              <input
                className={fieldClass}
                value={draft.waiverExpires}
                onChange={(e) => patch({ waiverExpires: e.target.value })}
              />
            </Field>
          </div>
        ) : null}
      </div>
      <div>
        <div className="mb-2 flex flex-wrap gap-2">
          <button
            type="button"
            disabled={!toml}
            className="min-h-11 rounded-full bg-copper px-4 text-sm text-bone"
            onClick={() => {
              if (!renderPolicy(draft)) return;
              navigator.clipboard?.writeText(toml).then(() => {
                setCopied(true);
                window.setTimeout(() => setCopied(false), 1400);
              });
            }}
          >
            {copied ? "Copied" : "Copy policy.toml"}
          </button>
          <button
            type="button"
            className="min-h-11 rounded-full border border-line-ink px-4 text-sm text-bone"
            disabled={!toml}
            onClick={() =>
              renderPolicy(draft) && downloadText("policy.toml", toml)
            }
          >
            Download
          </button>
        </div>
        <pre className="max-h-[40rem] overflow-auto rounded-card border border-line-ink bg-ink p-4 font-mono text-xs leading-relaxed text-haze">
          {toml ||
            "Check the version, hostnames, numeric limits and any waiver fields. Use a future UTC timestamp."}
        </pre>
      </div>
    </div>
  );
}

function Check({
  checked,
  onChange,
  label,
}: {
  checked: boolean;
  onChange: (value: boolean) => void;
  label: string;
}) {
  return (
    <label className="flex min-h-11 items-center gap-3 text-sm text-bone">
      <input
        type="checkbox"
        checked={checked}
        onChange={(event) => onChange(event.target.checked)}
        className="size-4 accent-copper"
      />
      {label}
    </label>
  );
}

function LockStudio() {
  const [slug, setSlug] = useState(MDM_TARGETS[0].slug);
  const target =
    MDM_TARGETS.find((item) => item.slug === slug) ?? MDM_TARGETS[0];
  const [version, setVersion] = useState("20.3155.2");
  const [domains, setDomains] = useState(target.domains);
  const files = useMemo(
    () => renderMdm(target, version, domains),
    [target, version, domains],
  );

  return (
    <div>
      <div className="grid gap-3 md:grid-cols-3">
        <Field label="Desktop">
          <select
            className={fieldClass}
            value={slug}
            onChange={(event) => {
              const next =
                MDM_TARGETS.find((item) => item.slug === event.target.value) ??
                target;
              setSlug(next.slug);
              setDomains(next.domains);
            }}
          >
            {MDM_TARGETS.map((item) => (
              <option key={item.slug} value={item.slug}>
                {item.name}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Minimum version">
          <input
            className={fieldClass}
            value={version}
            onChange={(e) => setVersion(e.target.value)}
          />
        </Field>
        <Field label="Allowed domains">
          <input
            className={fieldClass}
            value={domains}
            onChange={(e) => setDomains(e.target.value)}
          />
        </Field>
      </div>
      <p className="mt-4 text-haze">
        Templates only. Verify vendor support on a test device before
        deployment.
      </p>
      {files ? (
        <div className="mt-4 grid gap-4 lg:grid-cols-3">
          <Artifact
            title="macOS profile"
            filename={`${slug}-lock.mobileconfig`}
            body={files.macos}
          />
          <Artifact
            title="Windows registry"
            filename={`${slug}-lock.reg`}
            body={files.windows}
          />
          <Artifact
            title="Linux managed settings"
            filename="managed-settings.json"
            body={files.linux}
          />
        </div>
      ) : (
        <p role="alert">
          Use a three-part version and comma-separated hostnames.
        </p>
      )}
    </div>
  );
}

function Artifact({
  title,
  filename,
  body,
}: {
  title: string;
  filename: string;
  body: string;
}) {
  return (
    <section className="rounded-card border border-line-ink bg-ink-2 p-3">
      <div className="flex items-center justify-between gap-2">
        <h2 className="font-serif text-2xl text-bone">{title}</h2>
        <button
          type="button"
          onClick={() => downloadText(filename, body)}
          className="min-h-11 rounded-full border border-line-ink px-3 text-xs text-bone"
        >
          Download
        </button>
      </div>
      <pre className="mt-3 max-h-80 overflow-auto font-mono text-xs leading-relaxed text-haze">
        {body}
      </pre>
    </section>
  );
}

function LedgerStudio() {
  const [honest, setHonest] = useState<Row[]>([]);
  const [shown, setShown] = useState<Row[]>([]);
  const [tampered, setTampered] = useState(false);

  useEffect(() => {
    void chain(SEED).then((rows) => {
      setHonest(rows);
      setShown(rows);
    });
  }, []);

  const [verdict, setVerdict] = useState("Checking sample ledger…");
  useEffect(() => {
    let current = true;
    async function replay() {
      if (!shown.length) return;
      let prev = "0".repeat(64);
      for (const [i, row] of shown.entries()) {
        const calculated = await sha256Hex(
          new TextEncoder().encode(lineOf(row)),
        );
        if (
          row.seq !== i + 1 ||
          row.prev_hash !== prev ||
          calculated !== row.entry_hash
        ) {
          if (current)
            setVerdict(
              "Broken at sequence " +
                row.seq +
                ". The stored hash no longer matches the line.",
            );
          return;
        }
        prev = calculated;
      }
      if (current)
        setVerdict("Sample ledger verified. Three linked decisions.");
    }
    void replay();
    return () => {
      current = false;
    };
  }, [shown]);

  return (
    <div>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p
          className={`max-w-xl text-sm ${tampered ? "text-oxblood" : "text-copper"}`}
        >
          {verdict}
        </p>
        <button
          type="button"
          className="min-h-11 rounded-full border border-oxblood px-4 text-sm text-oxblood"
          onClick={() => {
            if (tampered) {
              setShown(honest);
              setTampered(false);
              return;
            }
            setShown((rows) =>
              rows.map((row) =>
                row.seq === 2 ? { ...row, decision: "ALLOW" } : row,
              ),
            );
            setTampered(true);
          }}
        >
          {tampered ? "Restore the line" : "Rewrite sequence 2"}
        </button>
      </div>
      <ol className="mt-4 grid gap-3 lg:grid-cols-3">
        {shown.map((row, index) => {
          const broken = tampered && row.seq >= 2;
          return (
            <li
              key={row.seq}
              className={`rounded-card border p-4 ${broken ? "border-oxblood" : "border-line-ink"} bg-ink-2`}
            >
              <p className="font-mono text-xs text-copper">
                {String(row.seq).padStart(2, "0")}
                {index > 0 ? "  ←  previous" : "  ←  genesis"}
              </p>
              <p className="mt-2 font-serif text-3xl text-bone">
                {row.decision}
              </p>
              <p className="text-sm text-haze">
                {row.target_name} · score {row.risk_score}
              </p>
              <p className="mt-3 break-all font-mono text-xs text-haze">
                {row.entry_hash}
              </p>
            </li>
          );
        })}
      </ol>
    </div>
  );
}

function Operate() {
  return (
    <div className="grid gap-4 lg:grid-cols-[1.4fr_0.8fr]">
      <pre className="overflow-auto rounded-card border border-line-ink bg-ink p-4 font-mono text-xs leading-relaxed text-haze">
        {RUNBOOK}
      </pre>
      <div className="space-y-3">
        {[
          ["0", "Admitted, or the command itself succeeded."],
          ["1", "Parse, I/O, revocation, quorum, or crypto failure."],
          ["2", "Enforce mode denied the candidate. CI should stop."],
        ].map(([code, text]) => (
          <article
            key={code}
            className="rounded-card border border-line-ink p-4"
          >
            <p className="font-serif text-4xl text-copper">{code}</p>
            <p className="mt-1 text-sm text-haze">{text}</p>
          </article>
        ))}
        <p className="text-sm leading-relaxed text-haze">
          The GitHub Action emits SARIF in diff mode. Upload it separately if
          needed. Use isolated signers for production and keep all private keys
          out of the repository.
        </p>
      </div>
    </div>
  );
}
