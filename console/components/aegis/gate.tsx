import { useEffect, useMemo, useState } from "react";
import { decodePayloadJson, validateReceipt } from "@/lib/aegis/dsse";
import {
  PIPELINE,
  SCENARIOS,
  decisionTone,
  scenarioById,
  type Decision,
  type Receipt,
  type Severity,
} from "@/lib/aegis/model";
import { downloadText } from "@/lib/aegis/dsse";
import { PAYLOAD_TYPE } from "@/lib/aegis/model";

const SEVERITIES: Array<Severity | "ALL"> = [
  "ALL",
  "CRITICAL",
  "HIGH",
  "MEDIUM",
  "LOW",
];

function toneClass(decision: Decision) {
  const tone = decisionTone(decision);
  if (tone === "deny") return "text-oxblood";
  if (tone === "admit") return "text-copper";
  return "text-haze";
}

type Loaded = { name: string; receipt: Receipt; raw: string };
export function Gate({
  loaded,
  onLoad,
  scenarioId,
  onScenario,
  rehearseKey,
}: {
  loaded: Loaded | null;
  onLoad: (item: Loaded | null) => void;
  scenarioId: string;
  onScenario: (id: string) => void;
  rehearseKey: number;
}) {
  const scenario = scenarioById(scenarioId);
  const override = loaded?.receipt,
    label = loaded?.name;
  const [filter, setFilter] = useState<Severity | "ALL">("ALL");
  const [cursor, setCursor] = useState(PIPELINE.length);
  const [running, setRunning] = useState(false);
  const [dropNote, setDropNote] = useState("");

  useEffect(() => {
    setFilter("ALL");
    setCursor(PIPELINE.length);
    setRunning(false);
  }, [scenarioId]);

  const receipt = override ?? scenario.receipt;
  const meta = override ? null : scenario;

  function begin() {
    const reduce = window.matchMedia(
      "(prefers-reduced-motion: reduce)",
    ).matches;
    if (reduce) {
      setCursor(PIPELINE.length);
      setRunning(false);
      return;
    }
    setCursor(0);
    setRunning(true);
  }

  useEffect(() => {
    if (!rehearseKey) return;
    begin();
    // The parent bumps rehearseKey when the tour asks for a fresh pass.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [rehearseKey]);

  useEffect(() => {
    if (!running) return;
    if (cursor >= PIPELINE.length) {
      setRunning(false);
      return;
    }
    const timer = window.setTimeout(() => setCursor((value) => value + 1), 680);
    return () => window.clearTimeout(timer);
  }, [running, cursor]);

  const revealed = cursor >= PIPELINE.length;
  const showEntropy = cursor >= 2;
  const showMatrix = cursor >= 4;
  const showFindings = cursor >= 6;

  const findings = useMemo(() => {
    return receipt.diff.findings.filter(
      (item) => filter === "ALL" || item.severity === filter,
    );
  }, [receipt, filter]);

  async function loadFile(file: File) {
    try {
      if (file.size > 16 * 1024 * 1024)
        throw Error("The receipt limit is 16 MiB.");
      const text = await file.text(),
        parsed = JSON.parse(text);
      const envelope =
        parsed?.payloadType !== undefined || parsed?.payload !== undefined;
      if (
        envelope &&
        (parsed.payloadType !== PAYLOAD_TYPE ||
          typeof parsed.payload !== "string" ||
          !Array.isArray(parsed.signatures))
      )
        throw Error("Unsupported DSSE envelope.");
      const decoded = envelope ? decodePayloadJson(parsed.payload) : parsed;
      validateReceipt(decoded);
      onLoad({ name: file.name, receipt: decoded, raw: envelope ? text : "" });
      setRunning(false);
      setCursor(PIPELINE.length);
      setFilter("ALL");
      setDropNote("");
    } catch {
      setDropNote(
        "Import failed. Use a valid v1 receipt under 16 MiB. Previous view retained.",
      );
    }
  }

  const diff = receipt.diff;

  return (
    <div className="mx-auto max-w-6xl px-4 py-8 md:px-8 md:py-12">
      <p className="font-mono text-xs tracking-widest text-copper uppercase">
        {loaded ? "Imported · unverified" : "Admission · sample data"}
      </p>
      <h1 className="mt-3 max-w-3xl font-serif text-4xl text-bone md:text-6xl">
        {label ?? meta?.title ?? diff.target_name}
      </h1>
      <p className="mt-3 max-w-2xl text-haze">
        {meta?.blurb ??
          "Reported decision only. Use Attest to verify a signed envelope with trusted public keys."}
      </p>

      <div
        className="mt-6 rounded-card border border-dashed border-line-ink px-4 py-4 text-sm text-haze"
        onDragOver={(event) => event.preventDefault()}
        onDrop={(event) => {
          event.preventDefault();
          const file = event.dataTransfer.files[0];
          if (file) loadFile(file);
        }}
      >
        <label className="flex cursor-pointer flex-wrap items-center justify-between gap-3">
          <span>
            {dropNote ||
              (loaded
                ? loaded.raw
                  ? "Envelope ready in Attest"
                  : "Unsigned payload"
                : "Drop a receipt here or choose a sample below.")}
          </span>
          <span className="min-h-11 rounded-full border border-line-ink px-4 py-2 text-bone">
            Choose file
          </span>
          <input
            type="file"
            accept="application/json,.json"
            className="sr-only"
            onChange={(event) => {
              const file = event.target.files?.[0];
              if (file) loadFile(file);
            }}
          />
        </label>
      </div>

      <div className="mt-4 flex flex-wrap gap-2 pb-1">
        {SCENARIOS.map((item) => {
          const on = item.id === scenarioId && !override;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => {
                setDropNote("");
                setFilter("ALL");
                onScenario(item.id);
              }}
              className={`min-h-11 shrink-0 rounded-full px-4 text-sm ${
                on ? "bg-bone text-ink" : "border border-line-ink text-haze"
              }`}
            >
              {item.short}
              <span className="ml-2 font-mono text-xs opacity-70">
                {item.kicker}
              </span>
            </button>
          );
        })}
        <button
          type="button"
          onClick={begin}
          className="min-h-11 shrink-0 rounded-full bg-copper px-4 text-sm font-medium text-bone"
        >
          {running ? "Rehearsing" : "Rehearse this pass"}
        </button>
      </div>

      <ol className="mt-6 grid gap-2 sm:grid-cols-3 lg:grid-cols-9">
        {PIPELINE.map((station, index) => {
          const state =
            index < cursor
              ? "done"
              : index === cursor && running
                ? "now"
                : "wait";
          return (
            <li
              key={station.id}
              className={`rounded-2xl border px-2 py-2 ${
                state === "now"
                  ? "border-copper bg-panel"
                  : state === "done"
                    ? "border-line-ink bg-ink-2"
                    : "border-line-ink/60"
              }`}
            >
              <p className="font-mono text-xs text-copper">{station.index}</p>
              <p className="text-sm text-bone">{station.title}</p>
            </li>
          );
        })}
      </ol>

      <div className="mt-6 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <Kpi
          label="Decision"
          value={revealed ? diff.decision.replaceAll("_", " ") : "—"}
          tone={diff.decision}
        />
        <Kpi
          label="Score"
          value={revealed ? `${diff.risk_score}  ${diff.risk_grade}` : "—"}
          tone={diff.decision}
        />
        <Kpi
          label="Versions"
          value={`${diff.baseline_version} → ${diff.candidate_version}`}
        />
        <Kpi
          label="Grace"
          value={`${diff.grace_window_hours}h`}
          hint={
            diff.grace_expires_at
              ? `Closes ${diff.grace_expires_at.slice(0, 10)}`
              : "No open window"
          }
        />
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-2">
        <section className="rounded-card border border-line-ink bg-ink-2 p-4">
          <h2 className="font-serif text-2xl text-bone">Entropy</h2>
          <p className="text-sm text-haze">
            Line at 7.50 bits/byte. Above it, the blob is opaque.
          </p>
          <div className="mt-4 space-y-3">
            {(showEntropy
              ? (meta?.entropy ?? entropyFallback(receipt))
              : []
            ).map((bar) => {
              const pct = Math.min(100, (bar.h / 8) * 100);
              return (
                <div
                  key={bar.label}
                  className="grid grid-cols-[1fr_auto] items-center gap-3"
                >
                  <div>
                    <p className="truncate font-mono text-xs text-haze">
                      {bar.label}
                    </p>
                    <div className="relative mt-1 h-2 overflow-hidden rounded-full bg-ink">
                      <div
                        className={`h-full ${bar.high ? "bg-oxblood" : "bg-copper"}`}
                        style={{ width: `${pct}%` }}
                      />
                      <span
                        className="absolute inset-y-0 w-px bg-oxblood"
                        style={{ left: "93.75%" }}
                      />
                    </div>
                  </div>
                  <p
                    className={`font-mono text-xs tabular-nums ${bar.high ? "text-oxblood" : "text-copper"}`}
                  >
                    {bar.h.toFixed(3)}
                  </p>
                </div>
              );
            })}
            {showEntropy && !meta && !diff.new_high_entropy_blobs.length ? (
              <p>No new high-entropy files reported.</p>
            ) : !showEntropy ? (
              <p className="text-sm text-haze">Waiting for unpack.</p>
            ) : null}
          </div>
        </section>
        <section className="rounded-card border border-line-ink bg-ink-2 p-4">
          <h2 className="font-serif text-2xl text-bone">Hardening</h2>
          <ul className="mt-4 grid grid-cols-2 gap-2">
            {(showMatrix ? (meta?.matrix ?? []) : []).map((cell) => (
              <li
                key={cell.k}
                className="flex items-center justify-between gap-2 rounded-2xl border border-line-ink px-3 py-2"
              >
                <span className="text-sm text-haze">{cell.k}</span>
                <span
                  className={`font-mono text-xs ${cell.ok ? "text-copper" : "text-oxblood"}`}
                >
                  {cell.v}
                </span>
              </li>
            ))}
            {showMatrix && !meta ? (
              <li>
                See candidate_snapshot in the payload for raw hardening data.
              </li>
            ) : !showMatrix ? (
              <li className="text-sm text-haze">
                Waiting for fuses and native.
              </li>
            ) : null}
          </ul>
        </section>
      </div>

      <section className="mt-4 rounded-card border border-line-ink bg-ink-2 p-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="font-serif text-2xl text-bone">Findings</h2>
          <div className="flex flex-wrap gap-2">
            {SEVERITIES.map((item) => (
              <button
                key={item}
                type="button"
                onClick={() => setFilter(item)}
                className={`min-h-11 rounded-full px-3 text-xs ${
                  filter === item
                    ? "bg-bone text-ink"
                    : "border border-line-ink text-haze"
                }`}
              >
                {item === "ALL" ? "All" : item[0] + item.slice(1).toLowerCase()}
              </button>
            ))}
          </div>
        </div>
        {!showFindings ? (
          <p className="mt-4 text-sm text-haze">
            Policy has not scored this pass yet.
          </p>
        ) : findings.length === 0 ? (
          <p className="mt-4 text-copper">
            {filter === "ALL"
              ? "No findings in this report."
              : "No findings match this filter."}
          </p>
        ) : (
          <ul className="mt-4 divide-y divide-line-ink">
            {findings.map((finding, i) => (
              <li key={i} className="grid gap-2 py-4 md:grid-cols-[11rem_1fr]">
                <div>
                  <p className="font-mono text-xs text-haze">
                    {finding.rule_id}
                  </p>
                  <p
                    className={`mt-1 text-sm ${finding.severity === "MEDIUM" ? "text-haze" : "text-oxblood"}`}
                  >
                    {finding.severity}{" "}
                    {finding.waived_by_ticket &&
                      " · Waived " + finding.waived_by_ticket}
                  </p>
                </div>
                <div>
                  <p className="text-bone">{finding.title}</p>
                  <p className="mt-1 text-sm leading-relaxed text-haze">
                    {finding.detail}
                  </p>
                  <p className="mt-2 font-mono text-xs text-haze">
                    {finding.artifact_path}
                  </p>
                  <p className="mt-1 font-mono text-xs text-mist">
                    {finding.compliance_tags.join(" · ")}
                  </p>
                </div>
              </li>
            ))}
          </ul>
        )}
      </section>

      {revealed ? (
        <section className="mt-4 rounded-card border border-line-ink bg-ink-2 p-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h2 className="font-serif text-2xl text-bone">Canonical payload</h2>
            <button
              type="button"
              onClick={() =>
                downloadText(
                  "aegis-receipt.json",
                  loaded?.raw || JSON.stringify(receipt, null, 2),
                )
              }
              className="min-h-11 rounded-full border border-line-ink px-4 text-sm text-bone"
            >
              Download JSON
            </button>
          </div>
          <pre className="mt-3 max-h-80 overflow-auto font-mono text-xs leading-relaxed text-haze">
            {JSON.stringify(receipt, null, 2)}
          </pre>
        </section>
      ) : null}
    </div>
  );
}

function entropyFallback(receipt: Receipt) {
  if (!receipt.diff.new_high_entropy_blobs.length) {
    return [];
  }
  return receipt.diff.new_high_entropy_blobs.map((blob) => ({
    label: blob.path,
    h: blob.shannon_entropy,
    high: blob.shannon_entropy > 7.5,
  }));
}

function Kpi({
  label,
  value,
  hint,
  tone,
}: {
  label: string;
  value: string;
  hint?: string;
  tone?: Decision;
}) {
  return (
    <div className="rounded-card border border-line-ink bg-ink-2 p-4">
      <p className="font-mono text-xs tracking-widest text-haze uppercase">
        {label}
      </p>
      <p
        className={`mt-2 font-serif text-3xl ${tone ? toneClass(tone) : "text-bone"}`}
      >
        {value}
      </p>
      {hint ? <p className="mt-1 text-sm text-haze">{hint}</p> : null}
    </div>
  );
}
