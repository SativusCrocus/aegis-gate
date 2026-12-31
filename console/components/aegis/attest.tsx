import { useState } from "react";
import {
  mintQuorum,
  parsePublicKeys,
  tamperPayload,
  verifyQuorum,
} from "@/lib/aegis/dsse";
import type { DsseEnvelope, Receipt } from "@/lib/aegis/model";

export function Attest({
  receipt,
  initial,
}: {
  receipt: Receipt;
  initial: string;
}) {
  const [envelope, setEnvelope] = useState(initial);
  const [keys, setKeys] = useState("");
  const [minSigners, setMinSigners] = useState(2);
  const [status, setStatus] = useState<{ ok: boolean; text: string } | null>(
    null,
  );
  const [busy, setBusy] = useState(false);

  async function verify(raw = envelope) {
    setBusy(true);
    try {
      const parsed = JSON.parse(raw) as DsseEnvelope;
      const result = await verifyQuorum(
        parsed,
        parsePublicKeys(keys),
        minSigners,
      );
      setStatus({
        ok: true,
        text: `Verified ${result.signers.length} of ${minSigners}. Signers ${result.signers.join(", ")}. ${result.receipt.diff.target_name} · ${result.receipt.diff.decision} · score ${result.receipt.diff.risk_score}.`,
      });
    } catch (error) {
      setStatus({
        ok: false,
        text:
          (raw !== envelope ? "Altered copy · original unchanged. " : "") +
          (error instanceof Error ? error.message : "Verification failed."),
      });
    } finally {
      setBusy(false);
    }
  }

  async function mint() {
    setBusy(true);
    try {
      const minted = await mintQuorum(receipt);
      const pretty = JSON.stringify(minted.envelope, null, 2);
      setEnvelope(pretty);
      setKeys(minted.pem);
      setMinSigners(2);
      const result = await verifyQuorum(
        minted.envelope,
        parsePublicKeys(minted.pem),
        2,
      );
      setStatus({
        ok: true,
        text: `Sample · Two signatures verified for ${receipt.diff.candidate_version}. Reported decision ${receipt.diff.decision}. Temporary signing keys stay in this tab.`,
      });
    } catch (error) {
      setStatus({
        ok: false,
        text:
          error instanceof Error
            ? error.message
            : "This browser could not mint Ed25519 keys.",
      });
    } finally {
      setBusy(false);
    }
  }

  async function tamper() {
    try {
      const parsed = JSON.parse(envelope) as DsseEnvelope;
      const next = JSON.stringify(tamperPayload(parsed), null, 2);

      await verify(next);
    } catch (error) {
      setStatus({
        ok: false,
        text: error instanceof Error ? error.message : "Nothing to tamper yet.",
      });
    }
  }

  return (
    <div className="mx-auto max-w-6xl px-4 py-8 md:px-8 md:py-12">
      <p className="font-mono text-xs tracking-widest text-copper uppercase">
        Attestation
      </p>
      <h1 className="mt-3 max-w-3xl font-serif text-4xl text-bone md:text-6xl">
        Verify trusted signatures.
      </h1>
      <p className="mt-3 max-w-2xl text-haze">
        Use trusted Ed25519 public keys only. Check the decision separately. Run
        the CLI with your policy to enforce signer restrictions and revocation.
      </p>

      <div className="mt-8 grid gap-4 lg:grid-cols-2">
        <label className="block">
          <span className="font-mono text-xs tracking-widest text-haze uppercase">
            DSSE envelope
          </span>
          <textarea
            value={envelope}
            disabled={busy}
            onChange={(event) => {
              setStatus(null);
              setEnvelope(event.target.value);
            }}
            spellCheck={false}
            className="mt-2 min-h-72 w-full rounded-card border border-line-ink bg-ink-2 p-4 font-mono text-xs leading-relaxed text-bone"
            placeholder="Mint a 2-of-2 envelope, or paste one."
          />
        </label>
        <div>
          <label className="block">
            <span className="font-mono text-xs tracking-widest text-haze uppercase">
              Trusted public keys
            </span>
            <textarea
              value={keys}
              disabled={busy}
              onChange={(event) => {
                setStatus(null);
                setKeys(event.target.value);
              }}
              spellCheck={false}
              className="mt-2 min-h-44 w-full rounded-card border border-line-ink bg-ink-2 p-4 font-mono text-xs leading-relaxed text-bone"
              placeholder="PEM, base64, or 64-char hex. One key per signer."
            />
          </label>
          <label className="mt-3 block">
            <span className="font-mono text-xs tracking-widest text-haze uppercase">
              Quorum required
            </span>
            <input
              type="number"
              min={1}
              max={32}
              value={minSigners}
              disabled={busy}
              onChange={(event) => {
                setStatus(null);
                setMinSigners(Number(event.target.value));
              }}
              className="mt-2 w-28 rounded-2xl border border-line-ink bg-ink-2 px-3 py-3 font-mono text-bone"
            />
          </label>
        </div>
      </div>

      <div className="mt-4 flex flex-wrap gap-2">
        <button
          type="button"
          disabled={busy}
          onClick={() => void mint()}
          className="min-h-11 rounded-full bg-copper px-4 text-sm font-medium text-bone disabled:opacity-60"
        >
          Sign sample · 2 of 2
        </button>
        <button
          type="button"
          disabled={busy}
          onClick={() => void verify()}
          className="min-h-11 rounded-full bg-bone px-4 text-sm font-medium text-ink disabled:opacity-60"
        >
          Verify quorum
        </button>
        <button
          type="button"
          disabled={busy}
          onClick={() => void tamper()}
          className="min-h-11 rounded-full border border-oxblood px-4 text-sm text-oxblood disabled:opacity-60"
        >
          Test altered copy
        </button>
      </div>

      {status ? (
        <p
          className={`mt-4 rounded-card border px-4 py-3 font-mono text-sm ${
            status.ok
              ? "border-copper text-copper"
              : "border-oxblood text-oxblood"
          }`}
          role="status"
        >
          {status.text}
        </p>
      ) : (
        <p className="mt-4 text-sm text-haze">
          Ready. Minting generates fresh keys for this pass only. They are not
          stored.
        </p>
      )}
    </div>
  );
}
