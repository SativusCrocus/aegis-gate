import { PAYLOAD_TYPE, type DsseEnvelope, type Receipt } from "./model.ts";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

export function bytesToB64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1)
    bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

export function b64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64.replace(/\s+/g, ""));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  return out;
}

export function dssePae(payloadType: string, payload: Uint8Array): Uint8Array {
  const prefix = textEncoder.encode(
    `DSSEv1 ${payloadType.length} ${payloadType} ${payload.length} `,
  );
  const out = new Uint8Array(prefix.length + payload.length);
  out.set(prefix, 0);
  out.set(payload, prefix.length);
  return out;
}

function asSource(bytes: Uint8Array): BufferSource {
  return bytes as unknown as BufferSource;
}
export async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const digest = new Uint8Array(
    await crypto.subtle.digest("SHA-256", asSource(bytes)),
  );
  return [...digest].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export async function keyId(rawPub: Uint8Array): Promise<string> {
  const digest = await sha256Hex(rawPub);
  return digest.slice(0, 16);
}

export function parsePublicKeys(text: string): Uint8Array[] {
  if (text.length > 32768 || /PRIVATE KEY/i.test(text))
    throw Error("Use only trusted public keys.");
  const blocks: Uint8Array[] = [];
  const pem = text.match(/-----BEGIN [^-]+-----[\s\S]*?-----END [^-]+-----/g);
  if (pem && pem.length) {
    for (const block of pem) {
      const body = block
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter((line) => line && !line.startsWith("-----"))
        .join("");
      blocks.push(b64ToBytes(body));
    }
    return blocks;
  }
  for (const line of text
    .split(/\r?\n/)
    .map((item) => item.trim())
    .filter(Boolean)) {
    if (/^[0-9a-fA-F]{64}$/.test(line)) {
      const out = new Uint8Array(32);
      for (let i = 0; i < 32; i += 1)
        out[i] = parseInt(line.slice(i * 2, i * 2 + 2), 16);
      blocks.push(out);
    } else {
      blocks.push(b64ToBytes(line));
    }
  }
  return blocks;
}

const ed25519 = "Ed25519" as unknown as AlgorithmIdentifier;

export async function verifyQuorum(
  envelope: DsseEnvelope,
  publicKeys: Uint8Array[],
  minSigners: number,
): Promise<{ signers: string[]; receipt: Receipt }> {
  if (!Number.isInteger(minSigners) || minSigners < 1 || minSigners > 32)
    throw Error("Choose a quorum from 1 to 32.");
  if (publicKeys.length > 32 || publicKeys.some((key) => key.length !== 32))
    throw Error("Expected at most 32 public keys of 32 bytes each.");
  if (
    typeof envelope.payload !== "string" ||
    envelope.payload.length > 16777216 ||
    !Array.isArray(envelope.signatures) ||
    envelope.signatures.length > 64 ||
    envelope.signatures.some(
      (s) => typeof s?.sig !== "string" || s.sig.length > 100,
    )
  )
    throw Error("Invalid envelope or size limit exceeded.");
  if (envelope.payloadType !== PAYLOAD_TYPE) {
    throw new Error(`Unexpected payloadType "${envelope.payloadType}"`);
  }
  if (!envelope.signatures?.length)
    throw new Error("Envelope contains no signatures");
  if (!publicKeys.length)
    throw new Error("Provide at least one trusted Ed25519 public key");

  const payload = b64ToBytes(envelope.payload);
  const pae = dssePae(envelope.payloadType, payload);
  const verified = new Set<string>();

  for (const rawPub of publicKeys) {
    const key = await crypto.subtle.importKey(
      "raw",
      asSource(rawPub),
      ed25519,
      false,
      ["verify"],
    );
    const kid = await keyId(rawPub);
    for (const signature of envelope.signatures) {
      const sig = b64ToBytes(signature.sig);
      const ok = await crypto.subtle.verify(
        ed25519,
        key,
        asSource(sig),
        asSource(pae),
      );
      if (ok) {
        verified.add(kid);
        break;
      }
    }
  }

  if (verified.size < minSigners) {
    throw new Error(
      `Quorum not met: verified ${verified.size} distinct trusted signer${verified.size === 1 ? "" : "s"}, required ${minSigners}`,
    );
  }

  const receipt = JSON.parse(textDecoder.decode(payload)) as Receipt;
  validateReceipt(receipt);
  return { signers: [...verified], receipt };
}

export async function mintQuorum(receipt: Receipt): Promise<{
  envelope: DsseEnvelope;
  pem: string;
}> {
  const first = (await crypto.subtle.generateKey(ed25519, false, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const second = (await crypto.subtle.generateKey(ed25519, false, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const pub1 = new Uint8Array(
    await crypto.subtle.exportKey("raw", first.publicKey),
  );
  const pub2 = new Uint8Array(
    await crypto.subtle.exportKey("raw", second.publicKey),
  );
  const payload = textEncoder.encode(JSON.stringify(receipt));
  const pae = dssePae(PAYLOAD_TYPE, payload);
  const sig1 = new Uint8Array(
    await crypto.subtle.sign(ed25519, first.privateKey, asSource(pae)),
  );
  const sig2 = new Uint8Array(
    await crypto.subtle.sign(ed25519, second.privateKey, asSource(pae)),
  );
  const kid1 = await keyId(pub1);
  const kid2 = await keyId(pub2);
  const envelope: DsseEnvelope = {
    payloadType: PAYLOAD_TYPE,
    payload: bytesToB64(payload),
    signatures: [
      { keyid: kid1, sig: bytesToB64(sig1) },
      { keyid: kid2, sig: bytesToB64(sig2) },
    ],
  };
  const pem = [pub1, pub2]
    .map(
      (pub) =>
        `-----BEGIN AEGIS ED25519 PUBLIC KEY-----\n${bytesToB64(pub)}\n-----END AEGIS ED25519 PUBLIC KEY-----`,
    )
    .join("\n");
  return { envelope, pem };
}

export function tamperPayload(envelope: DsseEnvelope): DsseEnvelope {
  const first = envelope.payload[0] === "A" ? "B" : "A";
  return { ...envelope, payload: first + envelope.payload.slice(1) };
}

export function downloadText(filename: string, text: string) {
  const blob = new Blob([text], { type: "text/plain" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(url);
}

export function decodePayloadJson(payloadB64: string): unknown {
  return JSON.parse(textDecoder.decode(b64ToBytes(payloadB64)));
}

export function validateReceipt(value: unknown): asserts value is Receipt {
  const r = value as Receipt,
    d = r?.diff;
  const str = (s: unknown) => typeof s === "string";
  if (
    r?.receipt_schema !== PAYLOAD_TYPE ||
    !Number.isFinite(Date.parse(r.issued_at)) ||
    !d ||
    !str(d.target_name) ||
    ![d.candidate_version, d.baseline_version, d.grace_expires_at].every(
      (x) => x == null || str(x),
    ) ||
    !["ALLOW", "DENY", "GRACE_PERIOD_ALLOW", "AUDIT_WARN"].includes(
      d.decision,
    ) ||
    d.pass_gate !== (d.decision !== "DENY") ||
    !["audit", "enforce"].includes(d.policy_mode) ||
    !Number.isInteger(d.grace_window_hours) ||
    !Number.isInteger(d.risk_score) ||
    !Array.isArray(d.findings) ||
    d.findings.length > 2500 ||
    !d.findings.every(
      (f) =>
        f &&
        [f.rule_id, f.title, f.detail, f.artifact_path].every(str) &&
        ["LOW", "MEDIUM", "HIGH", "CRITICAL"].includes(f.severity) &&
        Array.isArray(f.compliance_tags) &&
        f.compliance_tags.every(str) &&
        (f.waived_by_ticket == null || str(f.waived_by_ticket)),
    ) ||
    !Array.isArray(d.new_high_entropy_blobs) ||
    !d.new_high_entropy_blobs.every(
      (b) =>
        b &&
        str(b.path) &&
        Number.isFinite(b.shannon_entropy) &&
        b.shannon_entropy >= 0 &&
        b.shannon_entropy <= 8,
    )
  )
    throw Error("Expected an Aegis Gate v1 receipt with complete findings.");
  const active = d.findings.filter((f) => f.waived_by_ticket == null);
  const score = Math.min(
    100,
    active.reduce(
      (a, f) => a + { CRITICAL: 30, HIGH: 15, MEDIUM: 6, LOW: 2 }[f.severity],
      0,
    ),
  );
  if (
    active.length !== d.active_finding_count ||
    d.findings.length - active.length !== d.waived_finding_count ||
    score !== d.risk_score ||
    d.risk_grade !==
      (score === 0
        ? "A"
        : score < 15
          ? "B"
          : score < 35
            ? "C"
            : score < 60
              ? "D"
              : "F")
  )
    throw Error("Finding counts or score do not match the report.");
}
