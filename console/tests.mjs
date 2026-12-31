import test from "node:test";
import assert from "node:assert/strict";
import { SCENARIOS } from "./lib/aegis/model.ts";
import {
  validateReceipt,
  mintQuorum,
  parsePublicKeys,
  tamperPayload,
  verifyQuorum,
} from "./lib/aegis/dsse.ts";
import {
  DEFAULT_POLICY,
  renderPolicy,
  MDM_TARGETS,
  renderMdm,
} from "./lib/aegis/studios.ts";

test("all sample scores agree with their active findings", () => {
  for (const { receipt } of SCENARIOS) validateReceipt(receipt);
});
test("missing, malformed or inconsistent reports are rejected", () => {
  const copy = structuredClone(SCENARIOS[0].receipt);
  copy.diff.risk_score = 0;
  for (const v of [null, {}, copy, { ...copy, diff: { findings: null } }])
    assert.throws(() => validateReceipt(v));
});
test("valid signatures can cover DENY", async () => {
  const { envelope, pem } = await mintQuorum(SCENARIOS[0].receipt);
  const pub = parsePublicKeys(pem);
  const verified = await verifyQuorum(envelope, pub, 2);
  assert.equal(verified.receipt.diff.decision, "DENY");
  assert.equal(verified.signers.length, 2);
  await assert.rejects(verifyQuorum(envelope, [pub[0], pub[0]], 2));
  await assert.rejects(verifyQuorum(tamperPayload(envelope), pub, 2));
  await assert.rejects(
    verifyQuorum({ ...envelope, payloadType: "unknown" }, pub, 1),
  );
  for (const n of [0, NaN, -1, 1.5, 33])
    await assert.rejects(verifyQuorum(envelope, pub, n));
  assert.throws(() => parsePublicKeys("-----BEGIN PRIVATE KEY-----"));
});
test("policy requires safe values and a future, documented waiver", () => {
  assert.match(renderPolicy(DEFAULT_POLICY), /min_quorum_signers = 2/);
  for (const patch of [
    { minVersion: "1.0" },
    { quorum: 0 },
    { grace: 9000 },
    { endpoints: 'example.com"\nmode="audit' },
    { waiver: true },
    {
      waiver: true,
      waiverTicket: "T1",
      waiverApprover: "Owner",
      waiverExpires: "2001-01-01T00:00:00Z",
    },
  ])
    assert.equal(renderPolicy({ ...DEFAULT_POLICY, ...patch }), "");
});
test("five fleet targets generate scoped templates", () => {
  for (const target of MDM_TARGETS) {
    const m = renderMdm(target, "1.2.3", target.domains);
    assert.equal(JSON.parse(m.linux).target, target.slug);
    assert(m.windows.includes(target.reg));
    assert(m.macos.includes(target.bundle));
    assert.equal(renderMdm(target, "1.2.3", "x.net\n[Registry]"), null);
  }
});
