// The contract end to end, on a real Dex engine: what runs at once, what waits for a person, what is refused,
// and what may never change anything.
import assert from "node:assert/strict";
import { test } from "node:test";

import { randomUUID } from "node:crypto";

import { IdReusePolicy } from "@superdurable/dex";

import { action } from "../src/contract.ts";
import { ACTIONS } from "../src/actions.ts";
import { checkApprovalKeys } from "../src/runner.ts";
import { APPROVER, GATEWAY, apptest, signAs } from "./harness.ts";

const REASON = "Seen in 40 failed logins from this address in the last 10 minutes.";

/** A request to block an IP, with a fresh idempotency key unless extra names one. */
function blockIp(cidr: string, ttlMinutes: number, extra: Record<string, unknown> = {}) {
  return { tool: "block_ip", arguments: { cidr, ttlMinutes }, reason: REASON, requestedBy: "alice@example.com", agent: "test-agent", session: "s-1", gate: { decision: "allow", rule: "short-containment" }, idempotencyKey: randomUUID(), ...extra };
}

function disableAccount(account: string, extra: Record<string, unknown> = {}) {
  return { tool: "disable_account", arguments: { account }, reason: REASON, requestedBy: "alice@example.com", agent: "test-agent", session: "s-1", gate: { decision: "allow", rule: "test" }, idempotencyKey: randomUUID(), ...extra };
}

apptest("TestCatalogListsEveryActionAsAnMcpTool", async (env) => {
  const answer = await env.call("GET", "/tools");
  assert.equal(answer.status, 200);
  assert.match(answer.body.version, /^[0-9a-f]{16}$/);
  const names = answer.body.tools.map((tool: any) => tool.name);
  assert.deepEqual(names, ["block_ip", "disable_account"]);
  const disable = answer.body.tools[1];
  assert.deepEqual(disable.inputSchema.required, ["account", "reason"]);
  assert.equal(disable.inputSchema.additionalProperties, false);
  assert.equal(disable.annotations.destructiveHint, true);
  assert.deepEqual(disable._meta["io.superdurable/approval"], "always");
  assert.equal(disable._meta["io.superdurable/signed-approval"], true);
  assert.equal(answer.body.tools[0]._meta["io.superdurable/signed-approval"], false);
  assert.ok(disable._meta["io.superdurable/risk"].includes("env:prod"));
  // The same declarations always give the same version.
  assert.equal((await env.call("GET", "/tools")).body.version, answer.body.version);
});

apptest("TestBlockIpAllowedByTheGateRunsAndUndoesItself", async (env) => {
  const started = await env.call("POST", "/actions", blockIp("203.0.113.7", 60));
  assert.equal(started.status, 202, JSON.stringify(started.body));
  assert.equal(started.body.needsApproval, false);
  const active = await env.until(started.body.actionId, "active");
  assert.equal(active.target, "203.0.113.7/32 for 60 min");
  assert.deepEqual(env.waf.blocks().map((block) => block.cidr), ["203.0.113.7/32"]);
  // The TTL is a durable Timer: skip it instead of waiting an hour.
  await env.skipTimer(started.body.actionId, "AwaitUndo", "undo-after");
  const undone = await env.until(started.body.actionId, "undone");
  assert.match(undone.undo.outcome.summary, /Lifted the block on 203.0.113.7\/32/);
  assert.deepEqual(env.waf.blocks(), []);
});

apptest("TestDisableAccountAlwaysWaitsAndOnlyASignedApprovalByAnotherPersonRunsIt", async (env) => {
  // The gate said allow, but this action's floor is "always", and approving it needs a signature.
  const started = await env.call("POST", "/actions", disableAccount("jdoe@example.com"));
  assert.equal(started.status, 202);
  assert.equal(started.body.needsApproval, true);
  assert.equal(started.body.approvalBy, "action");
  const id = started.body.actionId;
  const hash = started.body.payloadHash;
  const pending = await env.until(id, "pending_approval");
  assert.deepEqual([pending.approval.by, pending.approval.signed], ["action", true]);
  assert.match(pending.runId, /\S/);
  assert.equal(env.idp.account("jdoe@example.com")?.status, "active");

  const decide = (body: Record<string, unknown>, token: string | null = APPROVER) => env.call("POST", `/actions/${id}/decision`, body, token);
  const fields = { actionId: id, runId: pending.runId as string, payloadHash: hash, decision: "approve" as const, approver: "bob@example.com" };
  const refusedWith = async (body: Record<string, unknown>, reason: RegExp) => {
    const answer = await decide(body);
    assert.equal(answer.status, 409, JSON.stringify(answer.body));
    assert.match(answer.body.reason, reason);
  };
  // The agent's side holds only the gateway token: it cannot decide.
  assert.equal((await decide({ ...fields, ...signAs(fields) }, GATEWAY)).status, 403);
  assert.equal((await decide({ ...fields, ...signAs(fields) }, null)).status, 401);
  // Whoever reaches the API, or Dex, without the approval service's key cannot approve.
  await refusedWith(fields, /needs a signed approval/);
  await refusedWith({ ...fields, ...signAs(fields, { key: "untrusted" }) }, /signature does not match/);
  // A signature binds the action, the hash, the decision and the approver.
  await refusedWith({ ...fields, approver: "carol@example.com", ...signAs(fields) }, /signature does not match/);
  await refusedWith({ ...fields, ...signAs({ ...fields, actionId: "disable_account--other" }) }, /signature does not match/);
  await refusedWith({ ...fields, ...signAs({ ...fields, decision: "reject" }) }, /signature does not match/);
  await refusedWith({ ...fields, ...signAs({ ...fields, runId: "another-run" }) }, /signature does not match/);
  await refusedWith({ ...fields, ...signAs(fields, { now: new Date(Date.now() - 10 * 60_000) }) }, /older than 5 minutes/);
  await refusedWith({ ...fields, ...signAs(fields), signedAt: new Date().toUTCString() }, /must be a UTC time/);
  // A hash for other arguments approves nothing, signed or not.
  const other = { ...fields, payloadHash: `sha256:${"0".repeat(64)}` };
  await refusedWith({ ...other, ...signAs(other) }, /payload hash is not this action's/);
  // The person the agent acts for cannot approve, even with a valid signature, nor with an invisible character.
  const self = { ...fields, approver: "alice@example.com" };
  await refusedWith({ ...self, ...signAs(self) }, /cannot approve its action/);
  const disguised = { ...fields, approver: "alice@example.com\u200b" };
  await refusedWith({ ...disguised, ...signAs(disguised) }, /control or invisible characters/);
  const wide = { ...fields, approver: "ａｌｉｃｅ@example.com" };
  await refusedWith({ ...wide, ...signAs(wide) }, /cannot approve its action/);
  // Nor can anyone in Dex Web: its form cannot sign.
  await assert.rejects(env.client.invokeRPC(env.flow.decideFromDexWeb, id, { decision: "approve", approver: "bob@example.com", payloadHash: hash }), /needs a signed approval/);
  assert.equal((await env.call("GET", `/actions/${id}`)).body.state, "pending_approval");

  // Signed with the second trusted key: a rotation in progress.
  const approved = await decide({ ...fields, ...signAs(fields, { key: 1 }) });
  assert.equal(approved.status, 200, JSON.stringify(approved.body));
  const done = await env.until(id, "done");
  assert.equal(done.decision.approver, "bob@example.com");
  assert.equal(done.decision.signature.keyId, "key-2027-03");
  assert.match(done.outcome.summary, /Disabled jdoe@example.com and ended 3 session/);
  assert.equal(env.idp.account("jdoe@example.com")?.status, "disabled");
  // The first decision wins.
  const late = { ...fields, decision: "reject" as const, approver: "carol@example.com" };
  assert.equal((await decide({ ...late, ...signAs(late) })).status, 409);
});

apptest("TestAnActionWithoutSignedApprovalCanBeApprovedInDexWeb", async (env) => {
  const started = await env.call("POST", "/actions", blockIp("203.0.113.0/24", 2880, { gate: { decision: "approval", rule: "wide-or-long-block" } }));
  const pending = await env.until(started.body.actionId, "pending_approval");
  assert.equal(pending.approval.signed, false);
  const answer = await env.client.invokeRPC(env.flow.decideFromDexWeb, started.body.actionId, { decision: "approve", approver: "bob@example.com", payloadHash: started.body.payloadHash });
  assert.equal(answer.accepted, true);
  const active = await env.until(started.body.actionId, "active");
  assert.equal(active.decision.via, "dex-web");
  assert.equal(env.waf.blocks()[0]?.cidr, "203.0.113.0/24");
});

apptest("TestASignatureNeverCarriesOverToAnotherRun", async (env) => {
  const started = await env.call("POST", "/actions", disableAccount("jdoe@example.com"));
  const id = started.body.actionId;
  const pending = await env.until(id, "pending_approval");
  const fields = { actionId: id, runId: pending.runId as string, payloadHash: started.body.payloadHash as string, decision: "approve" as const, approver: "bob@example.com" };
  const captured = { ...fields, ...signAs(fields) };
  assert.equal((await env.call("POST", `/actions/${id}/decision`, captured, APPROVER)).status, 200);
  await env.until(id, "done");
  const request = (await env.client.getAttributes(id, (await import("../src/flow/guarded-action-flow.ts")).actionRequest))[0]!;
  // Someone who can reach Dex starts the same request again under the same Flow ID, then replays the signature.
  await env.client.startFlow(env.flow, id, request, { idReusePolicy: IdReusePolicy.ALLOW_IF_NOT_RUNNING });
  await env.until(id, "pending_approval");
  const replayed = await env.call("POST", `/actions/${id}/decision`, captured, APPROVER);
  assert.equal(replayed.status, 409);
  assert.match(replayed.body.reason, /signature does not match/);
  // Or under another Flow ID: the run refuses a request that is not its own.
  await env.client.startFlow(env.flow, "disable_account--elsewhere", request);
  const elsewhere = await env.until("disable_account--elsewhere", "refused");
  assert.match(elsewhere.refusal, /not this run's Flow ID/);
});

apptest("TestAShortBlockEndingNeverLiftsALongerOne", async (env) => {
  const long = await env.call("POST", "/actions", blockIp("203.0.113.0/24", 7 * 24 * 60, { gate: { decision: "approval", rule: "wide-or-long-block" } }));
  await env.until(long.body.actionId, "pending_approval");
  await env.client.invokeRPC(env.flow.decideFromDexWeb, long.body.actionId, { decision: "approve", approver: "bob@example.com", payloadHash: long.body.payloadHash });
  await env.until(long.body.actionId, "active");
  const short = await env.call("POST", "/actions", blockIp("203.0.113.0/24", 5));
  await env.until(short.body.actionId, "active");
  await env.skipTimer(short.body.actionId, "AwaitUndo", "undo-after");
  const undone = await env.until(short.body.actionId, "undone");
  assert.match(undone.undo.outcome.summary, /stays blocked by another action/);
  const [block] = env.waf.blocks();
  assert.equal(block?.cidr, "203.0.113.0/24");
  assert.deepEqual(Object.keys(block?.holders ?? {}), [long.body.actionId]);
});

test("TestSignedApprovalsAreCheckedAtDeclarationAndStartup", () => {
  // A Worker whose actions need signatures must trust a key.
  assert.throws(() => checkApprovalKeys(ACTIONS, new Map()), /disable_account need signed approvals/);
  // A gate must never be able to let a signed action run unsigned.
  const declare = (inputSchema: any, extra: Record<string, unknown> = {}) =>
    action({ name: "x_y", title: "x", description: "x", inputSchema, risk: [], target: () => "", refuse: () => undefined, perform: async () => ({ summary: "" }), ...extra });
  assert.throws(() => declare({ type: "object", additionalProperties: false }, { approval: "gate", signedApproval: true }), /needs approval "always"/);
  // A schema this contract cannot enforce is refused when the action is declared.
  assert.throws(() => declare({ type: "object", additionalProperties: false, properties: { n: { type: ["integer", "string"] } } }), /type must be one of/);
  assert.throws(() => declare({ type: "object", additionalProperties: false, properties: { n: { type: "integer", pattern: "^1$" } } }), /"pattern" is not enforced for type integer/);
  assert.throws(() => declare({ type: "object", additionalProperties: false, properties: { s: { type: "string", format: "email" } } }), /"format" is not enforced/);
  assert.throws(() => declare({ type: "object", additionalProperties: false, required: ["missing"] }), /required property "missing" has no schema/);
});

apptest("TestRejectedAndExpiredActionsChangeNothing", async (env) => {
  // Stopping is always safe: rejecting needs no signature, even for an action whose approval does.
  const rejected = await env.call("POST", "/actions", disableAccount("bob@example.com"));
  await env.until(rejected.body.actionId, "pending_approval");
  const no = await env.call("POST", `/actions/${rejected.body.actionId}/decision`, { decision: "reject", approver: "carol@example.com", payloadHash: rejected.body.payloadHash }, APPROVER);
  assert.equal(no.status, 200);
  await env.until(rejected.body.actionId, "rejected");

  const expired = await env.call("POST", "/actions", blockIp("203.0.113.0/24", 2880, { gate: { decision: "approval", rule: "wide-or-long-block" } }));
  assert.equal(expired.body.approvalBy, "gate");
  await env.until(expired.body.actionId, "pending_approval");
  await env.skipTimer(expired.body.actionId, "AwaitDecision", "approval-expiry");
  await env.until(expired.body.actionId, "expired");

  assert.equal(env.idp.account("bob@example.com")?.status, "active");
  assert.deepEqual(env.waf.blocks(), []);
});

apptest("TestTheActionsOwnRefusalsHoldWhateverTheGateSaid", async (env) => {
  const cases = [
    { body: blockIp("10.1.2.3", 60), reason: /overlaps the protected range 10\.0\.0\.0\/8/ },
    { body: blockIp("203.0.0.0/8", 60), reason: /wider than the widest block/ },
    { body: disableAccount("breakglass-admin@example.com"), reason: /break-glass account/ },
    { body: disableAccount("ceo@example.com"), reason: /protected account/ },
  ];
  for (const { body, reason } of cases) {
    const started = await env.call("POST", "/actions", body);
    assert.equal(started.status, 202, JSON.stringify(started.body));
    const refused = await env.until(started.body.actionId, "refused");
    assert.match(refused.refusal, reason);
  }
  assert.deepEqual(env.waf.blocks(), []);
  assert.equal(env.idp.account("breakglass-admin@example.com")?.status, "active");
});

apptest("TestTheSameKeyFindsTheSameActionAndRefusesOtherArguments", async (env) => {
  const first = await env.call("POST", "/actions", blockIp("203.0.113.9", 30, { idempotencyKey: "incident-42-block" }));
  const again = await env.call("POST", "/actions", blockIp("203.0.113.9", 30, { idempotencyKey: "incident-42-block" }));
  assert.equal(first.status, 202);
  assert.equal(again.status, 202);
  assert.equal(again.body.actionId, first.body.actionId);
  await env.until(first.body.actionId, "active");
  assert.equal(env.waf.blocks().length, 1);
  const other = await env.call("POST", "/actions", blockIp("203.0.113.10", 30, { idempotencyKey: "incident-42-block" }));
  assert.equal(other.status, 409);
  assert.equal(other.body.actionId, first.body.actionId);
  // The key names one request: another requester or gate decision under it is refused too.
  assert.equal((await env.call("POST", "/actions", blockIp("203.0.113.9", 30, { idempotencyKey: "incident-42-block", requestedBy: "carol@example.com" }))).status, 409);
  assert.equal((await env.call("POST", "/actions", blockIp("203.0.113.9", 30, { idempotencyKey: "incident-42-block", gate: { decision: "approval", rule: "x" } }))).status, 409);
  // And there is no default key: one person's old run is never handed to the next who asks the same.
  const { idempotencyKey: _key, ...keyless } = blockIp("203.0.113.11", 30);
  assert.equal((await env.call("POST", "/actions", keyless)).status, 400);
});

apptest("TestTheApiRefusesWhatTheContractDoesNotAllow", async (env) => {
  assert.equal((await env.call("GET", "/tools", undefined, null)).status, 401);
  assert.equal((await env.call("GET", "/tools", undefined, APPROVER)).status, 403);
  assert.equal((await env.call("POST", "/actions", blockIp("203.0.113.7", 60), APPROVER)).status, 403);
  assert.equal((await env.call("POST", "/actions", { ...blockIp("203.0.113.7", 60), tool: "drop_database" })).status, 404);
  const invalid = await env.call("POST", "/actions", { ...blockIp("203.0.113.7", 60), arguments: { cidr: "203.0.113.7", ttlMinutes: 1, extra: true } });
  assert.equal(invalid.status, 400);
  assert.deepEqual(invalid.body.problems, ["arguments.ttlMinutes: must be at least 5", "arguments.extra: is not allowed"]);
  // Names on Object.prototype are not properties of the schema.
  const prototypeKeys = await env.call("POST", "/actions", { ...blockIp("203.0.113.7", 60), arguments: JSON.parse('{"cidr":"203.0.113.7","ttlMinutes":60,"constructor":1,"toString":"x","__proto__":{"a":1}}') });
  assert.equal(prototypeKeys.status, 400);
  assert.deepEqual(prototypeKeys.body.problems, ["arguments.constructor: is not allowed", "arguments.toString: is not allowed", "arguments.__proto__: is not allowed"]);
  assert.equal((await env.call("GET", "/actions/%E0%A4%A")).status, 404);
  const denied = await env.call("POST", "/actions", blockIp("203.0.113.7", 60, { gate: { decision: "deny", rule: "x" } }));
  assert.equal(denied.status, 400);
  assert.equal((await env.call("POST", "/actions", { ...blockIp("203.0.113.7", 60), reason: "short" })).status, 400);
  // No gate decision at all counts as "ask a person".
  const { gate: _gate, ...ungated } = blockIp("203.0.113.8", 60);
  const asked = await env.call("POST", "/actions", ungated);
  assert.equal(asked.body.needsApproval, true);
  assert.equal(asked.body.approvalBy, "gate");
});
