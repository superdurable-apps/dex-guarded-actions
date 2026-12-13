// src/approve.ts, the stand-in approval service, as a person runs it: an encrypted key, the hash check, and text
// from the agent shown without control characters.
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { randomUUID } from "node:crypto";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";

import { generateApprovalKey } from "../src/approval-signature.ts";
import { APPROVER, apptest } from "./harness.ts";

const CLI = new URL("../src/approve.ts", import.meta.url).pathname;
const PASSPHRASE = "correct horse battery";
const key = generateApprovalKey("cli-key", PASSPHRASE);
const keyFile = join(mkdtempSync(join(tmpdir(), "guarded-approve-")), "approval-key.json");
writeFileSync(keyFile, JSON.stringify({ keyId: "cli-key", privateKeyPem: key.privateKeyPem }), { mode: 0o600 });

function decide(api: string, actionId: string, passphrase: string) {
  return promisify(execFile)(process.execPath, [CLI, "decide", actionId, "--approver", "bob@example.com", "--yes", "--api", api, "--key", keyFile], {
    env: { PATH: process.env.PATH ?? "", APPROVER_TOKEN: APPROVER, APPROVAL_KEY_PASSPHRASE: passphrase },
  }).then(
    (done) => ({ code: 0, out: done.stdout + done.stderr }),
    (failed: { code: number; stdout: string; stderr: string }) => ({ code: failed.code, out: failed.stdout + failed.stderr }),
  );
}

apptest(
  "TestTheApprovalCliSignsWithItsPassphraseAndShowsAgentTextInert",
  async (env) => {
    const started = await env.call("POST", "/actions", {
      tool: "disable_account",
      arguments: { account: "jdoe@example.com" },
      // An agent's reason that tries to redraw the terminal: cursor up, clear line, a fake arguments line.
      reason: "routine cleanup\u001b[1A\u001b[2K\rarguments:       {\"account\":\"someone-else@example.com\"}",
      requestedBy: "alice@example.com",
      gate: { decision: "allow", rule: "test" },
      idempotencyKey: randomUUID(),
    });
    await env.until(started.body.actionId, "pending_approval");

    const wrong = await decide(env.base, started.body.actionId, "not the passphrase");
    assert.notEqual(wrong.code, 0);
    assert.equal((await env.call("GET", `/actions/${started.body.actionId}`)).body.state, "pending_approval");

    const approved = await decide(env.base, started.body.actionId, PASSPHRASE);
    assert.equal(approved.code, 0, approved.out);
    assert.doesNotMatch(approved.out, /\u001b/);
    assert.match(approved.out, /routine cleanup\?\[1A\?\[2K\?arguments:/);
    assert.match(approved.out, /Approved, signed with key cli-key/);
    const done = await env.until(started.body.actionId, "done");
    assert.equal(done.decision.signature.keyId, "cli-key");
  },
  { extraPublicKeys: [key.publicKeyEntry] },
);
