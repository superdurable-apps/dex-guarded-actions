// A stand-in for your approval service, for trying signed approvals from a terminal:
//   node src/approve.ts keygen [--key-id ID] [--key FILE]        makes a key pair; prints the Worker's APPROVAL_PUBLIC_KEYS entry
//   node src/approve.ts decide <actionId> --approver NAME [--decision approve|reject] [--yes] [--api URL] [--key FILE]
// decide reads the action, shows what will run, checks that the payload hash is the arguments' own, asks you to
// confirm, signs the decision with the private key and sends it with APPROVER_TOKEN.
//
// The private key is encrypted with a passphrase that a person types at the terminal, so an agent that can read
// the key file still cannot sign. For scripts, APPROVAL_KEY_PASSPHRASE gives it instead. In production the approval
// service (a Slack handler, a page behind your single sign-on) is the only place the private key exists.
import { existsSync, openSync, readFileSync, writeFileSync } from "node:fs";
import { ReadStream, WriteStream } from "node:tty";
import { parseArgs } from "node:util";

import { generateApprovalKey, signDecision } from "./approval-signature.ts";
import { payloadHashOf } from "./contract.ts";

interface KeyFile {
  readonly keyId: string;
  /** PKCS #8, encrypted with the passphrase. */
  readonly privateKeyPem: string;
}

async function main(): Promise<void> {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      "key-id": { type: "string" },
      key: { type: "string", default: ".local/approval-key.json" },
      api: { type: "string", default: "http://127.0.0.1:8790" },
      approver: { type: "string" },
      decision: { type: "string", default: "approve" },
      yes: { type: "boolean", default: false },
    },
  });
  const [command, actionId] = positionals;
  if (command === "keygen") {
    if (existsSync(values.key!)) throw new Error(`${values.key} exists; remove it to make a new key`);
    const keyId = values["key-id"] ?? `approval-${new Date().toISOString().slice(0, 10)}`;
    const passphrase = await newPassphrase();
    const { privateKeyPem, publicKeyEntry } = generateApprovalKey(keyId, passphrase);
    writeFileSync(values.key!, `${JSON.stringify({ keyId, privateKeyPem } satisfies KeyFile)}\n`, { mode: 0o600 });
    process.stdout.write(`${publicKeyEntry}\n`);
    process.stderr.write(`private key: ${values.key}, encrypted with your passphrase; give the Worker APPROVAL_PUBLIC_KEYS=${publicKeyEntry}\n`);
    return;
  }
  const approver = values.approver?.trim();
  if (command !== "decide" || actionId === undefined || !approver) {
    throw new Error("usage: approve.ts keygen | approve.ts decide <actionId> --approver NAME [--decision approve|reject] [--yes]");
  }
  const decision = values.decision === "reject" ? "reject" : values.decision === "approve" ? "approve" : undefined;
  if (decision === undefined) throw new Error("--decision is approve or reject");
  const token = process.env.APPROVER_TOKEN;
  if (!token) throw new Error("APPROVER_TOKEN is required");
  const key = JSON.parse(readFileSync(values.key!, "utf8")) as KeyFile;
  const headers = { authorization: `Bearer ${token}`, "content-type": "application/json" };

  const viewed = await fetch(new URL(`/actions/${encodeURIComponent(actionId)}`, values.api), { headers });
  const action = (await viewed.json()) as Record<string, any>;
  if (!viewed.ok) throw new Error(`GET /actions/${actionId}: ${shown(action.error ?? viewed.status)}`);
  // Sign only what is shown: the hash must be the shown arguments' own.
  if (payloadHashOf(String(action.tool), action.arguments) !== action.payloadHash) throw new Error("the payload hash is not the hash of the arguments shown: not signing");
  process.stdout.write(
    [
      `${shown(action.tool)} · ${shown(action.target)}  (${shown(action.state)})`,
      `arguments:       ${shown(JSON.stringify(action.arguments))}`,
      `payload hash:    ${shown(action.payloadHash)}`,
      `asked by:        ${shown(action.requestedBy)} via ${shown(action.agent)}`,
      `agent's account: ${shown(action.reason)}  (unverified: written by the agent)`,
      "",
    ].join("\n"),
  );
  if (action.state !== "pending_approval") throw new Error("the action is not waiting for approval");
  if (!values.yes && (await ask(`${decision === "approve" ? "Approve" : "Reject"} this as ${shown(approver)}? [y/N] `, false)).trim().toLowerCase() !== "y") {
    throw new Error("not signed");
  }
  const passphrase = process.env.APPROVAL_KEY_PASSPHRASE ?? (await ask("Approval key passphrase: ", true));
  const signed = signDecision(key.privateKeyPem, key.keyId, { actionId, runId: String(action.runId), payloadHash: action.payloadHash, decision, approver }, new Date(), passphrase);
  const answer = await fetch(new URL(`/actions/${encodeURIComponent(actionId)}/decision`, values.api), {
    method: "POST",
    headers,
    body: JSON.stringify({ decision, approver, payloadHash: action.payloadHash, via: "approve-cli", ...signed }),
  });
  const body = (await answer.json()) as { accepted?: boolean; reason?: string };
  process.stdout.write(body.accepted ? `${decision === "approve" ? "Approved" : "Rejected"}, signed with key ${key.keyId}.\n` : `Refused: ${shown(body.reason)}\n`);
  if (!body.accepted) process.exitCode = 1;
}

/** Text from the API, shown at most 500 characters long and without control or invisible characters. */
function shown(value: unknown): string {
  return String(value ?? "").replace(/[\p{Cc}\p{Cf}]/gu, "?").slice(0, 500);
}

async function newPassphrase(): Promise<string> {
  const given = process.env.APPROVAL_KEY_PASSPHRASE;
  if (given !== undefined) {
    if (given.length < 8) throw new Error("APPROVAL_KEY_PASSPHRASE: at least 8 characters");
    return given;
  }
  const first = await ask("New approval key passphrase (at least 8 characters): ", true);
  if (first.length < 8) throw new Error("the passphrase needs at least 8 characters");
  if ((await ask("Again: ", true)) !== first) throw new Error("the passphrases differ");
  return first;
}

/** Asks on the terminal itself, never on stdin, so a piped command cannot answer; hidden turns echo off. */
function ask(question: string, hidden: boolean): Promise<string> {
  let fd: number;
  try {
    fd = openSync("/dev/tty", "r+");
  } catch {
    return Promise.reject(new Error("no terminal to ask on (use --yes and APPROVAL_KEY_PASSPHRASE in scripts)"));
  }
  const input = new ReadStream(fd);
  const output = new WriteStream(fd);
  output.write(question);
  if (hidden) input.setRawMode(true);
  return new Promise((resolve, reject) => {
    let answer = "";
    const end = (error?: Error) => {
      if (hidden) input.setRawMode(false);
      output.write(hidden ? "\n" : "");
      input.destroy();
      if (error) reject(error);
      else resolve(answer);
    };
    input.on("data", (chunk: Buffer) => {
      for (const character of chunk.toString("utf8")) {
        if (character === "\r" || character === "\n") return end();
        if (character === "\u0003") return end(new Error("cancelled"));
        if (character === "\u007f" || character === "\b") answer = answer.slice(0, -1);
        else answer += character;
      }
    });
  });
}

main().catch((error: unknown) => {
  console.error(error instanceof Error ? error.message : error);
  process.exit(1);
});
