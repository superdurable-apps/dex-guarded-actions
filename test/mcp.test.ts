// The stdio MCP adapter, as Claude Code or Codex runs it: a real process speaking newline-delimited JSON-RPC.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";

import { GATEWAY, apptest } from "./harness.ts";

const ADAPTER = new URL("../src/mcp/mcp-server.ts", import.meta.url).pathname;

/** Starts the adapter and returns a function that sends one request and waits for its answer. */
function startAdapter(api: string, environment: Record<string, string>) {
  const child = spawn(process.execPath, [ADAPTER, "--api", api, "--principal", "alice@example.com"], {
    env: { PATH: process.env.PATH ?? "", ...environment },
    stdio: ["pipe", "pipe", "pipe"],
  });
  const pending = new Map<number, (message: any) => void>();
  createInterface({ input: child.stdout! }).on("line", (line) => {
    const message = JSON.parse(line);
    pending.get(message.id)?.(message);
  });
  let next = 1;
  return {
    child,
    request(method: string, params: Record<string, unknown> = {}): Promise<any> {
      const id = next++;
      return new Promise((resolve) => {
        pending.set(id, resolve);
        child.stdin!.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
      });
    },
    stop: () => child.kill(),
  };
}

apptest("TestTheMcpAdapterAsksForActionsButCannotDecideThem", async (env) => {
  const adapter = startAdapter(env.base, { GATEWAY_TOKEN: GATEWAY });
  try {
    const init = await adapter.request("initialize", { protocolVersion: "2025-06-18", clientInfo: { name: "Claude Code" }, capabilities: {} });
    assert.equal(init.result.capabilities.tools.listChanged, true);
    const listed = await adapter.request("tools/list");
    assert.deepEqual(listed.result.tools.map((tool: any) => tool.name), ["block_ip", "disable_account", "action_status"]);

    const call = (name: string, args: Record<string, unknown>) => adapter.request("tools/call", { name, arguments: args });
    const reason = "Seen in 40 failed logins from this address in the last 10 minutes.";

    // Allowed by the stand-in gate: runs at once.
    const blocked = await call("block_ip", { cidr: "203.0.113.7", ttlMinutes: 60, reason });
    assert.equal(blocked.result.isError, false, blocked.result.content[0].text);
    assert.match(blocked.result.content[0].text, /Blocked 203\.0\.113\.7\/32/);
    assert.equal(env.waf.blocks().length, 1);
    assert.equal(Object.keys(env.waf.blocks()[0]?.holders ?? {})[0]?.startsWith("block_ip--"), true);

    // Always asks a person: the call returns at once with the payload to approve.
    const disable = await call("disable_account", { account: "jdoe@example.com", reason });
    assert.match(disable.result.content[0].text, /A person must approve payload sha256:[0-9a-f]{64}/);
    const actionId = /^(disable_account--\S+):/.exec(disable.result.content[0].text)?.[1];
    const status = await call("action_status", { actionId });
    const view = JSON.parse(status.result.content[0].text);
    assert.equal(view.state, "pending_approval");
    assert.equal(view.agent, "claude-code");
    assert.equal(view.requestedBy, "alice@example.com");
    assert.equal(env.idp.account("jdoe@example.com")?.status, "active");

    // The action's own refusal.
    const protectedRange = await call("block_ip", { cidr: "10.9.9.9", ttlMinutes: 60, reason });
    assert.equal(protectedRange.result.isError, true);
    assert.match(protectedRange.result.content[0].text, /protected range/);

    // A tool the gate has no rule for never reaches Dex.
    const unknown = await call("drop_database", { reason });
    assert.equal(unknown.result.isError, true);
    assert.match(unknown.result.content[0].text, /Refused by the gate \(rule unknown-tool\).*Nothing was sent to Dex/);
  } finally {
    adapter.stop();
  }
});

apptest("TestTheMcpAdapterRefusesToHoldTheApproverToken", async (env) => {
  const adapter = startAdapter(env.base, { GATEWAY_TOKEN: GATEWAY, APPROVER_TOKEN: "anything" });
  let stderr = "";
  adapter.child.stderr!.on("data", (chunk: Buffer) => (stderr += chunk.toString()));
  const code = await new Promise((resolve) => adapter.child.once("exit", resolve));
  assert.equal(code, 1);
  assert.match(stderr, /refusing to start with APPROVER_TOKEN/);
});
