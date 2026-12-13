// A stdio MCP server over the API, for trying the catalog with a local agent such as Claude Code or Codex:
//   claude mcp add guarded-actions -e GATEWAY_TOKEN=... -- node dist/mcp/mcp-server.js --api http://127.0.0.1:8790
// It stands in for your gateway: it lists the catalog, applies the stand-in gate, and sends allowed calls to the
// API. It holds only GATEWAY_TOKEN, so the agent behind it can ask for actions but never decide one.
// Hand-written JSON-RPC over newline-delimited stdio: no dependency. stdout carries only protocol messages.
import { createHash, randomUUID } from "node:crypto";
import { userInfo } from "node:os";
import { createInterface } from "node:readline";
import { parseArgs } from "node:util";

import { canonicalJson, type Catalog, type CatalogTool } from "../contract.ts";
import { standInGate } from "./standin-gate.ts";

const PROTOCOL_VERSION = "2025-06-18";
const SETTLE_MS = 6_000;
const MOVING_STATES = new Set(["checking", "confirming", "running", "deciding", "undoing"]);

const STATUS_TOOL = {
  name: "action_status",
  title: "Status of an action",
  description: "Where an action you asked for is: waiting for approval, done, refused, rejected, expired or undone.",
  inputSchema: { type: "object", additionalProperties: false, required: ["actionId"], properties: { actionId: { type: "string" } } },
  annotations: { title: "Status of an action", readOnlyHint: true, openWorldHint: false },
};

interface Message {
  readonly jsonrpc?: string;
  readonly id?: string | number | null;
  readonly method?: string;
  readonly params?: Record<string, unknown>;
}

export interface AdapterOptions {
  readonly api: string;
  readonly token: string;
  /** The person the agent acts for, as the stand-in gateway names them. */
  readonly principal: string;
  readonly fetch?: typeof globalThis.fetch;
}

export interface Adapter {
  handle(message: Message): Promise<Record<string, unknown> | undefined>;
  /** The catalog's version changed since the last tools/list: the client should list again. */
  catalogChanged(): Promise<boolean>;
}

export function createAdapter(options: AdapterOptions): Adapter {
  const fetchJson = options.fetch ?? globalThis.fetch;
  const session = `mcp-${randomUUID()}`;
  let clientName = "agent";
  let listedVersion: string | undefined;

  async function call(method: string, path: string, body?: unknown): Promise<{ status: number; body: any }> {
    const response = await fetchJson(new URL(path, options.api), {
      method,
      headers: { authorization: `Bearer ${options.token}`, ...(body === undefined ? {} : { "content-type": "application/json" }) },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(15_000),
    });
    const text = await response.text();
    return { status: response.status, body: text === "" ? undefined : JSON.parse(text) };
  }

  async function catalog(): Promise<Catalog> {
    const answer = await call("GET", "/tools");
    if (answer.status !== 200) throw new Error(`GET /tools answered ${answer.status}: ${answer.body?.error ?? ""}`);
    return answer.body as Catalog;
  }

  async function settle(actionId: string): Promise<Record<string, any>> {
    let last: Record<string, any> = {};
    for (const deadline = Date.now() + SETTLE_MS; Date.now() < deadline; ) {
      const answer = await call("GET", `/actions/${encodeURIComponent(actionId)}`);
      if (answer.status === 200) {
        last = answer.body;
        if (!MOVING_STATES.has(String(last.state))) return last;
      }
      await new Promise((resolve) => setTimeout(resolve, 250));
    }
    return last;
  }

  async function runTool(name: string, args: Record<string, unknown>): Promise<{ text: string; isError: boolean }> {
    if (name === STATUS_TOOL.name) {
      const answer = await call("GET", `/actions/${encodeURIComponent(String(args.actionId ?? ""))}`);
      return { text: JSON.stringify(answer.body, null, 2), isError: answer.status !== 200 };
    }
    const tool: CatalogTool | undefined = (await catalog()).tools.find((entry) => entry.name === name);
    const { reason, ...toolArgs } = args;
    const verdict = standInGate(tool, toolArgs);
    if (verdict.decision === "deny") return { text: `Refused by the gate (rule ${verdict.rule}): ${verdict.reason}. Nothing was sent to Dex.`, isError: true };
    // Retries of this call in this session find the same action; another session asks again.
    const idempotencyKey = createHash("sha256").update(`${session}\0${name}\0${canonicalJson(toolArgs)}`).digest("hex").slice(0, 32);
    const started = await call("POST", "/actions", {
      tool: name,
      arguments: toolArgs,
      reason,
      requestedBy: options.principal,
      agent: clientName,
      session,
      gate: { decision: verdict.decision, rule: verdict.rule },
      idempotencyKey,
    });
    if (started.status !== 202) {
      const problems = Array.isArray(started.body?.problems) ? `\n${started.body.problems.map((problem: string) => `- ${problem}`).join("\n")}` : "";
      return { text: `Not started: ${started.body?.error ?? started.status}${problems}`, isError: true };
    }
    const actionId = String(started.body.actionId);
    const view = await settle(actionId);
    const state = String(view.state ?? "unknown");
    const lines = [`${actionId}: ${view.status ?? state}`];
    if (state === "pending_approval") {
      lines.push(
        `A person must approve payload ${started.body.payloadHash} before it runs (${view.approval?.by === "action" ? "this action always asks" : `gate rule ${verdict.rule}`}).`,
        `This call does not wait. Check later with action_status {"actionId": "${actionId}"}.`,
      );
    } else if (MOVING_STATES.has(state)) {
      lines.push(`Still moving. Check with action_status {"actionId": "${actionId}"}.`);
    }
    return { text: lines.join("\n"), isError: state === "refused" || state === "failed" };
  }

  return {
    async handle(message) {
      const reply = (result: unknown) => ({ jsonrpc: "2.0", id: message.id ?? null, result });
      if (message.id === undefined) return undefined;
      switch (message.method) {
        case "initialize":
          clientName = agentNameOf((message.params?.clientInfo as { name?: unknown } | undefined)?.name);
          return reply({
            protocolVersion: typeof message.params?.protocolVersion === "string" ? message.params.protocolVersion : PROTOCOL_VERSION,
            capabilities: { tools: { listChanged: true } },
            serverInfo: { name: "dex-guarded-actions", version: "0.1.0" },
          });
        case "ping":
          return reply({});
        case "tools/list": {
          const current = await catalog();
          listedVersion = current.version;
          return reply({ tools: [...current.tools, STATUS_TOOL] });
        }
        case "tools/call": {
          const name = String(message.params?.name ?? "");
          const args = (message.params?.arguments ?? {}) as Record<string, unknown>;
          try {
            const result = await runTool(name, args);
            return reply({ content: [{ type: "text", text: result.text }], isError: result.isError });
          } catch (error) {
            return reply({ content: [{ type: "text", text: `failed: ${error instanceof Error ? error.message : String(error)}` }], isError: true });
          }
        }
        default:
          return { jsonrpc: "2.0", id: message.id ?? null, error: { code: -32601, message: `unknown method ${String(message.method)}` } };
      }
    },
    async catalogChanged() {
      if (listedVersion === undefined) return false;
      const current = await catalog();
      return current.version !== listedVersion;
    },
  };
}

/** A client name as an agent name: claude-code, codex, ... */
function agentNameOf(clientName: unknown): string {
  const name = String(clientName ?? "").toLowerCase().replace(/[^a-z0-9._-]+/g, "-").replace(/^[-._]+|[-._]+$/g, "").slice(0, 48);
  return name === "" ? "agent" : name;
}

async function main(): Promise<void> {
  const { values } = parseArgs({ options: { api: { type: "string" }, principal: { type: "string" } } });
  const token = process.env.GATEWAY_TOKEN;
  if (!values.api || !token) throw new Error("--api and GATEWAY_TOKEN are required");
  if (process.env.APPROVER_TOKEN) throw new Error("refusing to start with APPROVER_TOKEN in the environment: the agent's side must never be able to decide");
  const adapter = createAdapter({ api: values.api, token, principal: values.principal ?? process.env.MCP_PRINCIPAL ?? userInfo().username });
  const write = (message: unknown) => process.stdout.write(`${JSON.stringify(message)}\n`);
  // Tools added or changed by a deploy reach the client without a restart.
  const poll = setInterval(() => {
    adapter.catalogChanged().then(
      (changed) => changed && write({ jsonrpc: "2.0", method: "notifications/tools/list_changed" }),
      (error: unknown) => console.error("catalog poll:", error instanceof Error ? error.message : error),
    );
  }, 10_000);
  poll.unref();
  for await (const line of createInterface({ input: process.stdin })) {
    if (line.trim() === "") continue;
    let message: Message;
    try {
      message = JSON.parse(line) as Message;
    } catch {
      write({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "parse error" } });
      continue;
    }
    const answer = await adapter.handle(message);
    if (answer !== undefined) write(answer);
  }
}

if (process.argv[1] !== undefined && /mcp-server\.(ts|js)$/.test(process.argv[1])) {
  main().catch((error: unknown) => {
    console.error(error instanceof Error ? error.message : error);
    process.exit(1);
  });
}
