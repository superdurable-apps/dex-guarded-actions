// The HTTP API: the contract a policy gateway calls. GATEWAY_TOKEN lists tools, starts actions and reads them;
// APPROVER_TOKEN decides them and reads them. Nothing here decides policy: the gateway's decision arrives with the
// call, and the Flow adds the action's own checks.
import { createHash, timingSafeEqual } from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";

import { FlowAlreadyStartedError, FlowNotActiveOrNotFoundError, FlowNotFoundError, IdReusePolicy, InitialAttribute, type Client } from "@superdurable/dex";

import { canonicalJson, catalogOf, payloadHashOf, schemaProblems, type Action } from "./contract.ts";
import {
  actionArguments,
  actionPlan,
  actionRequest,
  actionState,
  actionStatus,
  actionSubtitle,
  actionTitle,
  agentReason,
  agentSession,
  approvalExpiresAt,
  decision,
  failure,
  gateSummary,
  outcome,
  payloadHash,
  refusal,
  undoOutcome,
  type ActionRequest,
  type DecideInput,
  type GateDecision,
  type GuardedActionFlow,
} from "./flow/guarded-action-flow.ts";

const MAX_BODY_BYTES = 64 * 1024;
const KEY_PATTERN = /^[A-Za-z0-9._:-]{1,96}$/;
const ACTION_ID_PATTERN = /^[a-z][a-z0-9_]{1,62}--[A-Za-z0-9._:-]{1,96}$/;

export interface ApiOptions {
  readonly client: Client;
  readonly flow: GuardedActionFlow;
  readonly actions: readonly Action<any>[];
  readonly gatewayToken: string;
  readonly approverToken: string;
}

type Role = "gateway" | "approver";

interface Reply {
  readonly status: number;
  readonly body: unknown;
}

class HttpError extends Error {
  public readonly status: number;
  public readonly extra: Readonly<Record<string, unknown>>;
  public constructor(status: number, message: string, extra: Readonly<Record<string, unknown>> = {}) {
    super(message);
    this.status = status;
    this.extra = extra;
  }
}

export function createApiServer(options: ApiOptions): Server {
  if (!options.gatewayToken || !options.approverToken || options.gatewayToken === options.approverToken) {
    throw new Error("GATEWAY_TOKEN and APPROVER_TOKEN must both be set, and differ");
  }
  const tokens: ReadonlyArray<readonly [Role, Buffer]> = [
    ["gateway", tokenDigest(options.gatewayToken)],
    ["approver", tokenDigest(options.approverToken)],
  ];
  const byName = new Map(options.actions.map((entry) => [entry.name, entry]));
  const catalog = catalogOf(options.actions);

  async function route(request: IncomingMessage): Promise<Reply> {
    const url = new URL(request.url ?? "/", "http://localhost");
    const method = request.method ?? "GET";
    if (method === "GET" && url.pathname === "/healthz") return { status: 200, body: { ok: true } };
    const role = roleOf(request, tokens);
    if (role === undefined) throw new HttpError(401, "a valid bearer token is required");
    let segments: string[];
    try {
      segments = url.pathname.split("/").filter((segment) => segment !== "").map(decodeURIComponent);
    } catch {
      throw new HttpError(404, "no such route");
    }

    if (method === "GET" && url.pathname === "/tools") {
      requireRole(role, "gateway");
      return { status: 200, body: catalog };
    }
    if (method === "POST" && url.pathname === "/actions") {
      requireRole(role, "gateway");
      return startAction(await readJson(request));
    }
    if (segments[0] === "actions" && segments.length >= 2) {
      const actionId = segments[1]!;
      if (!ACTION_ID_PATTERN.test(actionId)) throw new HttpError(404, "no such action");
      if (method === "GET" && segments.length === 2) return { status: 200, body: await readAction(actionId) };
      if (method === "POST" && segments.length === 3 && segments[2] === "decision") {
        requireRole(role, "approver");
        return decide(actionId, await readJson(request));
      }
    }
    throw new HttpError(404, "no such route");
  }

  async function startAction(body: Record<string, unknown>): Promise<Reply> {
    const tool = String(body.tool ?? "");
    const declared = byName.get(tool);
    if (declared === undefined) throw new HttpError(404, `no tool ${JSON.stringify(tool)}`);
    const args = body.arguments;
    if (args === null || typeof args !== "object" || Array.isArray(args)) throw new HttpError(400, "arguments must be an object");
    const problems = schemaProblems(declared.inputSchema, args);
    if (problems.length > 0) throw new HttpError(400, "the arguments do not match the tool's input schema", { problems });
    const reason = text(body.reason, "reason", 10, 2000);
    const requestedBy = text(body.requestedBy, "requestedBy", 1, 200);
    const agent = body.agent === undefined ? "unknown" : text(body.agent, "agent", 1, 64);
    const session = body.session === undefined ? "" : text(body.session, "session", 1, 128);
    const gate = gateOf(body.gate);
    const hash = payloadHashOf(tool, args as Record<string, unknown>);
    // Required: a key derived from the arguments alone would hand one person's old run to anyone who asks the same later.
    const key = typeof body.idempotencyKey === "string" ? body.idempotencyKey : "";
    if (!KEY_PATTERN.test(key)) throw new HttpError(400, "idempotencyKey is required: 1 to 96 letters, digits and . _ : -, one per request");
    const actionId = `${tool}--${key}`;
    const request: ActionRequest = {
      actionId,
      tool,
      arguments: args as Record<string, unknown>,
      payloadHash: hash,
      idempotencyKey: key,
      requestedBy,
      agent,
      session,
      reason,
      gate,
      requestedAt: new Date().toISOString(),
    };
    try {
      await options.client.startFlow(options.flow, actionId, request, {
        idReusePolicy: IdReusePolicy.DISALLOW,
        // A retry of this start (same key, arguments, requester and gate decision) gets this run back; anything else
        // under the same key is another request, refused below.
        requestId: `${actionId}/${createHash("sha256").update(`${hash}\0${requestedBy}\0${gate.decision}`, "utf8").digest("hex").slice(0, 32)}`,
        ignoreAlreadyStarted: true,
        attributes: [
          InitialAttribute.of(actionRequest, request),
          InitialAttribute.of(actionState, "checking"),
          InitialAttribute.of(actionStatus, "Checking the request"),
          InitialAttribute.of(payloadHash, hash),
          InitialAttribute.of(actionTitle, `${tool} · ${declared.target(args)}`),
          InitialAttribute.of(actionSubtitle, `for ${requestedBy} via ${agent}`),
          InitialAttribute.of(actionArguments, canonicalJson(args)),
          InitialAttribute.of(gateSummary, `${gate.decision} (rule ${gate.rule})`),
          InitialAttribute.of(agentReason, reason),
          ...(session === "" ? [] : [InitialAttribute.of(agentSession, session)]),
        ],
      });
    } catch (error) {
      if (error instanceof FlowAlreadyStartedError) {
        throw new HttpError(409, "this idempotency key was already used for another request (other arguments, requester or gate decision)", { actionId });
      }
      throw error;
    }
    const approvalBy = declared.approval === "always" ? "action" : gate.decision === "approval" ? "gate" : "";
    return { status: 202, body: { actionId, payloadHash: hash, needsApproval: approvalBy !== "", approvalBy, statusPath: `/actions/${actionId}` } };
  }

  async function readAction(actionId: string): Promise<Record<string, unknown>> {
    let values;
    try {
      values = await options.client.getAttributes(actionId, actionRequest, actionState, actionStatus, payloadHash, actionPlan, approvalExpiresAt, decision, outcome, undoOutcome, refusal, failure);
    } catch (error) {
      if (error instanceof FlowNotFoundError || error instanceof FlowNotActiveOrNotFoundError) throw new HttpError(404, "no such action");
      throw error;
    }
    const [request, state, status, hash, plan, expiresAt, taken, performed, undone, refused, failed] = values;
    if (request === undefined) throw new HttpError(404, "no such action");
    // An approval service signs the run ID: its signature never carries over to another run of this action.
    const { runId } = await options.client.describeFlow(actionId);
    return {
      actionId,
      runId,
      tool: request.tool,
      arguments: request.arguments,
      payloadHash: hash ?? request.payloadHash,
      state: state ?? null,
      status: status ?? null,
      target: plan?.target ?? null,
      requestedBy: request.requestedBy,
      agent: request.agent,
      session: request.session,
      reason: request.reason,
      gate: request.gate,
      requestedAt: request.requestedAt,
      approval: plan === undefined ? null : { needed: plan.needsApproval, by: plan.approvalBy || null, signed: plan.signedApproval, expiresAt: expiresAt ?? null },
      decision: taken ?? null,
      outcome: performed ?? null,
      undo: plan?.undoAfterMs == null ? null : { afterMs: plan.undoAfterMs, outcome: undone ?? null },
      refusal: refused ?? null,
      failure: failed ?? null,
    };
  }

  async function decide(actionId: string, body: Record<string, unknown>): Promise<Reply> {
    const input: DecideInput = {
      decision: String(body.decision ?? ""),
      approver: String(body.approver ?? ""),
      payloadHash: String(body.payloadHash ?? ""),
      via: body.via === undefined ? "api" : text(body.via, "via", 1, 32),
      ...(body.signature === undefined
        ? {}
        : { signature: text(body.signature, "signature", 1, 200), keyId: text(body.keyId, "keyId", 1, 64), signedAt: text(body.signedAt, "signedAt", 1, 40) }),
    };
    try {
      const answer = await options.client.invokeRPC(options.flow.decideAction, actionId, input);
      return { status: answer.accepted ? 200 : 409, body: answer };
    } catch (error) {
      if (error instanceof FlowNotFoundError || error instanceof FlowNotActiveOrNotFoundError) return { status: 409, body: { accepted: false, reason: "the action is no longer open" } };
      throw error;
    }
  }

  return createServer((request, response) => {
    route(request).then(
      (reply) => send(response, reply.status, reply.body),
      (error: unknown) => {
        if (error instanceof HttpError) {
          send(response, error.status, { error: error.message, ...error.extra });
          return;
        }
        console.error("api:", error instanceof Error ? error.message : error);
        send(response, 500, { error: "internal error" });
      },
    );
  });
}

function gateOf(value: unknown): GateDecision {
  // No decision from a gateway counts as "ask a person": the safe side.
  if (value === undefined) return { decision: "approval", rule: "no-gate-decision" };
  const gate = value as { decision?: unknown; rule?: unknown };
  if (gate?.decision === "deny") throw new HttpError(400, "a denied call must not reach Dex: return the gate's reason to the agent");
  if (gate?.decision !== "allow" && gate?.decision !== "approval") throw new HttpError(400, 'gate.decision must be "allow" or "approval"');
  return { decision: gate.decision, rule: gate.rule === undefined ? "unnamed" : text(gate.rule, "gate.rule", 1, 128) };
}

function text(value: unknown, name: string, min: number, max: number): string {
  if (typeof value !== "string") throw new HttpError(400, `${name} must be a string`);
  const trimmed = value.trim();
  if (trimmed.length < min || trimmed.length > max) throw new HttpError(400, `${name} must be ${min} to ${max} characters`);
  return trimmed;
}

function requireRole(role: Role, needed: Role): void {
  if (role !== needed) throw new HttpError(403, `this route needs the ${needed} token`);
}

function tokenDigest(token: string): Buffer {
  return createHash("sha256").update(token, "utf8").digest();
}

function roleOf(request: IncomingMessage, tokens: ReadonlyArray<readonly [Role, Buffer]>): Role | undefined {
  const header = request.headers.authorization ?? "";
  if (!header.startsWith("Bearer ")) return undefined;
  const offered = tokenDigest(header.slice("Bearer ".length).trim());
  let found: Role | undefined;
  for (const [role, digest] of tokens) if (timingSafeEqual(offered, digest)) found = role;
  return found;
}

async function readJson(request: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of request) {
    size += (chunk as Buffer).length;
    if (size > MAX_BODY_BYTES) throw new HttpError(413, "the body is larger than 64 KiB");
    chunks.push(chunk as Buffer);
  }
  try {
    const value = JSON.parse(Buffer.concat(chunks).toString("utf8")) as unknown;
    if (value === null || typeof value !== "object" || Array.isArray(value)) throw new Error("not an object");
    return value as Record<string, unknown>;
  } catch {
    throw new HttpError(400, "the body must be a JSON object");
  }
}

function send(response: ServerResponse, status: number, body: unknown): void {
  response.writeHead(status, { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" });
  response.end(JSON.stringify(body));
}
