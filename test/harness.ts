// Each test runs the app against its own real Dex engine (dex-server-zd dev on a free loopback port): a pull Worker,
// a Client, the HTTP API, and fresh stand-ins. Never a fake Dex: a test that cannot start its engine fails.
import { spawn, type ChildProcess } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { createServer as createNetServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { execFileSync } from "node:child_process";
import { test } from "node:test";

import { Client, DexServiceError, Registry, StepExecutionId, TimerId, Worker, openBlobCache } from "@superdurable/dex";

import { ACTIONS, type Services } from "../src/actions.ts";
import { generateApprovalKey, parsePublicKeys, signDecision, type DecisionSignature } from "../src/approval-signature.ts";
import { createApiServer } from "../src/api.ts";
import { GuardedActionFlow } from "../src/flow/guarded-action-flow.ts";
import { actionRunner } from "../src/runner.ts";
import { StandInIdp, StandInWaf } from "../src/standins.ts";

export const GATEWAY = "test-gateway-token";
export const APPROVER = "test-approver-token";

/** The approval service's keys: two trusted (a rotation in progress) and one the Worker has never seen. */
const TRUSTED = [generateApprovalKey("key-2026-12"), generateApprovalKey("key-2027-03")];
const UNTRUSTED = generateApprovalKey("key-2026-12");
const KEY_IDS = ["key-2026-12", "key-2027-03"];

export interface SignOptions {
  /** 0 or 1 for a trusted key, "untrusted" for a key with a trusted ID but another secret. */
  readonly key?: 0 | 1 | "untrusted";
  readonly now?: Date;
}

/** Signs as the approval service does. */
export function signAs(fields: { actionId: string; runId: string; payloadHash: string; decision: "approve" | "reject"; approver: string }, options: SignOptions = {}): DecisionSignature {
  const key = options.key ?? 0;
  const pem = key === "untrusted" ? UNTRUSTED.privateKeyPem : TRUSTED[key]!.privateKeyPem;
  return signDecision(pem, key === "untrusted" ? "key-2026-12" : KEY_IDS[key]!, fields, options.now);
}
const WAIT_MS = 30_000;

export interface Env {
  readonly base: string;
  readonly client: Client;
  readonly flow: GuardedActionFlow;
  readonly waf: StandInWaf;
  readonly idp: StandInIdp;
  /** Calls the API with a token (gateway by default) and decodes the JSON answer. */
  call(method: string, path: string, body?: unknown, token?: string | null): Promise<{ status: number; body: any }>;
  /** Polls the action until its state is one of states; returns its view. */
  until(actionId: string, ...states: string[]): Promise<any>;
  /** Skips a durable Timer, waiting until its Step waits on it. */
  skipTimer(actionId: string, stepType: string, conditionId: string): Promise<void>;
}

export interface AppOptions {
  /** More public keys the Worker trusts, as `keyId:base64`, such as one an approve.ts test made. */
  readonly extraPublicKeys?: readonly string[];
}

export function apptest(name: string, body: (env: Env) => Promise<void>, options: AppOptions = {}): void {
  test(name, async () => {
    const cleanups: Array<() => Promise<void> | void> = [];
    try {
      await body(await start(cleanups, options));
    } finally {
      for (const cleanup of cleanups.reverse()) await cleanup();
    }
  });
}

async function start(cleanups: Array<() => Promise<void> | void>, options: AppOptions): Promise<Env> {
  const address = await startEngine(cleanups);
  const standins = mkdtempSync(join(tmpdir(), "guarded-standins-"));
  cleanups.push(() => rmSync(standins, { recursive: true, force: true }));
  const waf = new StandInWaf(standins);
  const idp = new StandInIdp(standins);
  const services: Services = { waf, idp, protectedCidrs: ["10.0.0.0/8", "198.51.100.0/24"], protectedAccounts: ["ceo@example.com"] };
  const flow = new GuardedActionFlow(actionRunner(ACTIONS, services, parsePublicKeys([...TRUSTED.map((key) => key.publicKeyEntry), ...(options.extraPublicKeys ?? [])].join(","))));
  const registry = new Registry([flow]);
  const cacheDirectory = mkdtempSync(join(tmpdir(), "guarded-blobs-"));
  const cache = openBlobCache({ directory: cacheDirectory, maxBytes: 64 * 1024 * 1024 });
  cleanups.push(() => {
    cache.close();
    rmSync(cacheDirectory, { recursive: true, force: true });
  });
  const worker = new Worker(registry, cache, { serverAddress: address, attributeIndexSyncTimeoutMs: WAIT_MS, pull: { maxConcurrentTasks: 4, stopDrainTimeoutMs: 5_000 } });
  cleanups.push(() => worker.close());
  await worker.start();
  await worker.waitPullRegistered({ timeoutMs: WAIT_MS });
  const client = new Client(registry, cache, { serverAddress: address });
  cleanups.push(() => client.close());
  const server = createApiServer({ client, flow, actions: ACTIONS, gatewayToken: GATEWAY, approverToken: APPROVER });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  cleanups.push(() => new Promise<void>((resolve) => server.close(() => resolve())));
  const port = (server.address() as { port: number }).port;
  const base = `http://127.0.0.1:${port}`;
  const call: Env["call"] = async (method, path, body, token = GATEWAY) => {
    const response = await fetch(base + path, {
      method,
      headers: { ...(token === null ? {} : { authorization: `Bearer ${token}` }), ...(body === undefined ? {} : { "content-type": "application/json" }) },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(WAIT_MS),
    });
    const text = await response.text();
    return { status: response.status, body: text === "" ? undefined : JSON.parse(text) };
  };
  return {
    base,
    client,
    flow,
    waf,
    idp,
    call,
    async skipTimer(actionId, stepType, conditionId) {
      for (const deadline = Date.now() + WAIT_MS; ; ) {
        try {
          await client.skipTimer(actionId, StepExecutionId.of(stepType), TimerId.byConditionId(conditionId));
          return;
        } catch (error) {
          if (!(error instanceof DexServiceError) || Date.now() > deadline) throw error;
        }
        await new Promise((resolve) => setTimeout(resolve, 100));
      }
    },
    async until(actionId, ...states) {
      let last: any;
      for (const deadline = Date.now() + WAIT_MS; Date.now() < deadline; ) {
        const answer = await call("GET", `/actions/${actionId}`);
        last = answer.body;
        if (answer.status === 200 && states.includes(String(last.state))) return last;
        await new Promise((resolve) => setTimeout(resolve, 100));
      }
      throw new Error(`${actionId} did not reach ${states.join(" or ")} within ${WAIT_MS} ms; last: ${JSON.stringify(last)}`);
    },
  };
}

/** The engine binary: DEX_SERVER_ZD_BINARY, else the one beside dexcli. */
function engineBinary(): string {
  const configured = process.env.DEX_SERVER_ZD_BINARY;
  if (configured) return configured;
  for (const dexcli of [process.env.DEXCLI, whichDexcli()]) {
    if (dexcli && existsSync(join(dirname(dexcli), "dex-server-zd"))) return join(dirname(dexcli), "dex-server-zd");
  }
  throw new Error("no Dex engine: set DEX_SERVER_ZD_BINARY to a dex-server-zd 0.1.37 or later");
}

function whichDexcli(): string | undefined {
  try {
    return execFileSync("sh", ["-c", "command -v dexcli"], { encoding: "utf8" }).trim() || undefined;
  } catch {
    return undefined;
  }
}

async function startEngine(cleanups: Array<() => Promise<void> | void>): Promise<string> {
  const directory = mkdtempSync(join(tmpdir(), "guarded-engine-"));
  const address = `127.0.0.1:${await freePort()}`;
  const engine = spawn(engineBinary(), ["dev", "--data-dir", join(directory, "data"), "--listen", address], { stdio: ["ignore", "ignore", "pipe"] });
  let stderr = "";
  engine.stderr?.on("data", (chunk: Buffer) => (stderr = (stderr + chunk.toString()).slice(-4096)));
  cleanups.push(async () => {
    await stopEngine(engine);
    rmSync(directory, { recursive: true, force: true });
  });
  const cacheDirectory = mkdtempSync(join(tmpdir(), "guarded-probe-"));
  const cache = openBlobCache({ directory: cacheDirectory, maxBytes: 1 << 20 });
  const probe = new Client(new Registry([]), cache, { serverAddress: address });
  try {
    for (const deadline = Date.now() + WAIT_MS; ; ) {
      if (engine.exitCode !== null) throw new Error(`the engine exited: ${stderr}`);
      try {
        await probe.searchFlows("", 1);
        return address;
      } catch (error) {
        if (Date.now() > deadline) throw new Error(`the engine did not serve within ${WAIT_MS} ms: ${stderr}`, { cause: error });
      }
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  } finally {
    await probe.close();
    cache.close();
    rmSync(cacheDirectory, { recursive: true, force: true });
  }
}

async function stopEngine(engine: ChildProcess): Promise<void> {
  if (engine.exitCode !== null || engine.signalCode !== null) return;
  const exited = new Promise<void>((resolve) => engine.once("exit", () => resolve()));
  const kill = setTimeout(() => engine.kill("SIGKILL"), 10_000);
  engine.kill("SIGTERM");
  await exited;
  clearTimeout(kill);
}

function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = createNetServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const port = (server.address() as { port: number }).port;
      server.close(() => resolve(port));
    });
  });
}
