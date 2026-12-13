// The process. `all` (the default) runs the Worker and the API together, for trying it on one machine.
// In production run them apart: `worker` holds the credentials the actions use and no API token;
// `api` holds the API tokens and no action credential.
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { Client, FileCredential, Registry, Worker, openBlobCache } from "@superdurable/dex";

import { ACTIONS, type Services } from "./actions.ts";
import { parsePublicKeys } from "./approval-signature.ts";
import { createApiServer } from "./api.ts";
import { GuardedActionFlow, type ActionRunner } from "./flow/guarded-action-flow.ts";
import { actionRunner, checkApprovalKeys } from "./runner.ts";
import { loadSettings } from "./settings.ts";
import { StandInIdp, StandInWaf } from "./standins.ts";

type Mode = "all" | "worker" | "api";

/** The api process's runner: Steps and RPCs run in Workers, so it is never called there. */
const noActionsHere: ActionRunner = {
  check: () => Promise.reject(new Error("the api process runs no actions")),
  perform: () => Promise.reject(new Error("the api process runs no actions")),
  undo: () => Promise.reject(new Error("the api process runs no actions")),
  signatureProblem: () => "the api process checks no signatures",
};

async function main(): Promise<void> {
  const mode = (process.argv[2] ?? "all") as Mode;
  if (!["all", "worker", "api"].includes(mode)) throw new Error("usage: main.js [all|worker|api]");
  const settings = loadSettings();
  // Only the Worker runs actions: the api process builds no client of the systems they change and trusts no key.
  let runner: ActionRunner = noActionsHere;
  if (mode !== "api") {
    const services: Services = {
      waf: new StandInWaf(settings.standinDirectory),
      idp: new StandInIdp(settings.standinDirectory),
      protectedCidrs: settings.protectedCidrs,
      protectedAccounts: settings.protectedAccounts,
    };
    const approvalKeys = parsePublicKeys(settings.approvalPublicKeys);
    // Signatures are checked in the Worker: it must trust a key when an action needs one.
    checkApprovalKeys(ACTIONS, approvalKeys);
    runner = actionRunner(ACTIONS, services, approvalKeys);
  }
  const flow = new GuardedActionFlow(runner);
  const registry = new Registry([flow]);
  const cache = openBlobCache({ directory: mkdtempSync(join(tmpdir(), "guarded-actions-blobs-")), maxBytes: 64 * 1024 * 1024 });
  const credential = settings.dexTokenFile === undefined ? undefined : new FileCredential(settings.dexTokenFile);
  const closers: Array<() => Promise<void>> = [];

  if (mode !== "api") {
    const worker = new Worker(registry, cache, { serverAddress: settings.dexAddress, ...(credential ? { credential } : {}), pull: { maxConcurrentTasks: 8, stopDrainTimeoutMs: 10_000 } });
    await worker.start();
    await worker.waitPullRegistered({ timeoutMs: 30_000 });
    closers.push(() => worker.close());
    console.error(`worker: registered with Dex at ${settings.dexAddress}`);
  }
  if (mode !== "worker") {
    const client = new Client(registry, cache, { serverAddress: settings.dexAddress, ...(credential ? { credential } : {}) });
    closers.push(() => client.close());
    const server = createApiServer({ client, flow, actions: ACTIONS, gatewayToken: settings.gatewayToken ?? "", approverToken: settings.approverToken ?? "" });
    await new Promise<void>((resolve) => server.listen(settings.port, settings.host, resolve));
    closers.unshift(() => new Promise<void>((resolve) => server.close(() => resolve())));
    console.error(`api: http://${settings.host}:${settings.port} (GET /tools, POST /actions, GET /actions/{id}, POST /actions/{id}/decision)`);
  }

  const stop = async (): Promise<void> => {
    for (const close of closers) await close().catch((error: unknown) => console.error(error));
    cache.close();
    process.exit(0);
  };
  process.once("SIGINT", () => void stop());
  process.once("SIGTERM", () => void stop());
}

main().catch((error: unknown) => {
  console.error(error instanceof Error ? error.message : error);
  process.exit(1);
});
