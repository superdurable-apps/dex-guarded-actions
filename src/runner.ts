// ActionRunner over the declared actions: the Worker's side of every check and effect.
import type { KeyObject } from "node:crypto";

import { signatureProblem } from "./approval-signature.ts";
import { payloadHashOf, sameHash, schemaProblems, type Action } from "./contract.ts";
import type { ActionRequest, ActionRunner, CheckResult, EffectOutcome } from "./flow/guarded-action-flow.ts";

/** Refuses a Worker whose actions need signed approvals but that trusts no key: better at start than at 2 a.m. */
export function checkApprovalKeys(actions: readonly Action<unknown>[], keys: ReadonlyMap<string, KeyObject>): void {
  const signed = actions.filter((entry) => entry.signedApproval).map((entry) => entry.name);
  if (signed.length > 0 && keys.size === 0) throw new Error(`${signed.join(", ")} need signed approvals: set APPROVAL_PUBLIC_KEYS (node src/approve.ts keygen makes a key pair)`);
}

export function actionRunner<Services>(actions: readonly Action<Services>[], services: Services, approvalKeys: ReadonlyMap<string, KeyObject> = new Map()): ActionRunner {
  const byName = new Map(actions.map((entry) => [entry.name, entry]));
  const find = (request: ActionRequest): Action<Services> => {
    const found = byName.get(request.tool);
    if (found === undefined) throw new Error(`no action ${request.tool} in this Worker`);
    return found;
  };
  return {
    async check(request): Promise<CheckResult> {
      const declared = byName.get(request.tool);
      if (declared === undefined) return { ok: false, reason: `this Worker has no action ${request.tool}` };
      const problems = schemaProblems(declared.inputSchema, request.arguments);
      if (problems.length > 0) return { ok: false, reason: `invalid input: ${problems.join("; ")}` };
      if (!sameHash(payloadHashOf(request.tool, request.arguments), request.payloadHash)) return { ok: false, reason: "the payload hash is not the input's" };
      const context = { actionId: request.actionId, services };
      const refused = await declared.refuse(request.arguments, context);
      if (refused !== undefined) return { ok: false, reason: refused };
      return {
        ok: true,
        floor: declared.approval,
        target: declared.target(request.arguments),
        approvalWindowMs: declared.approvalWindowMinutes * 60_000,
        undoAfterMs: declared.undoAfterMs?.(request.arguments) ?? null,
        signedApproval: declared.signedApproval,
      };
    },
    perform(request): Promise<EffectOutcome> {
      return find(request).perform(request.arguments, { actionId: request.actionId, services });
    },
    undo(request): Promise<EffectOutcome> {
      const declared = find(request);
      if (declared.undo === undefined) throw new Error(`${request.tool} has no undo`);
      return declared.undo(request.arguments, { actionId: request.actionId, services });
    },
    signatureProblem(decision, receivedAt) {
      const { keyId, signature, ...fields } = decision;
      return signatureProblem(approvalKeys, fields, { keyId, signature }, Date.parse(receivedAt));
    },
  };
}
