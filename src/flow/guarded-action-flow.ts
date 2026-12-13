// GuardedActionFlow: one run per requested action. The Flow ID is the action ID (tool--idempotency key), so a
// retried request finds its run instead of acting twice. Every action shares this lifecycle:
//
//   CheckAction ── refused ─────────────────────────────────────────────▶ end
//        │ needs approval (the action's floor, or the caller's gate)
//        ▼
//   AwaitDecision ── rejected / expired ────────────────────────────────▶ end
//        │ approved, for this payload hash
//        ▼
//   ConfirmAction ── checks everything again ── refused ────────────────▶ end
//        ▼
//   PerformAction ── acts once ── no undo ──────────────────────────────▶ end
//        │ undo after a delay
//        ▼
//   AwaitUndo ─▶ UndoAction ────────────────────────────────────────────▶ end
//
// A decision arrives through decideAction (the API, which your approval front end calls) or the Dex Web Action "Decide". Both make the
// same checks: the run waits for approval, the payload hash is the one that will run, the window is open, and the
// approver is not the person the agent acts for. An action declared with a signed approval also needs, to be approved,
// a signature from the approval service, which the Worker checks when the decision arrives and again before acting;
// rejecting it needs none. The checks, the effect, the undo and the signature check are in ActionRunner, which
// src/runner.ts implements; this file imports only @superdurable/dex, so the Flow analyzer reads it on its own.
import {
  Action,
  Attribute,
  AttributeMatch,
  Channel,
  ExecuteFailure,
  IndexType,
  StepList,
  Timer,
  Wait,
  declareRPCMethod,
  forceFail,
  goTo,
  gracefulComplete,
  jsonCodec,
  stringCodec,
  whenAttributeMatches,
  type AsyncContext,
  type Context,
  type Flow,
  type PersistenceSchema,
  type RPCResult,
  type Step,
  type StepDecision,
  type StepOptions,
} from "@superdurable/dex";

// ---- Values -----------------------------------------------------------------------------------------

/** What the caller's policy gate decided. A deny never reaches Dex. */
export interface GateDecision {
  readonly decision: "allow" | "approval";
  /** The gate's rule, for the audit trail. */
  readonly rule: string;
}

/** The start input: one action, as the caller asked for it. */
export interface ActionRequest {
  readonly actionId: string;
  readonly tool: string;
  readonly arguments: Readonly<Record<string, unknown>>;
  readonly payloadHash: string;
  readonly idempotencyKey: string;
  /** The person the agent acts for, as the caller's gateway knows them. */
  readonly requestedBy: string;
  /** The agent, such as claude-code, and its session. */
  readonly agent: string;
  readonly session: string;
  /** The agent's account of why: shown to approvers as the agent's, never as a fact. */
  readonly reason: string;
  readonly gate: GateDecision;
  readonly requestedAt: string;
}

/** What the Worker's check found. */
export type CheckResult =
  | {
      readonly ok: true;
      readonly floor: "always" | "gate";
      readonly target: string;
      readonly approvalWindowMs: number;
      readonly undoAfterMs: number | null;
      readonly signedApproval: boolean;
    }
  | { readonly ok: false; readonly reason: string };

/** What an approval service signed, as the Worker checks it. */
export interface SignedDecision {
  readonly actionId: string;
  /** The run the decision is for: a signature never carries over to another run of the same action. */
  readonly runId: string;
  readonly payloadHash: string;
  readonly decision: "approve" | "reject";
  readonly approver: string;
  readonly signedAt: string;
  readonly keyId: string;
  readonly signature: string;
}

export interface EffectOutcome {
  readonly summary: string;
  readonly details?: Readonly<Record<string, unknown>>;
}

/** The checks and effects of every action, wired by src/runner.ts. */
export interface ActionRunner {
  /** The tool exists, the input passes its schema, the payload hash is the input's, and the action does not refuse it. */
  check(request: ActionRequest): Promise<CheckResult>;
  perform(request: ActionRequest): Promise<EffectOutcome>;
  undo(request: ActionRequest): Promise<EffectOutcome>;
  /**
   * Checks a signed decision against the Worker's public keys, as of receivedAt (the signature must have been fresh
   * when the decision arrived); returns why it is refused, or undefined.
   */
  signatureProblem(decision: SignedDecision, receivedAt: string): string | undefined;
}

export type ActionState =
  | "checking"
  | "refused"
  | "pending_approval"
  | "deciding"
  | "confirming"
  | "rejected"
  | "expired"
  | "running"
  | "active"
  | "undoing"
  | "done"
  | "undone"
  | "failed";

export interface ActionPlan {
  readonly target: string;
  readonly needsApproval: boolean;
  /** Why it waits: "action" (its floor), "gate" (the caller's gate), or "" when it does not. */
  readonly approvalBy: "action" | "gate" | "";
  readonly approvalWindowMs: number;
  readonly undoAfterMs: number | null;
  /** Approving needs the approval service's signature. */
  readonly signedApproval: boolean;
}

export interface Decision {
  readonly decision: "approve" | "reject";
  readonly approver: string;
  /** Where it came from: dex-web, or what the API caller names, such as api or approve-cli. */
  readonly via: string;
  readonly payloadHash: string;
  readonly decidedAt: string;
  /** The approval service's signature, when it sent one. */
  readonly signature?: { readonly keyId: string; readonly signedAt: string; readonly value: string };
}

export interface DecideInput {
  readonly decision: string;
  readonly approver: string;
  readonly payloadHash: string;
  readonly via?: string;
  /** A signed decision: the key, the time and the signature that src/approval-signature.ts makes. */
  readonly keyId?: string;
  readonly signedAt?: string;
  readonly signature?: string;
}

/** The Dex Web Action's form: the payload hash comes from the run, as Dex Web showed it. */
export interface DexWebDecision {
  readonly decision: string;
  readonly approver: string;
  readonly payloadHash: string;
}

export interface DecideAnswer {
  readonly accepted: boolean;
  readonly reason: string;
}

export interface Outcome extends EffectOutcome {
  readonly at: string;
}

/** The Dex Web permission of the Decide Action. Dex Web's "working as" choice is a hint, not access control. */
export const APPROVE_PERMISSION = "guarded-actions.approve";

// ---- Persistence ----------------------------------------------------------------------------------------

const requestCodec = jsonCodec<ActionRequest>({
  typeName: "ActionRequest",
  decode(value) {
    const request = value as ActionRequest;
    if (typeof request?.actionId !== "string" || typeof request.tool !== "string" || typeof request.payloadHash !== "string") throw new Error("not an ActionRequest");
    if (request.gate?.decision !== "allow" && request.gate?.decision !== "approval") throw new Error("the gate decision must be allow or approval");
    return request;
  },
});

export const actionRequest = new Attribute("action-request", requestCodec);
export const actionState = new Attribute("action-state", stringCodec);
export const actionTitle = new Attribute("action-title", stringCodec);
export const actionSubtitle = new Attribute("action-subtitle", stringCodec);
export const actionStatus = new Attribute("action-status", stringCodec);
export const actionAdvice = new Attribute("action-advice", stringCodec);
export const payloadHash = new Attribute("payload-hash", stringCodec);
export const actionPlan = new Attribute("action-plan", jsonCodec<ActionPlan>({ typeName: "ActionPlan" }));
export const approvalExpiresAt = new Attribute("approval-expires-at", stringCodec);
export const decision = new Attribute("decision", jsonCodec<Decision>({ typeName: "Decision" }));
export const outcome = new Attribute("outcome", jsonCodec<Outcome>({ typeName: "Outcome" }));
export const undoOutcome = new Attribute("undo-outcome", jsonCodec<Outcome>({ typeName: "Outcome" }));
export const refusal = new Attribute("refusal", stringCodec);
export const failure = new Attribute("failure", stringCodec);
// What an approver reads in Dex Web, set when the run starts and when it is decided.
export const actionArguments = new Attribute("action-arguments", stringCodec);
export const gateSummary = new Attribute("gate-summary", stringCodec);
export const agentReason = new Attribute("agent-reason", stringCodec);
export const decidedBy = new Attribute("decided-by", stringCodec);
/** Finds every action one agent session asked for. */
// dex:indexed-attribute attribute-key:agent-session index-key:keyword1 index-type:keyword value-type:string description:"Agent session"
export const agentSession = new Attribute("agent-session", stringCodec, { type: IndexType.KEYWORD, indexKey: "keyword1" });

export const decisions = new Channel("Decision", jsonCodec<Decision>({ typeName: "Decision" }));

// ---- Steps ------------------------------------------------------------------------------------------

// dex:group group-id:check group-label:"Check"
// dex:explanation text:"Check the request again in the Worker: the tool, its input, its payload hash, and the action's own refusals; then decide whether it waits for approval."
class CheckAction implements Step<ActionRequest> {
  public readonly inputCodec = requestCodec;
  private readonly runner: ActionRunner;
  public constructor(runner: ActionRunner) {
    this.runner = runner;
  }
  public getStepType(): string {
    return "CheckAction";
  }
  public getStepOptions(): StepOptions {
    return effectOptions();
  }
  public async execute(context: AsyncContext, request: ActionRequest): Promise<StepDecision> {
    // The run records its own request, however it was started.
    actionRequest.set(context, request);
    payloadHash.set(context, request.payloadHash);
    // A run acts only on its own action ID, which every signature names.
    const checked: CheckResult =
      request.actionId === context.flowId ? await this.runner.check(request) : { ok: false, reason: "the request's action ID is not this run's Flow ID" };
    if (!checked.ok) {
      refusal.set(context, checked.reason);
      setState(context, "refused", `Refused: ${checked.reason}`);
      return gracefulComplete("refused");
    }
    const approvalBy = checked.floor === "always" ? "action" : request.gate.decision === "approval" ? "gate" : "";
    const plan: ActionPlan = {
      target: checked.target,
      needsApproval: approvalBy !== "",
      approvalBy,
      approvalWindowMs: checked.approvalWindowMs,
      undoAfterMs: checked.undoAfterMs,
      signedApproval: checked.signedApproval,
    };
    actionPlan.set(context, plan);
    actionTitle.set(context, `${request.tool} · ${checked.target}`);
    if (plan.needsApproval) {
      const expiresAt = new Date(Date.now() + plan.approvalWindowMs).toISOString();
      approvalExpiresAt.set(context, expiresAt);
      actionAdvice.set(
        context,
        plan.signedApproval
          ? "Approving needs a signed approval from your approval service. You can reject it here with Decide. The agent's account is its own, not a fact."
          : "Check the arguments and the payload hash, then approve or reject with Decide. The agent's account is its own, not a fact.",
      );
      setState(context, "pending_approval", `Waiting for approval until ${clock(expiresAt)} UTC (${approvalBy === "action" ? "this action always asks" : `gate rule ${request.gate.rule}`})`);
      return goTo(AwaitDecision, request);
    }
    setState(context, "confirming", "Allowed; checking again before acting");
    return goTo(ConfirmAction, request);
  }
}

// dex:group group-id:approval group-label:"Approval"
// dex:explanation text:"Wait for a person to approve or reject this exact payload, from your approval front end through the API or from the Decide Action, until the approval window closes."
class AwaitDecision implements Step<ActionRequest> {
  public readonly inputCodec = requestCodec;
  public getStepType(): string {
    return "AwaitDecision";
  }
  public getStepOptions(): StepOptions {
    return { executeLockAttributes: [actionState.lock()] };
  }
  public waitFor(context: Context): Wait {
    const remainingMs = Date.parse(approvalExpiresAt.get(context) ?? "") - Date.now();
    return Wait.anyOf(Timer.byDuration(wholeSeconds(remainingMs), "approval-expiry"), decisions.forOne());
  }
  public execute(context: Context, request: ActionRequest): StepDecision {
    // decideAction checked the decision and stored it before it woke this wait, so the stored one counts even
    // when the window's Timer fired in the same moment.
    const taken = decision.get(context);
    actionAdvice.delete(context);
    if (taken === undefined) {
      setState(context, "expired", `Expired: nobody decided within ${Math.round((actionPlan.get(context)?.approvalWindowMs ?? 0) / 60_000)} min`);
      return gracefulComplete("expired");
    }
    if (taken.decision === "reject") {
      setState(context, "rejected", `Rejected by ${taken.approver}`);
      return gracefulComplete("rejected");
    }
    setState(context, "confirming", `Approved by ${taken.approver}; checking again before acting`);
    return goTo(ConfirmAction, request);
  }
}

// dex:group group-id:act group-label:"Act"
// dex:explanation text:"Check the request, its approval and its signature again just before acting, since a protected list, a key or the action's declaration can change while an approval waits."
class ConfirmAction implements Step<ActionRequest> {
  public readonly inputCodec = requestCodec;
  private readonly runner: ActionRunner;
  public constructor(runner: ActionRunner) {
    this.runner = runner;
  }
  public getStepType(): string {
    return "ConfirmAction";
  }
  public getStepOptions(): StepOptions {
    return effectOptions();
  }
  public async execute(context: AsyncContext, request: ActionRequest): Promise<StepDecision> {
    const plan = actionPlan.get(context);
    if (plan === undefined) return forceFail("the action has no plan");
    const checked = await this.runner.check(request);
    if (!checked.ok) {
      refusal.set(context, checked.reason);
      setState(context, "refused", `Refused before acting: ${checked.reason}`);
      return gracefulComplete("refused");
    }
    // The run's plan or the action's declaration of now, whichever asks more.
    const taken = decision.get(context);
    const approved = taken?.decision === "approve" && sameText(taken.payloadHash, request.payloadHash);
    if ((plan.needsApproval || checked.floor === "always") && !approved) {
      refusal.set(context, "the action needs an approval of this payload");
      setState(context, "refused", "Refused before acting: the action needs an approval of this payload");
      return gracefulComplete("refused");
    }
    if (plan.signedApproval || checked.signedApproval) {
      // Checked again with the Worker's keys of now: a key removed since the approval no longer counts.
      const signed = taken?.signature;
      const problem =
        taken === undefined || !approved
          ? "the action needs a signed approval"
          : signed === undefined
            ? "the approval is not signed"
            : this.runner.signatureProblem(
                { actionId: request.actionId, runId: context.runId, payloadHash: taken.payloadHash, decision: taken.decision, approver: taken.approver, signedAt: signed.signedAt, keyId: signed.keyId, signature: signed.value },
                taken.decidedAt,
              );
      if (problem !== undefined) {
        refusal.set(context, problem);
        setState(context, "refused", `Refused before acting: ${problem}`);
        return gracefulComplete("refused");
      }
    }
    setState(context, "running", taken === undefined ? "Running" : `Approved by ${taken.approver}; running`);
    return goTo(PerformAction, request);
  }
}

// dex:group group-id:act group-label:"Act"
// dex:explanation text:"Perform the action, with the action ID as its idempotency identity, so a retry never acts twice."
class PerformAction implements Step<ActionRequest> {
  public readonly inputCodec = requestCodec;
  private readonly runner: ActionRunner;
  public constructor(runner: ActionRunner) {
    this.runner = runner;
  }
  public getStepType(): string {
    return "PerformAction";
  }
  public getStepOptions(): StepOptions {
    return effectOptions();
  }
  public async execute(context: AsyncContext, request: ActionRequest): Promise<StepDecision> {
    // Only the effect: every check ran in ConfirmAction, so a retry after an uncertain attempt repeats the
    // (idempotent) effect instead of checking again and leaving an effect without its undo.
    const performed = await this.runner.perform(request);
    outcome.set(context, { ...performed, at: new Date().toISOString() });
    const undoAfterMs = actionPlan.get(context)?.undoAfterMs ?? null;
    if (undoAfterMs !== null) {
      const undoAt = new Date(Date.now() + undoAfterMs).toISOString();
      setState(context, "active", `${performed.summary}; undoes itself at ${clock(undoAt)} UTC`);
      return goTo(AwaitUndo, request);
    }
    setState(context, "done", performed.summary);
    return gracefulComplete("done");
  }
}

// dex:group group-id:undo group-label:"Undo"
// dex:explanation text:"Wait until the action's time is up."
class AwaitUndo implements Step<ActionRequest> {
  public readonly inputCodec = requestCodec;
  public getStepType(): string {
    return "AwaitUndo";
  }
  public waitFor(context: Context): Wait {
    const performedAt = Date.parse(outcome.get(context)?.at ?? "");
    const undoAfterMs = actionPlan.get(context)?.undoAfterMs ?? 0;
    return Wait.until(Timer.byDuration(wholeSeconds(performedAt + undoAfterMs - Date.now()), "undo-after"));
  }
  public execute(context: Context, request: ActionRequest): StepDecision {
    setState(context, "undoing", "Undoing");
    return goTo(UndoAction, request);
  }
}

// dex:group group-id:undo group-label:"Undo"
// dex:explanation text:"Undo the action once, with the action ID as its idempotency identity."
class UndoAction implements Step<ActionRequest> {
  public readonly inputCodec = requestCodec;
  private readonly runner: ActionRunner;
  public constructor(runner: ActionRunner) {
    this.runner = runner;
  }
  public getStepType(): string {
    return "UndoAction";
  }
  public getStepOptions(): StepOptions {
    return effectOptions();
  }
  public async execute(context: AsyncContext, request: ActionRequest): Promise<StepDecision> {
    const undone = await this.runner.undo(request);
    undoOutcome.set(context, { ...undone, at: new Date().toISOString() });
    setState(context, "undone", `${outcome.get(context)?.summary ?? "Done"}; then: ${undone.summary}`);
    return gracefulComplete("undone");
  }
}

// dex:group group-id:failure group-label:"Failure"
// dex:explanation text:"Record why the check, the action or its undo failed after its retries, and fail the run."
class RecordFailure implements Step<ActionRequest> {
  public readonly inputCodec = requestCodec;
  public getStepType(): string {
    return "RecordFailure";
  }
  public execute(context: Context): StepDecision {
    const detail = String(context.recoveryError?.detail ?? "a Step failed").slice(0, 1024);
    const state = actionState.get(context);
    const during =
      state === "undoing"
        ? "The undo failed, so the action may still be in effect"
        : state === "running"
          ? "The action failed after its retries and may have taken effect: check the target"
          : "The check failed";
    failure.set(context, detail);
    setState(context, "failed", `${during}: ${detail.slice(0, 200)}`);
    return forceFail(`${during}: ${detail.slice(0, 512)}`);
  }
}

// ---- Flow ---------------------------------------------------------------------------------------------

export class GuardedActionFlow implements Flow<ActionRequest> {
  private readonly checkAction: CheckAction;
  private readonly awaitDecision = new AwaitDecision();
  private readonly confirmAction: ConfirmAction;
  private readonly performAction: PerformAction;
  private readonly awaitUndo = new AwaitUndo();
  private readonly undoAction: UndoAction;
  private readonly recordFailure = new RecordFailure();
  private readonly runner: ActionRunner;

  public constructor(runner: ActionRunner) {
    this.runner = runner;
    this.checkAction = new CheckAction(runner);
    this.confirmAction = new ConfirmAction(runner);
    this.performAction = new PerformAction(runner);
    this.undoAction = new UndoAction(runner);
  }
  public getFlowType(): string {
    return "GuardedActionFlow";
  }
  public getSteps(): StepList<ActionRequest> {
    return StepList.startStep(this.checkAction).otherSteps(this.awaitDecision, this.confirmAction, this.performAction, this.awaitUndo, this.undoAction, this.recordFailure);
  }
  public getPersistenceSchema(): PersistenceSchema {
    return {
      attributes: [
        actionRequest, actionState, actionTitle, actionSubtitle, actionStatus, actionAdvice, payloadHash, actionPlan, approvalExpiresAt,
        decision, outcome, undoOutcome, refusal, failure, actionArguments, gateSummary, agentReason, decidedBy, agentSession,
      ],
      channels: [decisions],
    };
  }

  // Dex Web's run list: the action and its target, who asked through which agent, and where it is.
  // dex:field attribute-key:action-title value-type:string editable:false description:"Action" ui-slot:title
  // dex:field attribute-key:action-subtitle value-type:string editable:false description:"Asked by" ui-slot:subtitle
  // dex:field attribute-key:action-status value-type:string editable:false description:"Status" ui-slot:status
  // dex:field attribute-key:action-advice value-type:string editable:false description:"What to do" ui-slot:recommendation
  public getDexSummary(context: Context): RPCResult<Record<string, unknown>> {
    return {
      output: {
        "action-title": actionTitle.get(context) ?? null,
        "action-subtitle": actionSubtitle.get(context) ?? null,
        "action-status": actionStatus.get(context) ?? null,
        "action-advice": actionAdvice.get(context) ?? null,
      },
    };
  }

  // What an approver checks: the exact arguments and hash, the gate's rule, and the agent's account, marked as its own.
  // dex:field attribute-key:action-title value-type:string editable:false description:"Action" ui-slot:title
  // dex:field attribute-key:action-subtitle value-type:string editable:false description:"Asked by" ui-slot:subtitle
  // dex:field attribute-key:action-status value-type:string editable:false description:"Status" ui-slot:status
  // dex:field attribute-key:action-advice value-type:string editable:false description:"What to do" ui-slot:recommendation
  // dex:field attribute-key:action-arguments value-type:string editable:false description:"Arguments (exactly what will run)"
  // dex:field attribute-key:payload-hash value-type:string editable:false description:"Payload hash"
  // dex:field attribute-key:gate-summary value-type:string editable:false description:"Caller's policy gate"
  // dex:field attribute-key:agent-reason value-type:string editable:false description:"Agent's account (unverified)"
  // dex:field attribute-key:approval-expires-at value-type:string editable:false description:"Approval window closes"
  // dex:field attribute-key:decided-by value-type:string editable:false description:"Decision"
  public getDexDisplay(context: Context): RPCResult<Record<string, unknown>> {
    return {
      output: {
        "action-title": actionTitle.get(context) ?? null,
        "action-subtitle": actionSubtitle.get(context) ?? null,
        "action-status": actionStatus.get(context) ?? null,
        "action-advice": actionAdvice.get(context) ?? null,
        "action-arguments": actionArguments.get(context) ?? null,
        "payload-hash": payloadHash.get(context) ?? null,
        "gate-summary": gateSummary.get(context) ?? null,
        "agent-reason": agentReason.get(context) ?? null,
        "approval-expires-at": approvalExpiresAt.get(context) ?? null,
        "decided-by": decidedBy.get(context) ?? null,
      },
    };
  }

  /** A decision from outside Dex Web, through the API: your approval front end. Refusals come back as an answer. */
  public decideAction(context: Context, input: DecideInput): RPCResult<DecideAnswer> {
    return { output: takeDecision(context, input, input?.via ?? "api", this.runner) };
  }

  /** The Dex Web Action "Decide". A refusal throws, so Dex Web shows its reason. */
  public decideFromDexWeb(context: Context, input: DexWebDecision): RPCResult<DecideAnswer> {
    const answer = takeDecision(context, { decision: input?.decision, approver: input?.approver, payloadHash: input?.payloadHash }, "dex-web", this.runner);
    if (!answer.accepted) throw new Error(answer.reason);
    return { output: answer };
  }
}

declareRPCMethod(GuardedActionFlow, "getDexSummary", { name: "GetDexSummary" });
declareRPCMethod(GuardedActionFlow, "getDexDisplay", { name: "GetDexDisplay" });
declareRPCMethod(GuardedActionFlow, "decideAction", { lockAttributes: [actionState.lock()] });
// dex:input field-name:decision value-type:string source:user required:true description:"approve or reject"
// dex:input field-name:approver value-type:string source:user required:true description:"Your name or ID, recorded as the approver (not the person the agent acts for)"
// dex:input field-name:payloadHash value-type:string source:attribute attribute-key:payload-hash required:true description:"The payload hash you checked"
declareRPCMethod(GuardedActionFlow, "decideFromDexWeb", {
  lockAttributes: [actionState.lock()],
  action: new Action({ label: "Decide", requiredPermission: APPROVE_PERMISSION, condition: whenAttributeMatches(actionState, AttributeMatch.equalTo("pending_approval")) }),
});

// ---- Helpers --------------------------------------------------------------------------------------------

function takeDecision(context: Context, input: DecideInput, via: string, runner: ActionRunner): DecideAnswer {
  const state = actionState.get(context);
  if (state !== "pending_approval") return { accepted: false, reason: `the action is ${state ?? "unknown"}, not waiting for approval` };
  const request = actionRequest.get(context);
  if (request === undefined) return { accepted: false, reason: "the action has no request" };
  const kind = typeof input?.decision === "string" ? input.decision.trim().toLowerCase() : "";
  if (kind !== "approve" && kind !== "reject") return { accepted: false, reason: 'decision must be "approve" or "reject"' };
  if (typeof input.payloadHash !== "string" || !sameText(input.payloadHash.trim(), request.payloadHash)) {
    return { accepted: false, reason: "the payload hash is not this action's: the arguments you checked are not the ones that would run" };
  }
  if (!(Date.now() < Date.parse(approvalExpiresAt.get(context) ?? ""))) return { accepted: false, reason: "the approval window has closed" };
  const approver = typeof input.approver === "string" ? input.approver.trim() : "";
  if (approver === "" || approver.length > 200) return { accepted: false, reason: "approver must be 1 to 200 characters" };
  if (/[\p{Cc}\p{Cf}]/u.test(approver)) return { accepted: false, reason: "approver must not contain control or invisible characters" };
  if (personKey(approver) === personKey(request.requestedBy)) return { accepted: false, reason: "the person the agent acts for cannot approve its action" };
  const signed = input.signature === undefined ? undefined : { keyId: String(input.keyId ?? ""), signedAt: String(input.signedAt ?? ""), value: String(input.signature) };
  if (signed === undefined && kind === "approve" && actionPlan.get(context)?.signedApproval === true) {
    return { accepted: false, reason: "approving this action needs a signed approval from your approval service; it can still be rejected without one" };
  }
  const decidedAt = new Date().toISOString();
  if (signed !== undefined) {
    // A signature, when sent, must hold, whatever the action asks for.
    const problem = runner.signatureProblem(
      { actionId: request.actionId, runId: context.runId, payloadHash: request.payloadHash, decision: kind, approver, signedAt: signed.signedAt, keyId: signed.keyId, signature: signed.value },
      decidedAt,
    );
    if (problem !== undefined) return { accepted: false, reason: problem };
  }
  const taken: Decision = {
    decision: kind,
    approver,
    via: via.slice(0, 32),
    payloadHash: request.payloadHash,
    decidedAt,
    ...(signed === undefined ? {} : { signature: signed }),
  };
  decision.set(context, taken);
  decidedBy.set(context, `${kind} by ${approver} via ${taken.via}${signed === undefined ? "" : `, signed with key ${signed.keyId}`} at ${clock(taken.decidedAt)} UTC`);
  decisions.publish(context, taken);
  setState(context, "deciding", `${kind === "approve" ? "Approved" : "Rejected"} by ${approver}`);
  return { accepted: true, reason: "" };
}

/** One person's name in one form, for comparing names: compatibility-normalized, no spaces, lower case. */
function personKey(name: string): string {
  return name.normalize("NFKC").replace(/[\s\p{Cf}]+/gu, "").toLowerCase();
}

function setState(context: Context, state: ActionState, status: string): void {
  actionState.set(context, state);
  actionStatus.set(context, status.slice(0, 300));
}

function effectOptions(): StepOptions {
  return {
    executeMethodTimeoutMs: 60_000,
    executeRetry: { initialIntervalMs: 2_000, maximumAttempts: 5, totalDurationMs: 10 * 60_000 },
    executeFailure: ExecuteFailure.proceedTo(RecordFailure),
  };
}

/** A Timer takes whole seconds: round up, so a deadline is never early. A deadline that passed (or is unknown) is 0. */
function wholeSeconds(ms: number): number {
  return Number.isFinite(ms) && ms > 0 ? Math.ceil(ms / 1000) * 1000 : 0;
}

function clock(iso: string): string {
  return iso.slice(0, 16).replace("T", " ");
}

/** Compares two strings without stopping at the first difference. */
function sameText(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let difference = 0;
  for (let index = 0; index < a.length; index += 1) difference |= a.charCodeAt(index) ^ b.charCodeAt(index);
  return difference === 0;
}
