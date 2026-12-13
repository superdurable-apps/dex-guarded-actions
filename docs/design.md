# Design

## The problem

An agent can investigate an incident: read logs, correlate sources, propose a fix. Letting it act is different. To disable an account or block an address it would need production credentials, and it can be wrong, or be steered by text an attacker planted in the data it reads.

The answer here splits asking from acting. The agent holds no write credential and can only call a short list of named actions. A policy gateway decides each call. Each action is a durable workflow that holds the credentials, waits for a person when it must, and acts only on the exact payload that was approved.

## What the app does, and what it leaves to the gateway

| Concern | Owner |
| --- | --- |
| Who the agent and its person are; which tools they see | the gateway |
| Allow, ask a person, or deny | the gateway |
| The list of actions, their input schemas and risk tags | the app (`src/actions.ts`), exported by `GET /tools` |
| Checks that only add: approval floor, input, the action's own refusals, payload hash, approver is not the requester, expiry, idempotency | the app (the Flow) |
| Running, waiting, retrying, undoing, recording | Dex |

The app deliberately has no policy engine. A second place for policy would have to be audited as well and could drift from the first.

## GuardedActionFlow

One Flow type serves every action. Its identity, input and Steps are the same for all of them; what differs is in the action's declaration, which the Worker looks up by tool name.

- **Flow ID:** `<tool>--<idempotencyKey>`. The key comes from the caller, or is the first 32 hex digits of the payload hash.
- **Start:** `idReusePolicy: DISALLOW`, `requestId: <actionId>/<payloadHash>`, `ignoreAlreadyStarted: true`. A retry with the same key and arguments gets the same run back. The same key with other arguments fails with `FlowAlreadyStartedError`, which the API answers with 409. The start writes the request, the payload hash and the Dex Web fields as initial Attributes, so they are readable at once. There is no read before or after the start.
- **Input:** `ActionRequest`, the same for every Step, so the failure Step can take any Step's input.

| Step | WaitFor | Execute |
| --- | --- | --- |
| `CheckAction` (start) | | Records the request, refuses one whose action ID is not the run's Flow ID, then runs the Worker's check: the tool exists, the input passes its schema, the payload hash is the input's, and the action's own refusals. A refusal ends the run as `refused`. Otherwise it records the plan and goes to `AwaitDecision` when the action's floor is `always` or the gate asked for approval, else to `ConfirmAction`. |
| `AwaitDecision` | `anyOf(Timer "approval-expiry", Channel Decision)`. The Timer runs to the stored deadline, rounded up to whole seconds. | Uses the stored decision. With none, the window closed: `expired`. `reject`: `rejected`. `approve`: `ConfirmAction`. Holds the `action-state` lock, like the decision RPCs. |
| `ConfirmAction` | | Runs the check again; requires an approval of this payload hash when the plan or the action's declaration of now asks for one; requires a valid signature when either asks for one, checked with the Worker's keys of now and the run's ID. A refusal ends the run as `refused`. |
| `PerformAction` | | Only the effect, so a retry after an uncertain attempt repeats the idempotent effect instead of checking again and leaving an effect without its undo. With an undo, goes to `AwaitUndo` (state `active`); otherwise `done`. |
| `AwaitUndo` | `Timer "undo-after"`, to the time the action ran plus its undo delay | Goes to `UndoAction`. |
| `UndoAction` | | Undoes the action: `undone`. |
| `RecordFailure` | | The fallback after exhausted retries of `CheckAction`, `ConfirmAction`, `PerformAction` or `UndoAction`. Records the error and fails the run. A failure of the effect says it may have taken effect; a failure of the undo says the action may still be in effect. |

Effect Steps: 60 s per attempt, 5 attempts from 2 s backoff, at most 10 minutes, then `RecordFailure`. Every effect is idempotent for its action ID (the stand-ins record which action made each change), so a retry after an uncertain attempt changes nothing twice.

**Decisions.** `decideAction` (the API) and `decideFromDexWeb` (the Dex Web Action "Decide", permission `guarded-actions.approve`, offered while `action-state` is `pending_approval`) make the same checks under the `action-state` lock:

1. the run waits for approval;
2. the decision is `approve` or `reject`;
3. the payload hash is the action's, compared in constant time (in Dex Web, the form takes it from the run's `payload-hash` Attribute);
4. the window has not closed;
5. the approver is not the person the agent acts for.

For an action declared `signedApproval: true`, approving also needs a signature that the Worker verifies (see below). Rejecting never does. A signature, when one is sent, must hold, for any action and either decision. The RPC then stores the decision in an Attribute and publishes it to the Decision Channel to wake the wait. `AwaitDecision` reads the stored decision, not the message, so an approval accepted just before the window closed still counts when the Timer fires in the same moment.

**Attributes.** `action-request`, `action-state`, `payload-hash`, `action-plan`, `approval-expires-at`, `decision`, `outcome`, `undo-outcome`, `refusal`, `failure`. Dex Web's fields: `action-title`, `action-subtitle`, `action-status`, `action-advice`, `action-arguments`, `gate-summary`, `agent-reason`, `decided-by`. Search: `agent-session` (keyword index `keyword1`) finds every action one agent session asked for. No secret and no credential is ever in Flow state.

## Signed approvals

Without them, an approval is only as strong as the set of callers who can reach the decision RPC. A Dex credential reaches every RPC, and Dex Web's "Working as" is a hint. An action declared `signedApproval: true` (which requires `approval: "always"`, so a gate can never let it run unsigned) is approved only by a decision signed with a key of the approval service:

- **What is signed:** canonical JSON of `{purpose: "dex-guarded-actions/decision/v1", actionId, runId, payloadHash, decision, approver, signedAt}`, Ed25519 (`src/approval-signature.ts`). The purpose keeps the key from signing anything else by mistake. The action ID, the run ID and the hash keep a signature from approving another action, another run of the same action (started again by someone who can reach Dex) or other arguments. `signedAt` must be UTC ISO 8601.
- **Where it is checked:** in the Worker, by the decision RPC when it arrives (a signature older than 5 minutes, or more than a minute ahead, is refused), and again by `PerformAction` against the keys the Worker trusts then, with the age measured at arrival. A key removed between the approval and the action makes the approval worthless.
- **Keys:** `APPROVAL_PUBLIC_KEYS`, `keyId:base64 SPKI DER`, comma-separated; two at once during a rotation. The Worker refuses to start when an action needs signatures and it trusts no key. The private key exists only in the approval service: in this example, `src/approve.ts` and `.local/approval-key.json`, encrypted with a passphrase the person types. `approve.ts` signs only after it has checked that the payload hash is the hash of the arguments it shows, shown the agent's text with control characters removed, and asked for confirmation.
- **Dex Web** cannot sign, so it can reject such an action but not approve it. Its advice line says so.

## The stand-ins

`src/standins.ts` keeps a WAF block list and an identity provider in JSON files. A WAF block records every action that holds it; it lifts only when the last holder lets go, so a short block that ends never lifts a longer one another action placed.

## The API

Two bearer tokens, compared as SHA-256 digests in constant time. The gateway token lists, starts and reads; the approver token decides and reads. The API refuses to start unless both are set and differ. A call without a gate decision counts as "ask a person". A `deny` is refused with 400: a denied call should never have reached the app. The idempotency key is required; the start's request ID covers the payload hash, the requester and the gate decision, so a key names one request. The `api` process builds no action client and trusts no signing key: only Workers run actions. `POST /actions` answers with what it knows at once, `needsApproval` and `approvalBy`. The state comes from `GET /actions/{id}`, because the action's own refusals run in the Worker.

## The MCP adapter

`src/mcp/mcp-server.ts` stands in for a gateway so the example runs with a local agent. It lists the catalog plus `action_status` and applies `src/mcp/standin-gate.ts`, which denies unknown tools. It derives the idempotency key from its session and the arguments, so a retried call in one session finds the same action. It polls the catalog every 10 s and sends `notifications/tools/list_changed` when its version changes. It holds only the gateway token and refuses to start with `APPROVER_TOKEN` set.

## Decisions

- **TypeScript.** The example is in TypeScript, the language of the Dex example it grew from. Dex's TypeScript Flow analyzer renders its graph, its Summary and Display fields and its Decide Action for Dex Web (`flow-definitions/`).
- **One Flow type for every action,** not one per action. Adding an action is one declaration; the lifecycle, the checks and Dex Web's view stay the same.
- **Hand-written JSON-RPC** in the MCP adapter, and a small JSON Schema check in `src/contract.ts`, so the app depends only on the Dex SDK. The check enforces a listed subset of keywords and refuses any other keyword when an action is declared.
- **No chat front end ships.** Approvers decide where the caller's team already works, and that front end, its platform's request signatures and its mapping of people to identities belong to the caller. The decision API and `src/approve.ts`, its reference, are the contract; README "Connect your approval front end" gives the exact bytes it hashes and signs.
- **The `reason` travels beside the arguments.** The catalog adds it to every tool's schema; it is never part of the payload hash and is shown as the agent's account, not as a fact.

## Known limits

- Dex Web records the approver name the person types. For verified identity, call the decision API from behind your single sign-on.
- For actions without `signedApproval`, anyone who can reach Dex with a credential can call the decision RPC directly. Declare `signedApproval: true` where that matters.
- A rejection is never signed, so whoever reaches Dex can stop a pending action. That is deliberate: stopping is the safe side.
- A stolen approval-service private key can approve. Keep it in the service's secret store and rotate it.
- In one `all` process, the Worker and the API share a machine and a user. Run them apart in production.
- On one machine, an agent that runs shell commands as the person can read `.local/` and reach `dexcli dev`, which has no authentication: it can approve actions that need no signature. Signed approvals hold, because they need the key's passphrase.
- The stand-ins keep their state in JSON files and serialize writes within one process only.
