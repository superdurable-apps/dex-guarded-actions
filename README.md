# dex-guarded-actions

Let an AI agent ask for high-risk actions, such as disabling an account or blocking an IP, without giving it the power to perform them.

Each action is declared once, next to the code that performs it, and the app lists every declared action as an MCP tool. Your policy gateway decides whether a call may run or must wait for a person. Dex runs the action as a durable workflow. It waits for approval as long as needed, checks that the approved payload is exactly what will run, acts once, and undoes the action later when the action asks for that.

```
 agent (read-only)       your gateway                        this app, on Dex                           people
 ─────────────────       ──────────────────────────          ──────────────────────────────────         ──────────
 tools/list  ──────────▶ who is asking, which tools     ◀─── GET /tools  (catalog, MCP format)
 tools/call  ──────────▶ policy: allow / approval / deny
                         deny: answer the agent, stop
                         allow, approval ──────────────────▶ POST /actions ─▶ GuardedActionFlow
                                                               check ─▶ wait for approval ◀──────────── Dex Web or the API
             ◀─────────────────────────── pending + payload hash     │ approved, same hash             or your approval front end
                                                                     ▼
                                                               check again ─▶ act ─▶ undo after TTL
```

This is an example to read, run and copy from, not a product. The WAF and the identity provider are stand-ins that keep their state in JSON files, the stand-in gate in `src/mcp/standin-gate.ts` is not a policy engine, and the local setup keeps the approval service's private key on the same machine as everything else. "Deploying it" below says what to change before real use.

## Quick start

You need Node.js 22.20 or later, `openssl`, and `dexcli` 1.48.1 or later (`brew install superdurable/tap/dexcli`). It is tested on macOS with Node.js 22.20 and 24, and `dexcli` 1.48.1 and 1.48.3.

```bash
git clone https://github.com/superdurable-apps/dex-guarded-actions.git
cd dex-guarded-actions
npm ci
scripts/try-local.sh
```

The script starts the Dex engine and Dex Web, then the app with a stand-in WAF and identity provider. Everything it keeps (the engine's data, tokens, the signing key, the stand-ins) stays in `.local/` in the clone. It prints:

- the Dex Web address;
- the `claude mcp add` command that connects Claude Code (Codex takes the same command);
- the `node src/approve.ts decide ...` command for approving from a terminal.

On its first run it asks you to choose a passphrase for the approval key. You type it again for every signed approval.

Ask your agent to "block 203.0.113.7 for an hour": the stand-in gate allows it, so it runs at once and lifts itself after an hour. Ask it to "disable jdoe@example.com": that action always waits for a person, and approving it needs a signature. Approve it with the printed `node src/approve.ts decide ...` command, a stand-in for your approval service. It shows the action, checks that the payload hash is the hash of the arguments shown, asks you to confirm, and signs with your passphrase. In Dex Web, under **Decide**, you can only reject it. Ctrl-C stops everything.

On one machine the agent runs as you. An agent that can run shell commands can then read `.local/` and reach Dex, which has no authentication in `dexcli dev`, so it could approve an action that needs no signature. Signed approvals, which need your passphrase, hold against it. For real separation, run the agent as another OS user or on another machine.

## The contract

| | Call | Token | What it does |
| --- | --- | --- | --- |
| 1 | `action({...})` in `src/actions.ts` | | Declares an action: name, description, input schema, risk tags, approval floor, its own refusals, its effect, and optionally an undo. |
| 2 | `GET /tools` | gateway | The catalog in MCP tool format, with `_meta` risk tags and approval floor. Its `version` changes whenever an action is added or changed. |
| 3 | `POST /actions` | gateway | Starts an action: `{tool, arguments, reason, requestedBy, agent, session, gate: {decision, rule}, idempotencyKey}`. The idempotency key is required and names one request. Answers `202 {actionId, payloadHash, needsApproval, approvalBy}` at once. |
| 4 | `POST /actions/{id}/decision` | approver | `{decision: "approve" or "reject", approver, payloadHash}`, plus `{keyId, signedAt, signature}` when signed (over the action ID, the run ID, the payload hash, the decision, the approver and the time). Refused unless the action waits for approval, the hash is the action's, the window is open, and the approver is not `requestedBy`. Approving an action declared `signedApproval` also needs a valid signature. The first decision wins. |
| 5 | `GET /actions/{id}` | either | The run ID and the state: `checking`, `pending_approval`, `confirming`, `running`, `rejected`, `expired`, `refused`, `active` (done, undo pending), `done`, `undone` or `failed`, with the decision and the outcome. |

The gateway token can ask for actions but never decide them. Give the agent's side, such as `src/mcp/mcp-server.ts`, only that token; it refuses to start with the approver token in its environment.

A declaration looks like this (abridged from `src/actions.ts`):

```ts
export const disableAccount = action<DisableAccountArgs, Services>({
  name: "disable_account",
  title: "Disable an account",
  description: "Disable one account at the identity provider and end its active sessions. ...",
  inputSchema: { type: "object", additionalProperties: false, required: ["account"], properties: { account: { type: "string", pattern: "^[^\\s@]+@[^\\s@]+$" } } },
  risk: ["env:prod", "effect:write", "effect:destructive", "target:identity"],
  approval: "always",
  signedApproval: true, // approving needs your approval service's signature
  approvalWindowMinutes: 120,
  target: (args) => args.account.toLowerCase(),
  refuse: (args, { services }) => (services.idp.account(args.account)?.kind === "break-glass" ? "a break-glass account" : undefined),
  async perform(args, { actionId, services }) {
    const result = await services.idp.disable(args.account, actionId); // idempotent for actionId
    return { summary: `Disabled ${args.account} and ended ${result.endedSessions} session(s)` };
  },
});
```

## What stays yours, and what Dex adds

The app holds no policy and no identity system. Your gateway decides who sees which tools and whether a call is allowed, needs approval, or is denied. A denied call never reaches the app.

Dex only adds checks, so it can make your policy stricter but never looser:

- **Approval floor.** An action declared `approval: "always"` waits for a person even when the gate allows it. `"always"` is the default.
- **Input.** The input schema is checked in the API and again in the Worker, on the input's own properties only. An action is refused when it is declared if its schema uses a type the check doesn't know, or a keyword the check doesn't enforce for that type.
- **The action's own refusals,** such as protected IP ranges or break-glass accounts, run before the approval and again just before the effect, in case a list changed while the approval waited. That last check runs in its own Step, so a retry of the effect repeats only the effect.
- **Payload hash.** An approval names the SHA-256 of the tool and its arguments, and the Worker checks it again before acting.
- **Approver.** The person the agent acts for cannot approve their own action. Names are compared after Unicode normalization, ignoring case and spaces, and names with control or invisible characters are refused. The check is only as strong as the approver's identity: a typed name in Dex Web, a verified one through a signed approval.
- **Expiry.** The approval window is a durable Timer. When it closes, the action counts as rejected.
- **Signed approvals, per action.** For an action declared `signedApproval: true`, an approval counts only when your approval service signed it (Ed25519) over the action ID, the run ID, the payload hash, the decision, the approver and the time, so a signature never carries over to another run. The Worker holds only the public keys, checks the signature when the decision arrives, and checks it again before acting. Whoever merely reaches the API or Dex, even with a leaked credential, cannot approve. Rejecting needs no signature, because stopping is always safe; so Dex Web can still reject such an action, but not approve it.
- **Idempotency.** One action per idempotency key, which the caller must send. A retry with the same arguments, requester and gate decision gets the same action back. Anything else under the same key is refused (409).
- **Credentials.** Only the Worker holds the credentials the actions use. Every effect is idempotent for its action ID, so a retried Step does not act twice.

## Deploying it

- **The agent reaches only your gateway**, or locally the MCP adapter with the gateway token. Never the app's approver token, and never Dex.
- **Turn on Dex API authentication.** A self-hosted Dex server has it off by default, and `dexcli dev` has none. Any Dex credential can call every Flow RPC, including the decision, and Dex Web's "Working as" choice is a hint, not access control. Only the app's API process and your approval front end should hold a Dex credential (`DEX_TOKEN_FILE`).
- **Run the Worker and the API apart:** `node dist/main.js worker` holds the action credentials and no API token; `node dist/main.js api` holds the API tokens and no action credential.
- **Approver identity.** Dex Web records the approver name the person types. For the actions that matter, declare `signedApproval: true`: then only your approval service, behind your single sign-on or your Slack verification, can approve.
- **Signing keys.** `node src/approve.ts keygen` makes a key pair, with the private key encrypted by a passphrase. The private key lives only in the approval service; the Worker gets `APPROVAL_PUBLIC_KEYS=keyId:base64,...`. To rotate a key, add the new public key, move the service to the new private key, then remove the old public key. A Worker refuses to start when an action needs signatures and it trusts no key.
- **Agent text is untrusted.** The agent's `reason` is shown to approvers as "Agent's account (unverified)", apart from the arguments that will run.

Settings: `DEX_FLOW_SERVICE_ADDRESS`, `DEX_TOKEN_FILE`, `PORT`, `HOST`, `GATEWAY_TOKEN`, `APPROVER_TOKEN`, `APPROVAL_PUBLIC_KEYS`, `PROTECTED_CIDRS`, `PROTECTED_ACCOUNTS`, `STANDIN_DIR` (see `src/settings.ts`).

## Connect your approval front end

Approvers usually decide where they already work, such as a Slack card or a page behind your single sign-on. That front end is yours; this app gives it one API. `src/approve.ts` is a complete reference, in about 150 lines.

1. **Know what waits.** `POST /actions` answers `needsApproval: true`, so the gateway that made the call knows at once and can post the card. Show the arguments (exactly what will run), the payload hash, the gate's rule, the expiry, and the agent's `reason` marked as the agent's own account, with links and mentions neutralized.
2. **On a click, check who clicked.** Verify the request really came from your chat platform, for example with Slack's request signature, or by using Socket Mode. Check that the clicker may approve, and map them to the same identity your gateway uses for `requestedBy`, so the self-approval check compares like with like.
3. **Read the action.** `GET /actions/{id}` gives `tool`, `arguments`, `payloadHash`, `runId` and `state`. Recompute the payload hash from the arguments and refuse if it differs, so you sign only what you showed.
4. **Sign, when the action needs it** (`approval.signed` is true; rejecting never needs it). Use Ed25519 over the canonical JSON below. In TypeScript that is `signDecision` in `src/approval-signature.ts`.
5. **Send** `POST /actions/{id}/decision` with the approver token: `{decision, approver, payloadHash, via, keyId, signedAt, signature}`. The answer is `{accepted, reason}`. Show the reason when it is refused: the window closed, someone decided first, or the approver is the requester.

Keep the approver token and the private key in the front end only, never on the agent's side.

What is hashed and signed, for a front end in another language. Keys are sorted, there is no whitespace, and strings are escaped as `JSON.stringify` escapes them. For ASCII keys and integer arguments, Python's `json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)` gives the same bytes.

```text
payloadHash = "sha256:" + hex(sha256({"arguments":{"account":"jdoe@example.com"},"tool":"disable_account"}))
            = sha256:cf1a4ea4bc9cfe8f39fc3f60da330a9d356373a9c3a6dd387d2ddcab45c467c7

signed message (UTF-8), signature = base64url(Ed25519(message)), signedAt = UTC ISO 8601, at most 5 minutes old:
{"actionId":"disable_account--incident-42","approver":"bob@example.com","decision":"approve","payloadHash":"sha256:cf1a…67c7","purpose":"dex-guarded-actions/decision/v1","runId":"01a26ca2-5c67-7061-8bda-dde87b56e10b","signedAt":"2026-12-12T23:42:00.000Z"}
```

`keyId` names the public key, which the Worker trusts through `APPROVAL_PUBLIC_KEYS`.

## Add an action

Add one `action({...})` to `ACTIONS` in `src/actions.ts`, and replace the stand-ins in `src/standins.ts` with your own clients. `perform` and `undo` get the action ID: use it as the idempotency key of every change they make. After a deploy the catalog's `version` changes, and the MCP adapter tells its client to list the tools again (`notifications/tools/list_changed`). A tool your gateway has no rule for should be denied: the stand-in gate in `src/mcp/standin-gate.ts` denies it.

## Develop

- `npm run check`: types.
- `npm test`: the API and the MCP adapter against a real Dex engine, one per test. It uses `DEX_SERVER_ZD_BINARY`, or the `dex-server-zd` beside `dexcli`.
- `npm run render`: writes `flow-definitions/`, the Flow graph Dex Web shows, after a change to `src/flow/guarded-action-flow.ts`.

The design and its decisions are in `docs/design.md`.

## Not in this example

- An approval front end such as a Slack card. Yours calls the decision API, as the next section describes.
- IPv6 in `block_ip`.
- A real policy gateway: `src/mcp/standin-gate.ts` is a stand-in.

## License

The code in this repository is under the MIT License (`LICENSE`). It depends on the Dex SDK (`@superdurable/dex`), which is under its own license, the Sustainable Use License 1.0.
