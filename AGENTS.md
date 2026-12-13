# Agent instructions

A Dex application in TypeScript (Node.js 22): high-risk actions an agent can ask for but not perform on its own. Read `README.md` for the contract and `docs/design.md` for the Flow.

- `src/flow/guarded-action-flow.ts` is a Flow source: it imports only `@superdurable/dex`, and the Flow analyzer reads it alone. After changing it, run `npm run render` and commit `flow-definitions/`.
- A new action is one `action({...})` in `src/actions.ts`. Its `perform` and `undo` must be idempotent for the action ID.
- Never add a policy engine or an identity system here: the caller's gateway owns them. Checks here may only add.
- Never put a credential or a token in Flow state, a log or a response.
- `npm run check` and `npm test` (a real Dex engine per test) before a commit.
