#!/usr/bin/env bash
# Everything on one machine: the Dex engine and Dex Web (dexcli dev), the app (Worker and API), and the commands
# that connect your agent and approve an action. Ctrl-C stops everything. State stays in .local/.
set -euo pipefail
cd "$(dirname "$0")/.."

DEXCLI=${DEXCLI:-dexcli}
DEX_PORT=${DEX_PORT:-8801}
WEB_PORT=${WEB_PORT:-8802}
PORT=${PORT:-8790}
command -v "$DEXCLI" >/dev/null || { echo "dexcli not found: brew install superdurable/tap/dexcli" >&2; exit 1; }
[ -d node_modules ] || npm ci --silent

mkdir -p .local && chmod 700 .local
if [ ! -f .local/tokens.env ]; then
  (umask 077; printf 'GATEWAY_TOKEN=%s\nAPPROVER_TOKEN=%s\n' "$(openssl rand -hex 24)" "$(openssl rand -hex 24)" > .local/tokens.env)
fi
# Read, not exported: only the app process gets the tokens.
GATEWAY_TOKEN=$(sed -n 's/^GATEWAY_TOKEN=//p' .local/tokens.env)
APPROVER_TOKEN=$(sed -n 's/^APPROVER_TOKEN=//p' .local/tokens.env)
# The approval service's key pair. The private key stays in .local/, encrypted with a passphrase you choose now and
# type for every signed approval; the Worker gets only the public key.
if [ ! -f .local/approval-key.json ]; then
  echo "Signed approvals need a key. Choose its passphrase (you type it to approve; the agent never sees it)."
  node src/approve.ts keygen --key .local/approval-key.json > .local/approval-public-keys
fi
APPROVAL_PUBLIC_KEYS=$(cat .local/approval-public-keys)

pids=()
trap 'kill "${pids[@]}" 2>/dev/null; wait 2>/dev/null' EXIT INT TERM

# Everything this example keeps stays in .local/: the engine's data and its connector settings, never your ~/.dex.
"$DEXCLI" dev --dex-port "$DEX_PORT" --web-port "$WEB_PORT" --flow-rendering-dir flow-definitions --open=false \
  --zd-data-dir "$PWD/.local/dex" --connector-config-dir "$PWD/.local/connectors" --connectors-mcp=false >.local/dexcli.log 2>&1 &
pids+=($!)
for _ in $(seq 1 60); do (echo >"/dev/tcp/127.0.0.1/$DEX_PORT") 2>/dev/null && break; sleep 0.5; done

DEX_FLOW_SERVICE_ADDRESS="127.0.0.1:$DEX_PORT" PORT="$PORT" GATEWAY_TOKEN="$GATEWAY_TOKEN" APPROVER_TOKEN="$APPROVER_TOKEN" \
  APPROVAL_PUBLIC_KEYS="$APPROVAL_PUBLIC_KEYS" node src/main.ts all 2>.local/app.log &
pids+=($!)
for _ in $(seq 1 60); do curl -fsS "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1 && break; sleep 0.5; done
curl -fsS "http://127.0.0.1:$PORT/healthz" >/dev/null || { echo "the app did not start; see .local/app.log" >&2; exit 1; }

cat <<INFO

Dex Web:   http://127.0.0.1:$WEB_PORT   (Runs; to approve, work as guarded-actions.approve and use the Decide Action)
API:       http://127.0.0.1:$PORT       (tokens in .local/tokens.env)

Connect your agent. Its MCP server gets the gateway token only: it can ask for actions, not decide them.
  claude mcp add guarded-actions -e GATEWAY_TOKEN=$GATEWAY_TOKEN -- node $PWD/src/mcp/mcp-server.ts --api http://127.0.0.1:$PORT

Then ask it, for example: "block 203.0.113.7 for an hour" or "disable jdoe@example.com".

Approve as the approval service would (you, not the agent): it shows the action, checks its hash, asks you to
confirm, then signs with your passphrase and sends.
  (cd $PWD && APPROVER_TOKEN=\$(sed -n 's/^APPROVER_TOKEN=//p' .local/tokens.env) node src/approve.ts decide <actionId> --approver <your name> --api http://127.0.0.1:$PORT)
disable_account needs that signed approval; Dex Web can only reject it. block_ip, when the gate asks, can be approved in
Dex Web (work as guarded-actions.approve, then Decide).

On one machine, an agent that can run shell commands as you can read .local/ and reach Dex, which has no
authentication here: it could approve an action that needs no signature. Only signed approvals, which need your
passphrase, hold against it. To separate them for real, run the agent as another OS user or on another machine.

The stand-in WAF and IdP are in .local/standins/. Ctrl-C stops everything.
INFO
wait
