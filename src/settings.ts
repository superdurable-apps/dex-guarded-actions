// Settings from the environment. The two API tokens split who may ask for an action from who may decide one:
// a caller holding only GATEWAY_TOKEN, such as an agent's MCP adapter, can never approve its own request.
import { join } from "node:path";

export interface Settings {
  /** The Dex Server's FlowService address. */
  readonly dexAddress: string;
  /** A file holding the bearer token for Dex, when the server requires authentication. */
  readonly dexTokenFile: string | undefined;
  readonly port: number;
  readonly host: string;
  /** May list tools, start actions and read their status. */
  readonly gatewayToken: string | undefined;
  /** May decide actions and read their status. */
  readonly approverToken: string | undefined;
  readonly standinDirectory: string;
  readonly protectedCidrs: readonly string[];
  readonly protectedAccounts: readonly string[];
  /** The approval service's public keys, as `keyId:base64 SPKI DER`, comma-separated. Only the Worker needs them. */
  readonly approvalPublicKeys: string;
}

export function loadSettings(environment: NodeJS.ProcessEnv = process.env): Settings {
  return {
    dexAddress: environment.DEX_FLOW_SERVICE_ADDRESS || "127.0.0.1:8801",
    dexTokenFile: environment.DEX_TOKEN_FILE || undefined,
    port: Number(environment.PORT || 8790),
    host: environment.HOST || "127.0.0.1",
    gatewayToken: environment.GATEWAY_TOKEN || undefined,
    approverToken: environment.APPROVER_TOKEN || undefined,
    standinDirectory: environment.STANDIN_DIR || join(process.cwd(), ".local", "standins"),
    protectedCidrs: list(environment.PROTECTED_CIDRS ?? "10.0.0.0/8,192.168.0.0/16,198.51.100.0/24"),
    protectedAccounts: list(environment.PROTECTED_ACCOUNTS ?? ""),
    approvalPublicKeys: environment.APPROVAL_PUBLIC_KEYS ?? "",
  };
}

function list(value: string): string[] {
  return value.split(",").map((entry) => entry.trim()).filter((entry) => entry !== "");
}
