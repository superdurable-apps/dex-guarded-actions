// The example's actions. Each is one declaration: what the agent sees (name, description, input schema, risk
// tags), whether it always waits for a person, its own refusals, and its effect. Adding an action is adding one
// entry to ACTIONS: the catalog, the API and the Flow pick it up on the next deploy.
import { action, type Action } from "./contract.ts";
import type { StandInIdp, StandInWaf } from "./standins.ts";

/** What the actions' code reaches: the systems they change and the lists they must never touch. */
export interface Services {
  readonly waf: StandInWaf;
  readonly idp: StandInIdp;
  /** CIDRs no block may overlap, such as the office, the VPN and the monitoring probes. */
  readonly protectedCidrs: readonly string[];
  /** Accounts no action may disable. Break-glass accounts in the IdP are refused as well. */
  readonly protectedAccounts: readonly string[];
}

interface BlockIpArgs {
  readonly cidr: string;
  readonly ttlMinutes: number;
}

interface DisableAccountArgs {
  readonly account: string;
}

/** The widest block the action accepts, whatever the caller's gate says. */
const WIDEST_PREFIX = 16;

export const blockIp = action<BlockIpArgs, Services>({
  name: "block_ip",
  title: "Block an IP at the WAF",
  description:
    "Block one IPv4 address or CIDR (a /16 or narrower) at the WAF for a limited time. The block lifts by itself when ttlMinutes have passed. " +
    "Refused when it overlaps a protected range.",
  inputSchema: {
    type: "object",
    additionalProperties: false,
    required: ["cidr", "ttlMinutes"],
    properties: {
      cidr: { type: "string", pattern: "^\\d{1,3}(\\.\\d{1,3}){3}(/\\d{1,2})?$", description: "An IPv4 address, or a CIDR such as 203.0.113.0/24" },
      ttlMinutes: { type: "integer", minimum: 5, maximum: 10080, description: "How long the block lasts, 5 minutes to 7 days" },
    },
  },
  risk: ["env:prod", "effect:write", "target:network", "undo:ttl"],
  approval: "gate",
  approvalWindowMinutes: 30,
  target: (args) => `${normalizeCidr(args.cidr) ?? args.cidr} for ${args.ttlMinutes} min`,
  refuse(args, { services }) {
    const cidr = parseCidr(args.cidr);
    if (cidr === undefined) return `${args.cidr} is not a valid IPv4 address or CIDR`;
    if (cidr.prefix < WIDEST_PREFIX) return `a /${cidr.prefix} is wider than the widest block this action takes (/${WIDEST_PREFIX})`;
    for (const entry of services.protectedCidrs) {
      const shielded = parseCidr(entry);
      if (shielded !== undefined && overlaps(cidr, shielded)) return `${formatCidr(cidr)} overlaps the protected range ${formatCidr(shielded)}`;
    }
    return undefined;
  },
  async perform(args, { actionId, services }) {
    const cidr = normalizeCidr(args.cidr)!;
    const result = await services.waf.block(cidr, actionId, new Date(Date.now() + args.ttlMinutes * 60_000));
    return { summary: `Blocked ${cidr} until ${result.block.until.slice(0, 16).replace("T", " ")} UTC`, details: { cidr, until: result.block.until, changed: result.changed } };
  },
  undoAfterMs: (args) => args.ttlMinutes * 60_000,
  async undo(args, { actionId, services }) {
    const cidr = normalizeCidr(args.cidr)!;
    const result = await services.waf.release(cidr, actionId);
    const summary = !result.released
      ? `This action no longer held a block on ${cidr}`
      : result.remaining === undefined
        ? `Lifted the block on ${cidr}`
        : `Released this action's hold; ${cidr} stays blocked by another action until ${result.remaining.until.slice(0, 16).replace("T", " ")} UTC`;
    return { summary, details: { cidr, released: result.released, stillBlocked: result.remaining !== undefined } };
  },
});

export const disableAccount = action<DisableAccountArgs, Services>({
  name: "disable_account",
  title: "Disable an account",
  description:
    "Disable one account at the identity provider and end its active sessions. The account and its history stay, so it can be investigated and " +
    "enabled again. Always waits for a person's approval, signed by the approval service. Refused for break-glass and protected accounts.",
  inputSchema: {
    type: "object",
    additionalProperties: false,
    required: ["account"],
    properties: {
      account: { type: "string", minLength: 3, maxLength: 254, pattern: "^[^\\s@]+@[^\\s@]+$", description: "The account's sign-in name, such as jdoe@example.com" },
    },
  },
  risk: ["env:prod", "effect:write", "effect:destructive", "target:identity"],
  approval: "always",
  signedApproval: true,
  approvalWindowMinutes: 120,
  target: (args) => args.account.toLowerCase(),
  refuse(args, { services }) {
    const id = args.account.toLowerCase();
    if (services.protectedAccounts.some((entry) => entry.toLowerCase() === id)) return `${id} is a protected account`;
    const account = services.idp.account(id);
    if (account === undefined) return `there is no account ${id}`;
    if (account.kind === "break-glass") return `${id} is a break-glass account`;
    return undefined;
  },
  async perform(args, { actionId, services }) {
    const id = args.account.toLowerCase();
    const result = await services.idp.disable(id, actionId);
    return {
      summary: result.changed ? `Disabled ${id} and ended ${result.endedSessions} session(s)` : `${id} was already disabled`,
      details: { account: id, changed: result.changed, endedSessions: result.endedSessions },
    };
  },
});

export const ACTIONS: readonly Action<Services>[] = [blockIp, disableAccount];

// ---- IPv4 CIDRs ----------------------------------------------------------------------------------------

interface Cidr {
  readonly base: number;
  readonly prefix: number;
}

export function parseCidr(text: string): Cidr | undefined {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2}))?$/.exec(text.trim());
  if (match === null) return undefined;
  const octets = match.slice(1, 5).map(Number);
  const prefix = match[5] === undefined ? 32 : Number(match[5]);
  if (octets.some((octet) => octet > 255) || prefix > 32) return undefined;
  const address = ((octets[0]! << 24) | (octets[1]! << 16) | (octets[2]! << 8) | octets[3]!) >>> 0;
  return { base: (address & mask(prefix)) >>> 0, prefix };
}

function mask(prefix: number): number {
  return prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
}

function overlaps(a: Cidr, b: Cidr): boolean {
  const prefix = Math.min(a.prefix, b.prefix);
  return ((a.base & mask(prefix)) >>> 0) === ((b.base & mask(prefix)) >>> 0);
}

function formatCidr(cidr: Cidr): string {
  return `${[24, 16, 8, 0].map((shift) => (cidr.base >>> shift) & 255).join(".")}/${cidr.prefix}`;
}

/** The CIDR with its host bits cleared, such as 203.0.113.7/32 for 203.0.113.7. */
export function normalizeCidr(text: string): string | undefined {
  const cidr = parseCidr(text);
  return cidr === undefined ? undefined : formatCidr(cidr);
}
