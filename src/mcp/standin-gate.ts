// A stand-in for the caller's policy gate, so the example runs without one. In production your gateway decides,
// with your rules and your identities; this function is only the shape of its answer. Unknown tools are denied:
// a tool that appears in the catalog after a deploy is never allowed by default.
import type { CatalogTool } from "../contract.ts";

export interface GateVerdict {
  readonly decision: "allow" | "approval" | "deny";
  readonly rule: string;
  readonly reason: string;
}

export function standInGate(tool: CatalogTool | undefined, args: Readonly<Record<string, unknown>>): GateVerdict {
  if (tool === undefined) return { decision: "deny", rule: "unknown-tool", reason: "the gate has no such tool" };
  if (tool.name === "block_ip") {
    const prefix = Number(/\/(\d{1,2})$/.exec(String(args.cidr ?? ""))?.[1] ?? 32);
    const ttlMinutes = Number(args.ttlMinutes);
    if (prefix >= 24 && ttlMinutes <= 24 * 60) return { decision: "allow", rule: "short-containment", reason: "a /24 or narrower block for a day or less" };
    return { decision: "approval", rule: "wide-or-long-block", reason: "wider than a /24 or longer than a day" };
  }
  const risk = tool._meta["io.superdurable/risk"];
  if (risk.includes("env:prod") && risk.includes("effect:write")) return { decision: "approval", rule: "prod-writes", reason: "writes to production" };
  return { decision: "deny", rule: "no-rule", reason: "no gate rule covers this tool" };
}
