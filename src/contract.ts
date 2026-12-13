// The contract: an action is declared once, next to the code that performs it, and the catalog in MCP tool
// format is built from those declarations. This file holds the declaration type, the catalog export, the payload
// hash and the input check. It has no dependency: the same check runs in the API, before a start, and in the
// Worker, before anything changes.
import { createHash, timingSafeEqual } from "node:crypto";

/**
 * The JSON Schema keywords an action's input may use, by type. A schema that uses any other keyword, or a keyword on
 * a type it does not apply to, is refused when the action is declared: a keyword this check does not enforce can
 * never look enforced.
 */
const COMMON_KEYWORDS = ["type", "description", "title"];
const SCHEMA_KEYWORDS: Readonly<Record<string, ReadonlySet<string>>> = {
  object: new Set([...COMMON_KEYWORDS, "properties", "required", "additionalProperties"]),
  string: new Set([...COMMON_KEYWORDS, "enum", "pattern", "minLength", "maxLength"]),
  integer: new Set([...COMMON_KEYWORDS, "enum", "minimum", "maximum"]),
  number: new Set([...COMMON_KEYWORDS, "enum", "minimum", "maximum"]),
  boolean: new Set(COMMON_KEYWORDS),
  array: new Set([...COMMON_KEYWORDS, "items", "minItems", "maxItems"]),
};

export type JsonSchema = {
  readonly type: "object" | "string" | "integer" | "number" | "boolean" | "array";
  readonly description?: string;
  readonly title?: string;
  readonly properties?: Readonly<Record<string, JsonSchema>>;
  readonly required?: readonly string[];
  readonly additionalProperties?: false;
  readonly enum?: readonly (string | number)[];
  readonly pattern?: string;
  readonly minLength?: number;
  readonly maxLength?: number;
  readonly minimum?: number;
  readonly maximum?: number;
  readonly items?: JsonSchema;
  readonly minItems?: number;
  readonly maxItems?: number;
};

/**
 * Whether an action waits for a person even when the caller's policy gate allows it. "always" is the default:
 * an action that declares nothing never runs on the gate's word alone. Dex can only add this check, never drop one.
 */
export type ApprovalFloor = "always" | "gate";

/** What the action's code may use when it runs: its Flow ID is the idempotency identity of every effect. */
export interface EffectContext<Services> {
  readonly actionId: string;
  readonly services: Services;
}

/** What an effect reports: one line for the run's status, and optional details kept with the run. */
export interface EffectResult {
  readonly summary: string;
  readonly details?: Readonly<Record<string, unknown>>;
}

export interface ActionDeclaration<Args, Services> {
  /** The MCP tool name: lower case, digits and underscores. */
  readonly name: string;
  readonly title: string;
  readonly description: string;
  /** The input, as an object schema with additionalProperties false, in the keywords SCHEMA_KEYWORDS lists. */
  readonly inputSchema: JsonSchema;
  /** Free-form tags for the caller's policy, such as env:prod, effect:write, undo:ttl. */
  readonly risk: readonly string[];
  readonly approval?: ApprovalFloor;
  /**
   * Approving needs a signature from your approval service (src/approval-signature.ts); the Worker checks it with
   * APPROVAL_PUBLIC_KEYS. Rejecting needs none. For the actions where a forged approval would hurt most.
   */
  readonly signedApproval?: boolean;
  /** How long an approval request stays open; one hour when unset. */
  readonly approvalWindowMinutes?: number;
  /** A short label of what the action touches, for the run list and the approval card. */
  target(args: Args): string;
  /**
   * The action's own refusals, such as a protected asset. Runs in the Worker before the approval and again just
   * before the effect; returns the reason to refuse, or undefined.
   */
  refuse(args: Args, context: EffectContext<Services>): Promise<string | undefined> | string | undefined;
  /** The effect. Must be idempotent for one actionId: a retry after a lost answer must not act twice. */
  perform(args: Args, context: EffectContext<Services>): Promise<EffectResult>;
  /** When set, Dex undoes the action after this many milliseconds, on a durable Timer. */
  undoAfterMs?(args: Args): number;
  /** The undo, idempotent for one actionId like perform. Required with undoAfterMs. */
  undo?(args: Args, context: EffectContext<Services>): Promise<EffectResult>;
}

export interface Action<Services> extends ActionDeclaration<any, Services> {
  readonly approval: ApprovalFloor;
  readonly signedApproval: boolean;
  readonly approvalWindowMinutes: number;
}

/** Declares an action. Refuses a declaration whose schema or name this contract cannot enforce. */
export function action<Args, Services>(declaration: ActionDeclaration<Args, Services>): Action<Services> {
  if (!/^[a-z][a-z0-9_]{1,62}$/.test(declaration.name)) throw new Error(`action name ${JSON.stringify(declaration.name)}: use 2 to 63 lower-case letters, digits and underscores`);
  if (declaration.inputSchema.type !== "object" || declaration.inputSchema.additionalProperties !== false) {
    throw new Error(`${declaration.name}: the input schema must be an object with additionalProperties false`);
  }
  if (declaration.inputSchema.properties?.reason !== undefined) throw new Error(`${declaration.name}: "reason" is reserved for the agent's account of why`);
  checkSchema(declaration.inputSchema, declaration.name);
  if ((declaration.undoAfterMs === undefined) !== (declaration.undo === undefined)) throw new Error(`${declaration.name}: undoAfterMs and undo come together`);
  if (declaration.signedApproval === true && declaration.approval === "gate") throw new Error(`${declaration.name}: a signed approval needs approval "always", or the gate could let it run unsigned`);
  const window = declaration.approvalWindowMinutes ?? 60;
  if (!Number.isInteger(window) || window < 1 || window > 7 * 24 * 60) throw new Error(`${declaration.name}: approvalWindowMinutes must be 1 to 10080`);
  return { ...declaration, approval: declaration.approval ?? "always", signedApproval: declaration.signedApproval === true, approvalWindowMinutes: window };
}

function checkSchema(schema: JsonSchema, path: string): void {
  const allowed = typeof schema.type === "string" && Object.hasOwn(SCHEMA_KEYWORDS, schema.type) ? SCHEMA_KEYWORDS[schema.type]! : undefined;
  if (allowed === undefined) throw new Error(`${path}: type must be one of ${Object.keys(SCHEMA_KEYWORDS).join(", ")}`);
  for (const keyword of Object.keys(schema)) {
    if (!allowed.has(keyword)) throw new Error(`${path}: the keyword "${keyword}" is not enforced for type ${schema.type} by this contract; remove it or add it to the check`);
  }
  if (schema.additionalProperties !== undefined && schema.additionalProperties !== false) throw new Error(`${path}: additionalProperties may only be false`);
  if (schema.pattern !== undefined) new RegExp(schema.pattern, "u");
  for (const name of schema.required ?? []) {
    if (!Object.hasOwn(schema.properties ?? {}, name)) throw new Error(`${path}: required property "${name}" has no schema`);
  }
  for (const [name, property] of Object.entries(schema.properties ?? {})) checkSchema(property, `${path}.${name}`);
  if (schema.items !== undefined) checkSchema(schema.items, `${path}[]`);
}

// ---- The catalog ---------------------------------------------------------------------------------------

/** One tool as MCP's tools/list gives it. */
export interface CatalogTool {
  readonly name: string;
  readonly title: string;
  readonly description: string;
  readonly inputSchema: JsonSchema;
  readonly annotations: { readonly title: string; readonly readOnlyHint: false; readonly destructiveHint: boolean; readonly idempotentHint: true; readonly openWorldHint: true };
  readonly _meta: {
    readonly "io.superdurable/risk": readonly string[];
    readonly "io.superdurable/approval": ApprovalFloor;
    readonly "io.superdurable/signed-approval": boolean;
    readonly "io.superdurable/undo": boolean;
  };
}

export interface Catalog {
  /** Changes whenever a tool is added, removed or changed: a registry that syncs compares it. */
  readonly version: string;
  readonly tools: readonly CatalogTool[];
}

const REASON_PROPERTY: JsonSchema = {
  type: "string",
  minLength: 10,
  maxLength: 2000,
  description: "Why this action, in one or two sentences. Shown to the approver as the agent's account, not as a fact.",
};

/**
 * The catalog in MCP tool format. Every tool also asks for "reason", the agent's account of why, which travels
 * beside the arguments and is never part of the payload hash.
 */
export function catalogOf(actions: readonly Action<unknown>[]): Catalog {
  const tools = actions.map((entry): CatalogTool => ({
    name: entry.name,
    title: entry.title,
    description: entry.description,
    inputSchema: {
      ...entry.inputSchema,
      properties: { ...entry.inputSchema.properties, reason: REASON_PROPERTY },
      required: [...(entry.inputSchema.required ?? []), "reason"],
    },
    annotations: { title: entry.title, readOnlyHint: false, destructiveHint: entry.risk.includes("effect:destructive"), idempotentHint: true, openWorldHint: true },
    _meta: {
      "io.superdurable/risk": [...entry.risk],
      "io.superdurable/approval": entry.approval,
      "io.superdurable/signed-approval": entry.signedApproval,
      "io.superdurable/undo": entry.undo !== undefined,
    },
  }));
  return { version: digest(canonicalJson(tools)).slice(0, 16), tools };
}

// ---- The payload hash ----------------------------------------------------------------------------------

/** JSON with object keys sorted at every level and no whitespace, so equal values always give equal text. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    if (typeof value === "number" && !Number.isFinite(value)) throw new Error("numbers must be finite");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const entries = Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonicalJson((value as Record<string, unknown>)[key])}`);
  return `{${entries.join(",")}}`;
}

function digest(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

/** What an approval is bound to: the tool and its arguments, nothing else. */
export function payloadHashOf(tool: string, args: Readonly<Record<string, unknown>>): string {
  return `sha256:${digest(canonicalJson({ tool, arguments: args }))}`;
}

/** Compares two hashes without stopping at the first difference. */
export function sameHash(a: string, b: string): boolean {
  const left = Buffer.from(String(a));
  const right = Buffer.from(String(b));
  return left.length === right.length && timingSafeEqual(left, right);
}

// ---- The input check -----------------------------------------------------------------------------------

/** Checks a value against a schema; returns every problem with its path, or an empty list. */
export function schemaProblems(schema: JsonSchema, value: unknown, path = "arguments"): string[] {
  const problems: string[] = [];
  switch (schema.type) {
    case "object": {
      if (value === null || typeof value !== "object" || Array.isArray(value)) return [`${path}: must be an object`];
      const record = value as Record<string, unknown>;
      // Own properties only: a key such as "constructor" or "__proto__" must not find Object.prototype.
      for (const name of schema.required ?? []) if (!Object.hasOwn(record, name)) problems.push(`${path}.${name}: is required`);
      for (const [name, entry] of Object.entries(record)) {
        const property = schema.properties !== undefined && Object.hasOwn(schema.properties, name) ? schema.properties[name] : undefined;
        if (property === undefined) {
          if (schema.additionalProperties === false) problems.push(`${path}.${name}: is not allowed`);
          continue;
        }
        problems.push(...schemaProblems(property, entry, `${path}.${name}`));
      }
      return problems;
    }
    case "array": {
      if (!Array.isArray(value)) return [`${path}: must be an array`];
      if (schema.minItems !== undefined && value.length < schema.minItems) problems.push(`${path}: needs at least ${schema.minItems} items`);
      if (schema.maxItems !== undefined && value.length > schema.maxItems) problems.push(`${path}: takes at most ${schema.maxItems} items`);
      if (schema.items !== undefined) value.forEach((item, index) => problems.push(...schemaProblems(schema.items!, item, `${path}[${index}]`)));
      return problems;
    }
    case "string": {
      if (typeof value !== "string") return [`${path}: must be a string`];
      if (schema.minLength !== undefined && [...value].length < schema.minLength) problems.push(`${path}: needs at least ${schema.minLength} characters`);
      if (schema.maxLength !== undefined && [...value].length > schema.maxLength) problems.push(`${path}: takes at most ${schema.maxLength} characters`);
      if (schema.pattern !== undefined && !new RegExp(schema.pattern, "u").test(value)) problems.push(`${path}: does not match ${schema.pattern}`);
      break;
    }
    case "integer":
    case "number": {
      if (typeof value !== "number" || !Number.isFinite(value) || (schema.type === "integer" && !Number.isInteger(value))) return [`${path}: must be ${schema.type === "integer" ? "an integer" : "a number"}`];
      if (schema.minimum !== undefined && value < schema.minimum) problems.push(`${path}: must be at least ${schema.minimum}`);
      if (schema.maximum !== undefined && value > schema.maximum) problems.push(`${path}: must be at most ${schema.maximum}`);
      break;
    }
    case "boolean":
      if (typeof value !== "boolean") return [`${path}: must be true or false`];
      break;
  }
  if (schema.enum !== undefined && !schema.enum.includes(value as string | number)) problems.push(`${path}: must be one of ${schema.enum.join(", ")}`);
  return problems;
}
