// Stand-ins for the systems the example acts on: a WAF block list and an identity provider. They keep their
// state in JSON files so it survives a Worker restart, and every change names the action that made it, so a
// retried effect for the same action changes nothing twice. Replace them with your own clients: the actions
// only call the methods below.
import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";

/** One blocked CIDR. Several actions can hold the same block; it stays until the last of them lets go. */
export interface WafBlock {
  readonly cidr: string;
  /** Each action that holds the block, with the time its hold ends. */
  readonly holders: Readonly<Record<string, string>>;
  /** The latest hold's end. */
  readonly until: string;
}

export interface Account {
  readonly id: string;
  readonly kind: "employee" | "contractor" | "break-glass";
  readonly status: "active" | "disabled";
  readonly activeSessions: number;
  readonly disabledBy?: string;
}

interface WafState {
  blocks: Record<string, WafBlock>;
}

interface IdpState {
  accounts: Record<string, Account>;
}

/** Accounts a fresh stand-in starts with (sample data). */
const SAMPLE_ACCOUNTS: readonly Account[] = [
  { id: "alice@example.com", kind: "employee", status: "active", activeSessions: 2 },
  { id: "bob@example.com", kind: "employee", status: "active", activeSessions: 1 },
  { id: "jdoe@example.com", kind: "contractor", status: "active", activeSessions: 3 },
  { id: "breakglass-admin@example.com", kind: "break-glass", status: "active", activeSessions: 0 },
];

/** One JSON file, read and written whole; writes from one process go one at a time. */
class JsonFile<T> {
  private queue: Promise<unknown> = Promise.resolve();
  private readonly path: string;
  private readonly initial: () => T;
  public constructor(path: string, initial: () => T) {
    this.path = path;
    this.initial = initial;
  }
  public read(): T {
    try {
      return JSON.parse(readFileSync(this.path, "utf8")) as T;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return this.initial();
      throw error;
    }
  }
  public update<R>(change: (state: T) => R): Promise<R> {
    const next = this.queue.then(() => {
      const state = this.read();
      const result = change(state);
      const temporary = `${this.path}.${process.pid}.tmp`;
      writeFileSync(temporary, `${JSON.stringify(state, null, 2)}\n`, { mode: 0o600 });
      renameSync(temporary, this.path);
      return result;
    });
    this.queue = next.catch(() => undefined);
    return next;
  }
}

export class StandInWaf {
  private readonly file: JsonFile<WafState>;
  public constructor(directory: string) {
    mkdirSync(directory, { recursive: true, mode: 0o700 });
    this.file = new JsonFile(join(directory, "waf.json"), () => ({ blocks: {} }));
  }
  public blocks(): WafBlock[] {
    return Object.values(this.file.read().blocks);
  }
  /** Holds a block on cidr for the action; a second call by the same action changes nothing. */
  public block(cidr: string, actionId: string, until: Date): Promise<{ readonly changed: boolean; readonly block: WafBlock }> {
    return this.file.update((state) => {
      const holders = { ...state.blocks[cidr]?.holders };
      const changed = !Object.hasOwn(holders, actionId);
      if (changed) holders[actionId] = until.toISOString();
      const block = withUntil(cidr, holders);
      state.blocks[cidr] = block;
      return { changed, block };
    });
  }
  /**
   * Releases the action's hold. The block lifts only when no other action holds it, so a short block that ends
   * never lifts a longer one placed by another action.
   */
  public release(cidr: string, actionId: string): Promise<{ readonly released: boolean; readonly remaining: WafBlock | undefined }> {
    return this.file.update((state) => {
      const current = state.blocks[cidr];
      if (current === undefined || !Object.hasOwn(current.holders, actionId)) return { released: false, remaining: current };
      const { [actionId]: _released, ...rest } = current.holders;
      if (Object.keys(rest).length === 0) {
        delete state.blocks[cidr];
        return { released: true, remaining: undefined };
      }
      const remaining = withUntil(cidr, rest);
      state.blocks[cidr] = remaining;
      return { released: true, remaining };
    });
  }
}

function withUntil(cidr: string, holders: Readonly<Record<string, string>>): WafBlock {
  const until = Object.values(holders).sort().at(-1) ?? "";
  return { cidr, holders, until };
}

export class StandInIdp {
  private readonly file: JsonFile<IdpState>;
  public constructor(directory: string) {
    mkdirSync(directory, { recursive: true, mode: 0o700 });
    this.file = new JsonFile(join(directory, "idp.json"), () => ({ accounts: Object.fromEntries(SAMPLE_ACCOUNTS.map((account) => [account.id, account])) }));
  }
  public account(id: string): Account | undefined {
    return this.file.read().accounts[id.toLowerCase()];
  }
  public accounts(): Account[] {
    return Object.values(this.file.read().accounts);
  }
  /** Disables the account and ends its sessions; a second call by the same action changes nothing. */
  public disable(id: string, actionId: string): Promise<{ readonly changed: boolean; readonly endedSessions: number }> {
    return this.file.update((state) => {
      const account = state.accounts[id.toLowerCase()];
      if (account === undefined) throw new Error(`no account ${id}`);
      if (account.status === "disabled") return { changed: false, endedSessions: 0 };
      state.accounts[account.id] = { ...account, status: "disabled", activeSessions: 0, disabledBy: actionId };
      return { changed: true, endedSessions: account.activeSessions };
    });
  }
}
