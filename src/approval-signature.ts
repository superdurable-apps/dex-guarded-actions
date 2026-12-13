// Signed approvals. An action declared `signedApproval: true` runs only on an approval that your approval service
// signed with its private key (Ed25519). The Worker holds only the public keys, so nothing that can merely reach Dex,
// such as a leaked Dex credential, can approve it. The signature binds the action, its payload hash, the decision,
// the approver and the time; a rejection needs no signature, because stopping an action is always safe.
import { createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify, type KeyObject } from "node:crypto";

import { canonicalJson } from "./contract.ts";

/** What an approval service signs. */
export interface DecisionFields {
  readonly actionId: string;
  /** The run of the action, as GET /actions/{id} gives it: a signature never carries over to another run. */
  readonly runId: string;
  readonly payloadHash: string;
  readonly decision: "approve" | "reject";
  readonly approver: string;
  /** ISO 8601 time of signing. */
  readonly signedAt: string;
}

export interface DecisionSignature {
  readonly keyId: string;
  readonly signedAt: string;
  /** base64url Ed25519 signature over decisionMessage. */
  readonly signature: string;
}

/** How old a signature may be when it arrives, and how far ahead a clock may run. */
const MAX_AGE_MS = 5 * 60_000;
const MAX_FUTURE_MS = 60_000;
const KEY_ID = /^[A-Za-z0-9._-]{1,64}$/;
/** signedAt as signDecision writes it: UTC, ISO 8601, so no local-time reading can shift it. */
const SIGNED_AT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/;

/** The bytes signed: the fields as canonical JSON, with a purpose so the key signs nothing else by mistake. */
export function decisionMessage(fields: DecisionFields): Buffer {
  return Buffer.from(
    canonicalJson({
      purpose: "dex-guarded-actions/decision/v1",
      actionId: fields.actionId,
      runId: fields.runId,
      payloadHash: fields.payloadHash,
      decision: fields.decision,
      approver: fields.approver,
      signedAt: fields.signedAt,
    }),
    "utf8",
  );
}

/** Signs a decision, as an approval service does. The private key may be encrypted with a passphrase. */
export function signDecision(privateKeyPem: string, keyId: string, fields: Omit<DecisionFields, "signedAt">, now = new Date(), passphrase?: string): DecisionSignature {
  if (!KEY_ID.test(keyId)) throw new Error("keyId: 1 to 64 letters, digits and . _ -");
  const signedAt = now.toISOString();
  const key = createPrivateKey(passphrase === undefined ? privateKeyPem : { key: privateKeyPem, passphrase });
  const signature = sign(null, decisionMessage({ ...fields, signedAt }), key).toString("base64url");
  return { keyId, signedAt, signature };
}

/**
 * The Worker's public keys, from APPROVAL_PUBLIC_KEYS: comma-separated `keyId:base64 SPKI DER`. Two keys at once
 * is how a key is rotated: add the new one, move the approval service to it, then remove the old one.
 */
export function parsePublicKeys(spec: string): ReadonlyMap<string, KeyObject> {
  const keys = new Map<string, KeyObject>();
  for (const entry of spec.split(",").map((part) => part.trim()).filter((part) => part !== "")) {
    const separator = entry.indexOf(":");
    const keyId = entry.slice(0, separator);
    if (separator < 1 || !KEY_ID.test(keyId)) throw new Error(`APPROVAL_PUBLIC_KEYS: "${entry.slice(0, 20)}..." is not keyId:base64`);
    const key = createPublicKey({ key: Buffer.from(entry.slice(separator + 1), "base64"), format: "der", type: "spki" });
    if (key.asymmetricKeyType !== "ed25519") throw new Error(`APPROVAL_PUBLIC_KEYS: ${keyId} is not an Ed25519 key`);
    keys.set(keyId, key);
  }
  return keys;
}

/** Checks a signed decision; returns why it is refused, or undefined when it holds. */
export function signatureProblem(keys: ReadonlyMap<string, KeyObject>, fields: DecisionFields, signed: { readonly keyId: string; readonly signature: string }, now = Date.now()): string | undefined {
  const key = keys.get(signed.keyId);
  if (key === undefined) return `the signing key ${JSON.stringify(signed.keyId.slice(0, 64))} is not one this Worker trusts`;
  const signedAt = SIGNED_AT.test(fields.signedAt) ? Date.parse(fields.signedAt) : Number.NaN;
  if (!Number.isFinite(signedAt)) return "signedAt must be a UTC time such as 2026-01-31T12:00:00Z";
  if (now - signedAt > MAX_AGE_MS) return "the signature is older than 5 minutes: sign the decision again";
  if (signedAt - now > MAX_FUTURE_MS) return "the signature is from the future: check the approval service's clock";
  let valid = false;
  try {
    valid = verify(null, decisionMessage(fields), key, Buffer.from(signed.signature, "base64url"));
  } catch {
    valid = false;
  }
  return valid ? undefined : "the signature does not match this action, payload hash, decision and approver";
}

/**
 * A new key pair: the private key for the approval service, the public key for the Worker's APPROVAL_PUBLIC_KEYS.
 * With a passphrase, the private key is encrypted (PKCS #8, AES-256-CBC).
 */
export function generateApprovalKey(keyId: string, passphrase?: string): { readonly privateKeyPem: string; readonly publicKeyEntry: string } {
  if (!KEY_ID.test(keyId)) throw new Error("keyId: 1 to 64 letters, digits and . _ -");
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  return {
    privateKeyPem: privateKey.export(passphrase === undefined ? { format: "pem", type: "pkcs8" } : { format: "pem", type: "pkcs8", cipher: "aes-256-cbc", passphrase }).toString(),
    publicKeyEntry: `${keyId}:${publicKey.export({ format: "der", type: "spki" }).toString("base64")}`,
  };
}
