/**
 * Connector secrets, encrypted at rest (design rule): AES-256-GCM with a 96-bit random IV per value and
 * the connector id + field name as additional authenticated data (a ciphertext cannot be moved to
 * another connector or field). The master key comes from SECRETS_MASTER_KEY and never reaches the
 * database; each row records which key encrypted it (keyId) so SECRETS_OLD_KEYS allows rotation.
 * The API is write-only for secrets — only a 4-character hint is ever returned.
 *
 * Behind the SecretStore interface so a Vault / OpenBao backend can replace it.
 */
import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";
import { and, eq } from "drizzle-orm";
import { db, schema } from "@agentic-security-review/ingestion/db";

export interface SecretMeta { field: string; hint: string | null; updatedAt: Date; updatedBy: string }

export interface SecretStore {
  readonly available: boolean;
  put(connectorId: string, field: string, value: string, actor: string): Promise<SecretMeta>;
  get(connectorId: string, field: string): Promise<string | null>;
  remove(connectorId: string, field: string): Promise<void>;
  list(connectorId: string): Promise<SecretMeta[]>;
}

export class SecretsUnavailable extends Error {
  constructor() { super("connector secrets are disabled: set SECRETS_MASTER_KEY (32 bytes, base64) on the control plane"); }
}

export const keyIdOf = (key: Buffer) => createHash("sha256").update(key).digest("hex").slice(0, 12);
// Masked fully — we store only that a secret is set, never any of its characters.
const hintOf = (_v: string) => "••••";
const aad = (connectorId: string, field: string) => Buffer.from(`${connectorId}:${field}`, "utf8");

export function encrypt(key: Buffer, connectorId: string, field: string, value: string) {
  const iv = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", key, iv);
  c.setAAD(aad(connectorId, field));
  const ct = Buffer.concat([c.update(value, "utf8"), c.final()]);
  return { ciphertext: ct.toString("base64"), iv: iv.toString("base64"), tag: c.getAuthTag().toString("base64"), keyId: keyIdOf(key) };
}

export function decrypt(key: Buffer, connectorId: string, field: string, row: { ciphertext: string; iv: string; tag: string }): string {
  const d = createDecipheriv("aes-256-gcm", key, Buffer.from(row.iv, "base64"));
  d.setAAD(aad(connectorId, field));
  d.setAuthTag(Buffer.from(row.tag, "base64"));
  return Buffer.concat([d.update(Buffer.from(row.ciphertext, "base64")), d.final()]).toString("utf8");
}

export class DbSecretStore implements SecretStore {
  private keys: Map<string, Buffer>;
  constructor(private current: Buffer | null, old: Buffer[] = []) {
    this.keys = new Map([...(current ? [current] : []), ...old].map((k) => [keyIdOf(k), k]));
  }
  get available() { return !!this.current; }

  async put(connectorId: string, field: string, value: string, actor: string): Promise<SecretMeta> {
    if (!this.current) throw new SecretsUnavailable();
    const enc = encrypt(this.current, connectorId, field, value);
    const row = { connectorId, field, ...enc, hint: hintOf(value), updatedBy: actor, updatedAt: new Date() };
    await db.insert(schema.connectorSecret).values(row).onConflictDoUpdate({
      target: [schema.connectorSecret.connectorId, schema.connectorSecret.field],
      set: { ciphertext: row.ciphertext, iv: row.iv, tag: row.tag, keyId: row.keyId, hint: row.hint, updatedBy: actor, updatedAt: row.updatedAt },
    });
    return { field, hint: row.hint, updatedAt: row.updatedAt, updatedBy: actor };
  }

  async get(connectorId: string, field: string): Promise<string | null> {
    const [row] = await db.select().from(schema.connectorSecret)
      .where(and(eq(schema.connectorSecret.connectorId, connectorId), eq(schema.connectorSecret.field, field))).limit(1);
    if (!row) return null;
    const key = this.keys.get(row.keyId);
    if (!key) throw new Error(`secret ${field} was encrypted with key ${row.keyId}, which is not configured (SECRETS_MASTER_KEY / SECRETS_OLD_KEYS)`);
    return decrypt(key, connectorId, field, row);
  }

  async remove(connectorId: string, field: string) {
    await db.delete(schema.connectorSecret).where(and(eq(schema.connectorSecret.connectorId, connectorId), eq(schema.connectorSecret.field, field)));
  }

  async list(connectorId: string): Promise<SecretMeta[]> {
    const rows = await db.select({ field: schema.connectorSecret.field, hint: schema.connectorSecret.hint, updatedAt: schema.connectorSecret.updatedAt, updatedBy: schema.connectorSecret.updatedBy })
      .from(schema.connectorSecret).where(eq(schema.connectorSecret.connectorId, connectorId));
    return rows;
  }

  /** Re-encrypt every secret under the current key (after rotating SECRETS_MASTER_KEY). */
  async rotateAll(actor: string): Promise<number> {
    if (!this.current) throw new SecretsUnavailable();
    const rows = await db.select().from(schema.connectorSecret);
    let n = 0;
    for (const r of rows) {
      if (r.keyId === keyIdOf(this.current)) continue;
      const v = await this.get(r.connectorId, r.field);
      if (v !== null) { await this.put(r.connectorId, r.field, v, actor); n++; }
    }
    return n;
  }
}
