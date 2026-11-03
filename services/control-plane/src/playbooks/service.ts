/** Playbook persistence. Built-in playbooks are seeded once; the default is a single flagged row. */
import { and, eq, sql } from "drizzle-orm";
import { db, schema } from "@agentic-security-review/ingestion/db";
import { BUILTIN_KEYS } from "@agentic-security-review/strategy-graph";
import { isGraphStrategyKey, KNOWN_MODELS } from "@agentic-security-review/domain";
import { ALTERNATIVE_PLAYBOOKS, DEFAULT_PLAYBOOK, type PlaybookRule, type PlaybookSpec } from "./resolve.ts";

export type Playbook = typeof schema.playbook.$inferSelect;
export class PlaybookError extends Error { constructor(message: string, readonly status: 400 | 404 | 409) { super(message); } }

export const specOf = (p: Playbook): PlaybookSpec => ({ rules: p.rules as unknown as PlaybookRule[], fallback: p.fallback as unknown as PlaybookSpec["fallback"] });

/** Strategy keys must exist (built-in, or a composed key known to the database). */
export async function validateSpec(spec: PlaybookSpec): Promise<void> {
  const composed = new Set((await db.select({ key: schema.strategyDef.key }).from(schema.strategyDef)).map((r) => r.key));
  const known = (k: string) => BUILTIN_KEYS.includes(k) || (isGraphStrategyKey(k) && composed.has(k));
  const models = new Set(KNOWN_MODELS.map((m) => m.id));
  const ids = new Set<string>();
  for (const r of [...spec.rules, { ...spec.fallback, id: "fallback" } as PlaybookRule]) {
    if (!known(r.strategy)) throw new PlaybookError(`unknown strategy "${r.strategy}"`, 400);
    if (r.model && !models.has(r.model)) throw new PlaybookError(`unknown model "${r.model}"`, 400);
    if (ids.has(r.id)) throw new PlaybookError(`duplicate rule id "${r.id}"`, 400);
    ids.add(r.id);
  }
}

export async function seedPlaybooks(actor = "system") {
  for (const [i, p] of [DEFAULT_PLAYBOOK, ...ALTERNATIVE_PLAYBOOKS].entries()) {
    await db.insert(schema.playbook).values({
      key: p.key, name: p.name, description: p.description, rules: p.rules as never, fallback: p.fallback as never,
      isDefault: i === 0, builtIn: true, createdBy: actor,
    }).onConflictDoUpdate({
      // Built-in playbooks are read-only in the UI, so keep their copy in sync with the definitions
      // on every boot (name/description/rules/fallback). isDefault is left as-is — an admin may have
      // changed the default — and user-duplicated playbooks have different keys, so they are untouched.
      target: schema.playbook.key,
      set: { name: p.name, description: p.description, rules: p.rules as never, fallback: p.fallback as never, builtIn: true },
      setWhere: eq(schema.playbook.builtIn, true),
    });
  }
  // if the default row was removed, make the default policy playbook the default again
  const [def] = await db.select({ id: schema.playbook.id }).from(schema.playbook).where(eq(schema.playbook.isDefault, true)).limit(1);
  if (!def) await db.update(schema.playbook).set({ isDefault: true }).where(eq(schema.playbook.key, DEFAULT_PLAYBOOK.key));
}

export const listPlaybooks = () => db.select().from(schema.playbook).orderBy(sql`${schema.playbook.isDefault} desc`, schema.playbook.name);

export async function getPlaybook(key?: string): Promise<Playbook> {
  const [p] = key
    ? await db.select().from(schema.playbook).where(eq(schema.playbook.key, key)).limit(1)
    : await db.select().from(schema.playbook).where(eq(schema.playbook.isDefault, true)).limit(1);
  if (!p) throw new PlaybookError(key ? `playbook "${key}" not found` : "no default playbook (seed the control plane)", 404);
  return p;
}

export async function savePlaybook(input: { key: string; name: string; description?: string } & PlaybookSpec, actor: string, existingKey?: string) {
  await validateSpec(input);
  if (existingKey) {
    const p = await getPlaybook(existingKey);
    if (p.builtIn) throw new PlaybookError("built-in playbooks are read-only — duplicate it under a new key to change it", 409);
    const [row] = await db.update(schema.playbook).set({ name: input.name, description: input.description ?? null, rules: input.rules as never, fallback: input.fallback as never, updatedAt: new Date() })
      .where(eq(schema.playbook.id, p.id)).returning();
    return row!;
  }
  const [row] = await db.insert(schema.playbook).values({ key: input.key, name: input.name, description: input.description ?? null, rules: input.rules as never, fallback: input.fallback as never, createdBy: actor }).onConflictDoNothing().returning();
  if (!row) throw new PlaybookError(`playbook "${input.key}" already exists`, 409);
  return row;
}

export async function setDefaultPlaybook(key: string) {
  const p = await getPlaybook(key);
  await db.transaction(async (tx) => {
    await tx.update(schema.playbook).set({ isDefault: false }).where(eq(schema.playbook.isDefault, true));
    await tx.update(schema.playbook).set({ isDefault: true, updatedAt: new Date() }).where(eq(schema.playbook.id, p.id));
  });
}

export async function deletePlaybook(key: string) {
  const p = await getPlaybook(key);
  if (p.isDefault) throw new PlaybookError("the default playbook cannot be deleted — make another one the default first", 409);
  if (p.builtIn) throw new PlaybookError("built-in playbooks cannot be deleted", 409);
  await db.delete(schema.playbook).where(and(eq(schema.playbook.id, p.id), eq(schema.playbook.builtIn, false)));
}
