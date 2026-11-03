/**
 * Model registry: user-defined provider *connections* (many per category, each with its own API
 * key and, for a gateway, its own endpoint) and the *models* that run on them. Lets an operator add
 * models without shipping code or editing `.env`; the built-in KNOWN_MODELS stay as-is.
 *
 * Storage (no migration): two JSON blobs in `app_setting` — `llmProviders` and `llmModels` — plus
 * the connection API keys AES-256-GCM encrypted in `llmProviderKeys` (same machinery as connector
 * secrets, SECRETS_MASTER_KEY). Keys are write-only (only a "set" flag is returned). At run time the
 * control-plane decrypts a connection's key and passes it to the worker for that job.
 *
 * Governance: every adjudicator role is code-bearing, so a custom model can run real adjudications
 * only if its connection has `codeEgress` enabled — the per-connection form of the ALLOW_*_CODE
 * opt-in. Without it the model is listed unavailable, exactly like Gemini without ALLOW_GEMINI_CODE.
 */
import { randomUUID } from "node:crypto";
import { eq } from "drizzle-orm";
import type { ModelInfo } from "@agentic-security-review/domain";
import { db, schema } from "@agentic-security-review/ingestion/db";
import { decrypt, encrypt, keyIdOf } from "../secrets/store.ts";
import type { ModelAvailability } from "../models.ts";
import type { ControlPlaneConfig } from "../config.ts";

const NS = "llmprovider";
const PROVIDERS_BLOB = "llmProviders";
const MODELS_BLOB = "llmModels";
const KEYS_BLOB = "llmProviderKeys";

export const PROVIDER_CATEGORIES = ["gateway", "openai", "anthropic", "gemini"] as const;
export type ProviderCategory = (typeof PROVIDER_CATEGORIES)[number];

export interface ProviderConn {
  id: string;
  category: ProviderCategory;
  label: string;
  baseUrl: string | null;
  codeEgress: boolean;
  updatedBy: string;
  updatedAt: string;
}
export interface CustomModel {
  id: string;
  providerId: string;
  modelName: string;
  label: string;
  temperature: number | null;
  updatedBy: string;
  updatedAt: string;
}
type StoredKey = { ciphertext: string; iv: string; tag: string; keyId: string; updatedBy: string; updatedAt: string };

export class RegistryError extends Error {
  constructor(message: string, readonly status = 400) { super(message); }
}

async function readBlob<T>(key: string): Promise<T[]> {
  const [row] = await db.select().from(schema.appSetting).where(eq(schema.appSetting.key, key)).limit(1);
  return (row?.value as T[] | undefined) ?? [];
}
async function readKeys(): Promise<Record<string, StoredKey>> {
  const [row] = await db.select().from(schema.appSetting).where(eq(schema.appSetting.key, KEYS_BLOB)).limit(1);
  return (row?.value as Record<string, StoredKey> | undefined) ?? {};
}
async function writeSetting(key: string, value: unknown, actor: string) {
  await db.insert(schema.appSetting).values({ key, value, updatedBy: actor })
    .onConflictDoUpdate({ target: schema.appSetting.key, set: { value, updatedBy: actor, updatedAt: new Date() } });
}

const slug = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 32);

// ---- providers ------------------------------------------------------------

export interface ProviderView extends Omit<ProviderConn, never> { hasKey: boolean; modelCount: number }

export async function listProviders(): Promise<ProviderView[]> {
  const [providers, keys, models] = [await readBlob<ProviderConn>(PROVIDERS_BLOB), await readKeys(), await readBlob<CustomModel>(MODELS_BLOB)];
  return providers.map((p) => ({ ...p, hasKey: !!keys[p.id], modelCount: models.filter((m) => m.providerId === p.id).length }));
}

export async function createProvider(
  masterKey: Buffer | null,
  input: { category: string; label: string; baseUrl?: string | null; codeEgress?: boolean; apiKey?: string },
  actor: string,
): Promise<ProviderConn> {
  if (!PROVIDER_CATEGORIES.includes(input.category as ProviderCategory)) throw new RegistryError(`unknown provider category ${input.category}`);
  const label = input.label.trim();
  if (!label) throw new RegistryError("the provider needs a name");
  const baseUrl = input.baseUrl?.trim() || null;
  if (input.category === "gateway" && !baseUrl) throw new RegistryError("a gateway needs an endpoint URL");
  const providers = await readBlob<ProviderConn>(PROVIDERS_BLOB);
  const p: ProviderConn = { id: randomUUID(), category: input.category as ProviderCategory, label, baseUrl, codeEgress: !!input.codeEgress, updatedBy: actor, updatedAt: new Date().toISOString() };
  providers.push(p);
  await writeSetting(PROVIDERS_BLOB, providers, actor);
  if (input.apiKey?.trim()) await putProviderKey(masterKey, p.id, input.apiKey.trim(), actor);
  return p;
}

export async function updateProvider(
  masterKey: Buffer | null,
  id: string,
  patch: { label?: string; baseUrl?: string | null; codeEgress?: boolean; apiKey?: string },
  actor: string,
): Promise<ProviderConn> {
  const providers = await readBlob<ProviderConn>(PROVIDERS_BLOB);
  const p = providers.find((x) => x.id === id);
  if (!p) throw new RegistryError("provider not found", 404);
  if (patch.label !== undefined) { const l = patch.label.trim(); if (!l) throw new RegistryError("the provider needs a name"); p.label = l; }
  if (patch.baseUrl !== undefined) p.baseUrl = patch.baseUrl?.trim() || null;
  if (patch.codeEgress !== undefined) p.codeEgress = patch.codeEgress;
  if (p.category === "gateway" && !p.baseUrl) throw new RegistryError("a gateway needs an endpoint URL");
  p.updatedBy = actor; p.updatedAt = new Date().toISOString();
  await writeSetting(PROVIDERS_BLOB, providers, actor);
  if (patch.apiKey?.trim()) await putProviderKey(masterKey, id, patch.apiKey.trim(), actor);
  return p;
}

export async function deleteProvider(id: string, actor: string): Promise<void> {
  const providers = await readBlob<ProviderConn>(PROVIDERS_BLOB);
  if (!providers.some((p) => p.id === id)) throw new RegistryError("provider not found", 404);
  const models = await readBlob<CustomModel>(MODELS_BLOB);
  if (models.some((m) => m.providerId === id)) throw new RegistryError("remove this provider's models first", 409);
  await writeSetting(PROVIDERS_BLOB, providers.filter((p) => p.id !== id), actor);
  const keys = await readKeys();
  if (keys[id]) { delete keys[id]; await writeSetting(KEYS_BLOB, keys, actor); }
}

async function putProviderKey(masterKey: Buffer | null, providerId: string, value: string, actor: string) {
  if (!masterKey) throw new RegistryError("secrets are disabled: set SECRETS_MASTER_KEY on the control plane", 422);
  const keys = await readKeys();
  keys[providerId] = { ...encrypt(masterKey, NS, providerId, value), updatedBy: actor, updatedAt: new Date().toISOString() };
  await writeSetting(KEYS_BLOB, keys, actor);
  // If this is a gateway and the environment carries no built-in gateway key, lend this one to the
  // built-in trusted-gateway models (gpt-oss-120b / qwen3-14b) live, so they are usable without a restart.
  if (!process.env.LLM_API_KEY) {
    const p = (await readBlob<ProviderConn>(PROVIDERS_BLOB)).find((x) => x.id === providerId);
    if (p?.category === "gateway") { process.env.LLM_API_KEY = value; if (p.baseUrl) process.env.LLM_URL = p.baseUrl; }
  }
}

async function getProviderKey(secretsCfg: { key: Buffer | null; oldKeys: Buffer[] }, providerId: string): Promise<string | null> {
  const keys = await readKeys();
  const s = keys[providerId];
  if (!s) return null;
  const all = [...(secretsCfg.key ? [secretsCfg.key] : []), ...secretsCfg.oldKeys];
  const km = new Map(all.map((k) => [keyIdOf(k), k]));
  const k = km.get(s.keyId);
  if (!k) return null;
  try { return decrypt(k, NS, providerId, s); } catch { return null; }
}

// ---- models ---------------------------------------------------------------

export async function listModels(): Promise<(CustomModel & { category: ProviderCategory; providerLabel: string })[]> {
  const [models, providers] = [await readBlob<CustomModel>(MODELS_BLOB), await readBlob<ProviderConn>(PROVIDERS_BLOB)];
  return models.map((m) => {
    const p = providers.find((x) => x.id === m.providerId);
    return { ...m, category: p?.category ?? "gateway", providerLabel: p?.label ?? "—" };
  });
}

export async function createModel(input: { providerId: string; modelName: string; label?: string; temperature?: number | null }, actor: string): Promise<CustomModel> {
  const providers = await readBlob<ProviderConn>(PROVIDERS_BLOB);
  if (!providers.some((p) => p.id === input.providerId)) throw new RegistryError("pick a provider", 400);
  const modelName = input.modelName.trim();
  if (!modelName) throw new RegistryError("the model needs a model name");
  const label = input.label?.trim() || modelName;
  const models = await readBlob<CustomModel>(MODELS_BLOB);
  const id = `${slug(label) || "model"}-${randomUUID().slice(0, 4)}`;
  const m: CustomModel = { id, providerId: input.providerId, modelName, label, temperature: input.temperature ?? null, updatedBy: actor, updatedAt: new Date().toISOString() };
  models.push(m);
  await writeSetting(MODELS_BLOB, models, actor);
  return m;
}

export async function deleteModel(id: string, actor: string): Promise<void> {
  const models = await readBlob<CustomModel>(MODELS_BLOB);
  if (!models.some((m) => m.id === id)) throw new RegistryError("model not found", 404);
  await writeSetting(MODELS_BLOB, models.filter((m) => m.id !== id), actor);
}

// ---- catalog + run-time resolution ---------------------------------------

/** Custom models merged into the catalog the UI shows (built-ins + these). Availability mirrors
 *  Gemini: needs paid execution, a connection key, and per-connection code egress (all roles are
 *  code-bearing). */
export async function registryCatalog(cfg: ControlPlaneConfig): Promise<ModelAvailability[]> {
  const [models, providers, keys] = [await readBlob<CustomModel>(MODELS_BLOB), await readBlob<ProviderConn>(PROVIDERS_BLOB), await readKeys()];
  return models.map((m) => {
    const p = providers.find((x) => x.id === m.providerId);
    const info: ModelInfo = { id: m.id, provider: p?.category ?? "gateway", label: m.label, note: `${p?.label ?? "—"} · ${m.modelName}`, codeAllowed: !!p?.codeEgress };
    let reason: string | null = null;
    if (!p) reason = "its provider connection was removed";
    else if (!cfg.paid.enabled) reason = "paid providers are disabled on this server (ANALYSIS_PAID_PROVIDERS)";
    else if (!keys[p.id]) reason = "the provider connection has no API key";
    else if (!p.codeEgress) reason = "this provider connection is not allowed to receive source code (enable code egress)";
    return { ...info, available: reason === null, reason };
  });
}

export interface ResolvedConnection { category: ProviderCategory; modelName: string; baseUrl: string | null; apiKey: string; codeEgress: boolean; temperature: number | null }

/** Full run-time resolution of a custom model id → its connection (decrypted key). null if the id
 *  is not a custom model; throws nothing — availability is decided by the caller. */
export async function resolveCustomModel(modelId: string, secretsCfg: { key: Buffer | null; oldKeys: Buffer[] }): Promise<ResolvedConnection | null> {
  const models = await readBlob<CustomModel>(MODELS_BLOB);
  const m = models.find((x) => x.id === modelId);
  if (!m) return null;
  const providers = await readBlob<ProviderConn>(PROVIDERS_BLOB);
  const p = providers.find((x) => x.id === m.providerId);
  if (!p) return null;
  const apiKey = await getProviderKey(secretsCfg, p.id);
  if (!apiKey) return null;
  return { category: p.category, modelName: m.modelName, baseUrl: p.baseUrl, apiKey, codeEgress: p.codeEgress, temperature: m.temperature };
}

/** True if the id belongs to the custom registry (used to branch resolution without a secret). */
export async function isCustomModel(modelId: string): Promise<boolean> {
  const models = await readBlob<CustomModel>(MODELS_BLOB);
  return models.some((m) => m.id === modelId);
}

/** Boot: when the environment has no built-in gateway key, borrow one from a configured gateway
 *  connection so the built-in trusted-gateway models stay available (the env value always wins when present). */
export async function hydrateGatewayEnv(secretsCfg: { key: Buffer | null; oldKeys: Buffer[] }): Promise<boolean> {
  if (process.env.LLM_API_KEY) return false;
  const gw = (await readBlob<ProviderConn>(PROVIDERS_BLOB)).find((p) => p.category === "gateway" && p.baseUrl);
  if (!gw) return false;
  const key = await getProviderKey(secretsCfg, gw.id);
  if (!key) return false;
  process.env.LLM_API_KEY = key;
  if (gw.baseUrl) process.env.LLM_URL = gw.baseUrl;
  return true;
}
