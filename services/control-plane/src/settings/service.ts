/**
 * Global switches stored in app_setting. Defaults are the SAFE value: the live write-back kill
 * switch starts ENGAGED, so nothing is written to a scanner until an admin releases it (design rule).
 */
import { eq } from "drizzle-orm";
import { db, schema } from "@agentic-security-review/ingestion/db";

export interface AppSettings {
  /** Engaged = no live write to any source of record, whatever the policy says. */
  killSwitch: boolean;
  /** Default model for runs when a playbook rule names none. */
  defaultModel: string;
  /** Benchmark gate for promoting a composed strategy to production (design rule). */
  promotion: { minFpAgreePct: number; maxFalseAlarmPct: number; minScored: number; sampleSize: number };
}

export const DEFAULT_SETTINGS: AppSettings = {
  killSwitch: true,
  defaultModel: "gpt-oss-120b",
  promotion: { minFpAgreePct: 90, maxFalseAlarmPct: 5, minScored: 20, sampleSize: 60 },
};

export async function getSettings(): Promise<AppSettings> {
  const rows = await db.select().from(schema.appSetting);
  const m = new Map(rows.map((r) => [r.key, r.value]));
  return {
    killSwitch: typeof m.get("killSwitch") === "boolean" ? (m.get("killSwitch") as boolean) : DEFAULT_SETTINGS.killSwitch,
    defaultModel: typeof m.get("defaultModel") === "string" ? (m.get("defaultModel") as string) : DEFAULT_SETTINGS.defaultModel,
    promotion: { ...DEFAULT_SETTINGS.promotion, ...((m.get("promotion") as Partial<AppSettings["promotion"]>) ?? {}) },
  };
}

export async function setSetting<K extends keyof AppSettings>(key: K, value: AppSettings[K], actor: string) {
  await db.insert(schema.appSetting).values({ key, value: value as unknown, updatedBy: actor })
    .onConflictDoUpdate({ target: schema.appSetting.key, set: { value: value as unknown, updatedBy: actor, updatedAt: new Date() } });
}

export async function getSettingRow(key: keyof AppSettings) {
  const [r] = await db.select().from(schema.appSetting).where(eq(schema.appSetting.key, key)).limit(1);
  return r ?? null;
}
