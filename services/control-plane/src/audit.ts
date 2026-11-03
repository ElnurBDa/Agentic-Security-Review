/** Append-only audit trail of consequential control-plane actions (who changed what, when). */
import { desc } from "drizzle-orm";
import { db, schema } from "@agentic-security-review/ingestion/db";

export async function audit(actor: string, action: string, targetType: string, targetId: string | null, detail: Record<string, unknown> = {}) {
  await db.insert(schema.auditEvent).values({ actor, action, targetType, targetId, detail });
}

export function listAudit(limit = 100) {
  return db.select().from(schema.auditEvent).orderBy(desc(schema.auditEvent.createdAt)).limit(Math.min(limit, 500));
}
