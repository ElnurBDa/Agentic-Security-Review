/** The web app reads enums from @agentic-security-review/domain at runtime; they must equal the Postgres enums. */
import { expect, test } from "bun:test";
import * as D from "@agentic-security-review/domain";
import { decidedBy, findingClass, jobStatus, normalizedSeverity, verdictOutcome, verdictResolution } from "../src/db/schema.ts";

test("domain vocabulary matches the database enums", () => {
  expect([...normalizedSeverity.enumValues]).toEqual([...D.SEVERITIES]);
  expect([...findingClass.enumValues]).toEqual([...D.FINDING_CLASSES]);
  expect([...jobStatus.enumValues]).toEqual([...D.JOB_STATUSES]);
  expect([...verdictResolution.enumValues]).toEqual([...D.RESOLUTIONS]);
  expect([...verdictOutcome.enumValues].sort()).toEqual([...D.OUTCOMES].sort());
  expect(decidedBy.enumValues).toContain("human");
});

test("listRepositories counts each repository's findings (regression: unqualified correlated column)", async () => {
  const { db, schema } = await import("../src/db/index.ts");
  const { listRepositories } = await import("../src/db/queries.ts");
  const [repo] = await db.insert(schema.repository).values({ pathWithNamespace: `count-test/${Date.now()}` }).returning();
  for (let i = 0; i < 3; i++) {
    await db.insert(schema.finding).values({ repositoryId: repo!.id, fingerprint: `fp-${i}-${repo!.id}`, findingClass: "sast", title: "t", normalizedSeverity: "low" });
  }
  const row = (await listRepositories([repo!.id]))[0]!;
  expect(row.findings).toBe(3);
});
