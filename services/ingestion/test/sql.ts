// Test support: drizzle operators for suites in other packages (the adjudicator does not depend on
// drizzle-orm directly; module resolution from this file finds ingestion's copy).
export { and, eq, sql } from "drizzle-orm";
