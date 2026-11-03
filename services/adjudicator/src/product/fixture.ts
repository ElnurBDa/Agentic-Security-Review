/**
 * DEMO FIXTURE — a small, clearly labelled, synthetic repository for demonstrating and testing the
 * analyst workflow without live scanner data, GitLab or a model. Never a live analysis:
 *   · the repository is `fixtures/demo-orders-service` with metadata.fixture = true (the UI and the
 *     hand-off mark every finding from it as FIXTURE DATA);
 *   · scans carry sourceRef "fixture:…"; its source is served only by `fixtureSourceClient`;
 *   · the optional AI assessment is produced by the offline MOCK provider and recorded as such.
 *
 * Scenarios (one per evidence case the workspace must show honestly):
 *   F1 SQL injection   — scan pinned to the scanned commit; source available at that commit.
 *   F2 path traversal  — scan did NOT record a commit; code is read at the branch tip, which has
 *                        changed since the scan (snippet mismatch).
 *   F3 hardcoded key   — same unpinned scan; the file no longer exists at the branch tip (missing).
 *   F4 weak hash       — suppressed in the source tool, reason unknown (scanner state — not a decision,
 *                        not a false positive, not accepted risk).
 */
import { persistParsedScan } from "../../../ingestion/src/pipeline/upsert.ts";
import type { CanonicalObservation, ParsedScan } from "../../../ingestion/src/adapters/types.ts";
import { patchRepositoryMetadata, findingsOfRepository } from "@agentic-security-review/ingestion/queries";
import type { FileResult, SourceClient } from "../provenance.ts";
import { sha256 } from "../provenance.ts";
import { demoSourceClient, isDemoProject } from "./demo-dataset.ts";

export const FIXTURE_REPO = "fixtures/demo-orders-service";
export const FIXTURE_PROJECT_ID = "fixture:demo-orders-service";
/** The commit the fixture "CI" scan recorded, and the later branch tip. */
export const FIXTURE_SCANNED_COMMIT = "5ca1ab1e00000000000000000000000000000f17";
export const FIXTURE_HEAD_COMMIT = "c0ffee0000000000000000000000000000000f17";
const SCANNED = FIXTURE_SCANNED_COMMIT, HEAD = FIXTURE_HEAD_COMMIT;

const ORDER_CONTROLLER = `package demo.orders;

import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/orders")
public class OrderController {
    private final OrderRepository repo;

    public OrderController(OrderRepository repo) {
        this.repo = repo;
    }

    @GetMapping
    public java.util.List<Order> search(@RequestParam("customer") String customer) {
        // FIXTURE: user input flows straight into the repository query
        return repo.findByCustomer(customer);
    }
}
`;

const ORDER_REPOSITORY = `package demo.orders;

import java.sql.*;
import java.util.*;

public class OrderRepository {
    private final Connection conn;

    public OrderRepository(Connection conn) {
        this.conn = conn;
    }

    public List<Order> findByCustomer(String customer) {
        List<Order> out = new ArrayList<>();
        try (Statement st = conn.createStatement()) {
            String sql = "SELECT id, total FROM orders WHERE customer = '" + customer + "'";
            ResultSet rs = st.executeQuery(sql);
            while (rs.next()) out.add(new Order(rs.getLong("id"), rs.getBigDecimal("total")));
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
        return out;
    }
}
`;

const FILE_CONTROLLER_HEAD = `package demo.orders;

import java.nio.file.*;
import org.springframework.web.bind.annotation.*;

@RestController
public class FileController {
    private static final Path BASE = Paths.get("/srv/invoices").toAbsolutePath().normalize();

    @GetMapping("/invoices/{name}")
    public byte[] invoice(@PathVariable String name) throws Exception {
        Path p = BASE.resolve(name).normalize();
        if (!p.startsWith(BASE)) throw new SecurityException("outside invoice directory");
        return Files.readAllBytes(p);
    }
}
`;

const PASSWORD_UTIL = `package demo.orders;

import java.security.MessageDigest;

public class PasswordUtil {
    public static byte[] hash(String password) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        return md.digest(password.getBytes("UTF-8"));
    }
}
`;

/** Files per commit. At HEAD FileController was hardened and ApiKeys.java deleted. */
const TREES: Record<string, Record<string, string>> = {
  [SCANNED]: {
    "src/main/java/demo/orders/OrderController.java": ORDER_CONTROLLER,
    "src/main/java/demo/orders/OrderRepository.java": ORDER_REPOSITORY,
    "src/main/java/demo/orders/PasswordUtil.java": PASSWORD_UTIL,
  },
  [HEAD]: {
    "src/main/java/demo/orders/OrderController.java": ORDER_CONTROLLER,
    "src/main/java/demo/orders/OrderRepository.java": ORDER_REPOSITORY,
    "src/main/java/demo/orders/FileController.java": FILE_CONTROLLER_HEAD,
    "src/main/java/demo/orders/PasswordUtil.java": PASSWORD_UTIL,
  },
};

/** Serves the fixture tree only, for the fixture project id only. The scan-time commit is
 *  deliberately not discoverable by date (commitAt → null) so an unpinned scan resolves to the tip. */
export function fixtureSourceClient(): SourceClient {
  const demo = demoSourceClient();
  return {
    async file(projectId, path, ref): Promise<FileResult> {
      if (isDemoProject(projectId)) return demo.file(projectId, path, ref);
      if (projectId !== FIXTURE_PROJECT_ID) return { status: "missing" };
      const content = TREES[ref]?.[path];
      return content === undefined ? { status: "missing" } : { status: "ok", content, commitId: ref, blobId: sha256(content).slice(0, 40), contentSha256: sha256(content) };
    },
    async commitAt() { return null; },
    async branchHead(projectId) { return isDemoProject(projectId) ? demo.branchHead(projectId, "main") : projectId === FIXTURE_PROJECT_ID ? HEAD : null; },
  };
}

const C = "src/main/java/demo/orders/";
const obs = (o: Partial<CanonicalObservation> & Pick<CanonicalObservation, "title" | "toolFindingId">): CanonicalObservation => ({
  findingClass: "sast", normalizedSeverity: "high", fingerprintHints: { toolInstanceId: o.toolFindingId }, raw: { fixture: true, ruleId: o.toolRuleId }, ...o,
});

export function fixtureScans(): ParsedScan[] {
  const repository = { source: "gitlab" as const, pathWithNamespace: FIXTURE_REPO, defaultBranch: "main" };
  return [
    {
      repository,
      scan: { toolKey: "semgrep", toolVersion: "fixture", scanType: "sast", ingestionSource: "file", sourceRef: "fixture:ci-semgrep.sarif", commitSha: SCANNED, branch: "main", scannedAt: new Date("2026-10-20T09:00:00Z") },
      observations: [
        obs({
          title: "SQL Injection", category: "SQL Injection", cwe: "CWE-89", normalizedSeverity: "high",
          toolRuleId: "java.lang.security.audit.formatted-sql-string", toolFindingId: "fixture-f1", severityRaw: "ERROR",
          message: "Detected a formatted string in a SQL statement. This could lead to SQL injection if variables in the SQL statement are not properly sanitized.",
          findingLocation: { file: `${C}OrderRepository.java`, line: 17, sink: "Statement.executeQuery" },
          location: { file: `${C}OrderRepository.java`, line: 17, snippet: "ResultSet rs = st.executeQuery(sql);" },
          codeFlows: [[
            { role: "source", file: `${C}OrderController.java`, line: 15, snippet: "public java.util.List<Order> search(@RequestParam(\"customer\") String customer) {" },
            { role: "passthrough", file: `${C}OrderRepository.java`, line: 16, snippet: "String sql = \"SELECT id, total FROM orders WHERE customer = '\" + customer + \"'\";" },
            { role: "sink", file: `${C}OrderRepository.java`, line: 17, snippet: "ResultSet rs = st.executeQuery(sql);" },
          ]],
        }),
        obs({
          title: "Weak hash algorithm (MD5) for passwords", category: "Weak Cryptographic Hash", cwe: "CWE-328", normalizedSeverity: "medium",
          toolRuleId: "java.lang.security.audit.crypto.use-of-md5", toolFindingId: "fixture-f4", severityRaw: "WARNING",
          message: "Detected MD5 hash algorithm which is considered insecure.",
          findingLocation: { file: `${C}PasswordUtil.java`, line: 7 },
          location: { file: `${C}PasswordUtil.java`, line: 7, snippet: "MessageDigest md = MessageDigest.getInstance(\"MD5\");" },
          sourceState: { suppressed: true }, // suppressed in the source tool, no reason given — scanner state, not a verdict
        }),
      ],
    },
    {
      repository,
      scan: { toolKey: "codeql", toolVersion: "fixture", scanType: "sast", ingestionSource: "file", sourceRef: "fixture:nightly-codeql.sarif", branch: "main", scannedAt: new Date("2026-10-18T02:00:00Z") },
      observations: [
        obs({
          title: "Uncontrolled data used in path expression", category: "Path Traversal", cwe: "CWE-22", normalizedSeverity: "high",
          toolRuleId: "java/path-injection", toolFindingId: "fixture-f2", severityRaw: "error",
          message: "This path depends on a user-provided value.",
          findingLocation: { file: `${C}FileController.java`, line: 12 },
          location: { file: `${C}FileController.java`, line: 12, snippet: "return Files.readAllBytes(BASE.resolve(name));" },
          codeFlows: [[
            { role: "source", file: `${C}FileController.java`, line: 11, snippet: "public byte[] invoice(@PathVariable String name) throws Exception {" },
            { role: "sink", file: `${C}FileController.java`, line: 12, snippet: "return Files.readAllBytes(BASE.resolve(name));" },
          ]],
        }),
        obs({
          title: "Hard-coded credential", category: "Hardcoded Credentials", cwe: "CWE-798", normalizedSeverity: "critical",
          toolRuleId: "java/hardcoded-credential-api-call", toolFindingId: "fixture-f3", severityRaw: "error",
          message: "Hard-coded value flows to a sensitive API call. <script>alert('scanner text is untrusted')</script>",
          findingLocation: { file: `${C}ApiKeys.java`, line: 4 },
          location: { file: `${C}ApiKeys.java`, line: 4, snippet: "static final String PAYMENT_KEY = \"sk_fixture_0000\";" },
        }),
      ],
    },
  ];
}

/** Ingest the fixture (idempotent) and flag the repository as fixture data. Returns finding ids by scenario. */
export async function seedFixture(): Promise<Record<"sqli" | "pathTraversal" | "hardcodedKey" | "weakHash", string>> {
  for (const s of fixtureScans()) await persistParsedScan(s);
  await patchRepositoryMetadata(FIXTURE_REPO, { fixture: true, gitlabProjectId: FIXTURE_PROJECT_ID, note: "synthetic demo fixture — not a live scan" });
  const rows = await findingsOfRepository(FIXTURE_REPO);
  const by = (cwe: string) => rows.find((r) => r.cwe === cwe)!.id;
  return { sqli: by("CWE-89"), pathTraversal: by("CWE-22"), hardcodedKey: by("CWE-798"), weakHash: by("CWE-328") };
}
