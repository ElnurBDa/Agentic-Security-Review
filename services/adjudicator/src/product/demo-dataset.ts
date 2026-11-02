/**
 * DEMO DATASET — a deterministic, clearly-labelled synthetic Hypothesis Base for the control plane:
 * six repositories (Java, TypeScript, Python, C#, Go + nginx, IaC) seen by seven scanners, with
 * dataflow traces, CVEs, imported analyst labels and source suppressions. Never a live analysis:
 *   · every repository is `demo/<slug>` with metadata { fixture: true, demo: true } — the UI and
 *     hand-offs mark it as fixture data, and the evaluation database refuses it;
 *   · scans are pinned to a synthetic commit whose files are served ONLY by `demoSourceClient`
 *     (the sink line is exactly the scanner snippet), so offline-mock runs produce grounded,
 *     varied verdicts instead of an all-inconclusive demo.
 * Same seed → same data (a small PRNG; no Math.random).
 */
import type { CanonicalObservation, FindingClass, ParsedScan } from "../../../ingestion/src/adapters/types.ts";
import type { FileResult, SourceClient } from "../provenance.ts";
import { sha256 } from "../provenance.ts";

export const DEMO_GROUP = "demo";
export const DEMO_COMMIT = "de30da7a0000000000000000000000000000c0de";
export const demoProjectId = (slug: string) => `fixture:${DEMO_GROUP}/${slug}`;

type Sev = "critical" | "high" | "medium" | "low" | "info";
type Lang = "java" | "ts" | "python" | "csharp" | "go" | "nginx" | "hcl" | "yaml" | "docker" | "props";

interface Template {
  title: string; category: string; cwe: string; severity: Sev; cls?: FindingClass;
  sink: string; source?: string; via?: string; rule: string; message: string;
}

/** Category templates per language. `source`/`via` make a dataflow trace (source → via → sink). */
const T: Record<string, Template[]> = {
  java: [
    { title: "SQL Injection", category: "SQL Injection", cwe: "CWE-89", severity: "high", rule: "java.sql-injection", message: "User input concatenated into a SQL statement.", source: "public Account find(@RequestParam(\"iban\") String iban) {", via: "String q = \"SELECT * FROM accounts WHERE iban = '\" + iban + \"'\";", sink: "ResultSet rs = stmt.executeQuery(q);" },
    { title: "Path Manipulation", category: "Path Manipulation", cwe: "CWE-22", severity: "high", rule: "java.path-traversal", message: "Attacker-controlled file name reaches a file system API.", source: "public byte[] statement(@PathVariable String fileName) throws IOException {", sink: "return Files.readAllBytes(Paths.get(baseDir, fileName));" },
    { title: "Command Injection", category: "Command Injection", cwe: "CWE-78", severity: "critical", rule: "java.command-injection", message: "Request data reaches Runtime.exec.", source: "String format = request.getParameter(\"format\");", sink: "Process p = Runtime.getRuntime().exec(\"convert report.pdf report.\" + format);" },
    { title: "Insecure Deserialization", category: "Dynamic Code Evaluation: Unsafe Deserialization", cwe: "CWE-502", severity: "critical", rule: "java.deserialization", message: "ObjectInputStream.readObject on request body.", source: "public void importBatch(HttpServletRequest request) throws Exception {", sink: "Object batch = new ObjectInputStream(request.getInputStream()).readObject();" },
    { title: "XML External Entity Injection", category: "XML External Entity Injection", cwe: "CWE-611", severity: "high", rule: "java.xxe", message: "DocumentBuilderFactory without disallow-doctype-decl.", sink: "DocumentBuilder db = DocumentBuilderFactory.newInstance().newDocumentBuilder();" },
    { title: "Server-Side Request Forgery", category: "Server-Side Request Forgery", cwe: "CWE-918", severity: "high", rule: "java.ssrf", message: "Callback URL from the request is fetched server-side.", source: "String callback = request.getParameter(\"callback\");", sink: "InputStream in = new URL(callback).openStream();" },
    { title: "Open Redirect", category: "Open Redirect", cwe: "CWE-601", severity: "medium", rule: "java.open-redirect", message: "Redirect target from the request.", source: "String next = request.getParameter(\"next\");", sink: "response.sendRedirect(next);" },
    { title: "Weak Cryptographic Hash", category: "Weak Cryptographic Hash", cwe: "CWE-328", severity: "medium", rule: "java.weak-hash-md5", message: "MD5 used for hashing.", sink: "MessageDigest md = MessageDigest.getInstance(\"MD5\");" },
    { title: "Privacy Violation", category: "Privacy Violation", cwe: "CWE-359", severity: "medium", rule: "java.privacy-log", message: "Card number written to a log.", source: "Card card = cardService.load(id);", sink: "log.debug(\"Card number: \" + card.getPan());" },
    { title: "Cookie Security: Cookie not Sent Over SSL", category: "Cookie Security: Cookie not Sent Over SSL", cwe: "CWE-614", severity: "low", rule: "java.cookie-insecure", message: "Cookie created without setSecure(true).", sink: "Cookie c = new Cookie(\"session\", token);" },
    { title: "Log Forging", category: "Log Forging", cwe: "CWE-117", severity: "low", rule: "java.log-forging", message: "Unvalidated user input written to a log.", source: "String username = request.getParameter(\"user\");", sink: "log.info(\"Login failed for user \" + username);" },
    { title: "Password in Comment", category: "Password Management: Password in Comment", cwe: "CWE-615", severity: "info", rule: "java.password-comment", message: "A comment appears to contain a password.", sink: "// TODO remove before release: admin password is Welcome1" },
    { title: "Spring Security Misconfiguration: Disabled CSRF Protection", category: "Spring Security Misconfiguration: Disabled CSRF Protection", cwe: "CWE-352", severity: "medium", rule: "java.spring-csrf-disabled", message: "CSRF protection disabled.", sink: "http.csrf().disable();" },
  ],
  ts: [
    { title: "Cross-Site Scripting: DOM", category: "Cross-Site Scripting: DOM", cwe: "CWE-79", severity: "high", rule: "js/xss-through-dom", message: "URL parameter written to innerHTML.", source: "const q = new URLSearchParams(location.search).get(\"q\") ?? \"\";", sink: "results.innerHTML = `<h2>Results for ${q}</h2>`;" },
    { title: "NoSQL Injection", category: "NoSQL Injection", cwe: "CWE-943", severity: "high", rule: "js/sql-injection", message: "Query built from request data.", source: "export async function byName(req: Request, res: Response) {", via: "const filter = { $where: `this.name == '${req.query.name}'` };", sink: "const users = await db.collection(\"users\").find(filter).toArray();" },
    { title: "Prototype Pollution", category: "Prototype Pollution", cwe: "CWE-1321", severity: "medium", rule: "js/prototype-pollution", message: "Deep merge of user-controlled JSON.", source: "const patch = JSON.parse(req.body.patch);", sink: "deepMerge(settings, patch);" },
    { title: "Insecure Randomness", category: "Insecure Randomness", cwe: "CWE-338", severity: "low", rule: "js/insecure-randomness", message: "Math.random used to create a token.", sink: "const resetToken = Math.random().toString(36).slice(2);" },
    { title: "Missing Content-Security-Policy header", category: "HTML5: Missing Content Security Policy header", cwe: "CWE-693", severity: "low", rule: "js/missing-csp-header", message: "helmet CSP disabled.", sink: "app.use(helmet({ contentSecurityPolicy: false }));" },
    { title: "Hardcoded JWT secret", category: "Hardcoded Secret", cwe: "CWE-798", severity: "high", rule: "js/hardcoded-credentials", message: "JWT signing key is a string literal.", sink: "const JWT_SECRET = \"dev-secret-change-me\";" },
    { title: "Regular expression denial of service", category: "Denial of Service: Regular Expression", cwe: "CWE-1333", severity: "medium", rule: "js/redos", message: "Nested quantifier in a RegExp on user input.", source: "const email = String(req.body.email);", sink: "const ok = /^([a-zA-Z0-9]+\\.?)+@example\\.test$/.test(email);" },
    { title: "Server-Side Request Forgery", category: "Server-Side Request Forgery", cwe: "CWE-918", severity: "high", rule: "js/request-forgery", message: "fetch() of a user-supplied URL.", source: "const target = String(req.query.avatarUrl);", sink: "const img = await fetch(target);" },
    { title: "Debug Mode Enabled", category: "Debug Mode Enabled", cwe: "CWE-489", severity: "low", rule: "js/debug-enabled", message: "Verbose error stack returned to clients.", sink: "app.use(errorHandler({ debug: true }));" },
  ],
  python: [
    { title: "SQL Injection", category: "SQL Injection", cwe: "CWE-89", severity: "high", rule: "python.sqli-fstring", message: "f-string interpolated into cursor.execute.", source: "vin = request.args.get(\"vin\", \"\")", sink: "cur.execute(f\"SELECT * FROM vehicles WHERE vin = '{vin}'\")" },
    { title: "Command Injection", category: "Command Injection", cwe: "CWE-78", severity: "critical", rule: "python.subprocess-shell", message: "subprocess with shell=True on request data.", source: "host = request.json[\"host\"]", sink: "subprocess.run(f\"ping -c 1 {host}\", shell=True, check=False)" },
    { title: "Insecure YAML deserialization", category: "Dynamic Code Evaluation: Unsafe YAML Deserialization", cwe: "CWE-502", severity: "high", rule: "python.yaml-load", message: "yaml.load without SafeLoader.", source: "def upload_profile():", sink: "profile = yaml.load(request.data, Loader=yaml.Loader)" },
    { title: "Server-Side Request Forgery", category: "Server-Side Request Forgery", cwe: "CWE-918", severity: "high", rule: "python.ssrf-requests", message: "requests.get on a user-supplied URL.", source: "url = request.args[\"webhook\"]", sink: "resp = requests.get(url, timeout=5)" },
    { title: "Insecure SSL: Server Identity Verification Disabled", category: "Insecure SSL: Server Identity Verification Disabled", cwe: "CWE-295", severity: "medium", rule: "python.requests-verify-false", message: "TLS verification disabled.", sink: "requests.post(INGEST_URL, json=batch, verify=False, timeout=10)" },
    { title: "Weak Cryptographic Hash", category: "Weak Cryptographic Hash", cwe: "CWE-328", severity: "low", rule: "python.sha1", message: "SHA-1 used.", sink: "suffix = hashlib.sha1(name.encode()).hexdigest()[:8]" },
    { title: "Flask debug mode", category: "Debug Mode Enabled", cwe: "CWE-489", severity: "low", rule: "python.flask-debug", message: "app.run(debug=True).", sink: "app.run(host=\"0.0.0.0\", port=8080, debug=True)" },
    { title: "Path Manipulation", category: "Path Manipulation", cwe: "CWE-22", severity: "high", rule: "python.path-traversal", message: "send_file with a user-provided name.", source: "name = request.args[\"name\"]", sink: "return send_file(os.path.join(EXPORT_DIR, name))" },
  ],
  csharp: [
    { title: "SQL Injection", category: "SQL Injection", cwe: "CWE-89", severity: "high", rule: "cs.sqli", message: "SqlCommand built by string concatenation.", source: "public IActionResult Get(string id)", sink: "var cmd = new SqlCommand(\"SELECT * FROM Employees WHERE Id = \" + id, conn);" },
    { title: "Path Manipulation", category: "Path Manipulation", cwe: "CWE-22", severity: "high", rule: "cs.path-traversal", message: "Path.Combine with request data.", source: "public IActionResult Download([FromQuery] string name)", sink: "return File(System.IO.File.ReadAllBytes(Path.Combine(_root, name)), \"application/pdf\");" },
    { title: "ASP.NET Middleware Out of Order", category: "ASP.NET Middleware Out of Order", cwe: "CWE-16", severity: "info", rule: "cs.middleware-order", message: "UseHttpsRedirection is not the first middleware.", sink: "app.UseHttpsRedirection();" },
    { title: "Cross-Site Scripting: Reflected", category: "Cross-Site Scripting: Reflected", cwe: "CWE-79", severity: "high", rule: "cs.xss-reflected", message: "Request data written to an HTML response.", source: "public IActionResult Hello(string name)", sink: "return Content(\"<p>Hello \" + name + \"</p>\", \"text/html\");" },
    { title: "Weak Encryption", category: "Weak Encryption", cwe: "CWE-327", severity: "medium", rule: "cs.weak-cipher", message: "DES cipher used.", sink: "using var des = DES.Create();" },
    { title: "Mass Assignment: Insecure Binder Configuration", category: "Mass Assignment: Insecure Binder Configuration", cwe: "CWE-915", severity: "medium", rule: "cs.overposting", message: "Entity bound directly from the request.", source: "public async Task<IActionResult> Update(Employee model)", sink: "_db.Employees.Update(model);" },
    { title: "Cookie Security: HTTPOnly not Set", category: "Cookie Security: HTTPOnly not Set", cwe: "CWE-1004", severity: "low", rule: "cs.cookie-httponly", message: "Cookie without HttpOnly.", sink: "Response.Cookies.Append(\"prefs\", value, new CookieOptions { HttpOnly = false });" },
  ],
  go: [
    { title: "Command Injection", category: "Command Injection", cwe: "CWE-78", severity: "critical", rule: "go/command-injection", message: "exec.Command with a shell and request data.", source: "target := r.URL.Query().Get(\"target\")", sink: "out, err := exec.Command(\"sh\", \"-c\", \"traceroute \"+target).Output()" },
    { title: "Server-Side Request Forgery", category: "Server-Side Request Forgery", cwe: "CWE-918", severity: "high", rule: "go/request-forgery", message: "http.Get of a query parameter.", source: "upstream := r.URL.Query().Get(\"upstream\")", sink: "resp, err := http.Get(upstream)" },
    { title: "Insecure TLS configuration", category: "Insecure SSL: Server Identity Verification Disabled", cwe: "CWE-295", severity: "medium", rule: "go/disabled-certificate-check", message: "InsecureSkipVerify: true.", sink: "tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}" },
    { title: "Weak random number generator", category: "Insecure Randomness", cwe: "CWE-338", severity: "low", rule: "go/weak-rand", message: "math/rand used for a nonce.", sink: "nonce := rand.Int63()" },
  ],
  nginx: [
    { title: "H2C request smuggling", category: "H2C Request Smuggling", cwe: "CWE-444", severity: "medium", rule: "nginx.h2c-smuggling", message: "Upgrade header forwarded to the backend.", sink: "proxy_set_header Upgrade $http_upgrade;" },
    { title: "Host header passthrough", category: "Request Host Header Passthrough", cwe: "CWE-20", severity: "low", rule: "nginx.request-host", message: "$host forwarded upstream.", sink: "proxy_set_header Host $host;" },
    { title: "Missing X-Frame-Options header", category: "Missing X-Frame-Options header", cwe: "CWE-1021", severity: "low", rule: "nginx.missing-xfo", message: "No X-Frame-Options / frame-ancestors.", sink: "add_header Cache-Control \"no-store\";" },
  ],
  hcl: [
    { title: "Security group allows ingress from 0.0.0.0/0", category: "IaC: Unrestricted Ingress", cwe: "CWE-284", severity: "high", cls: "iac", rule: "AVD-AWS-0107", message: "Ingress open to the internet.", sink: "cidr_blocks = [\"0.0.0.0/0\"]" },
    { title: "S3 bucket without encryption", category: "IaC: Unencrypted Storage", cwe: "CWE-311", severity: "medium", cls: "iac", rule: "AVD-AWS-0088", message: "Bucket has no server-side encryption.", sink: "resource \"aws_s3_bucket\" \"telemetry_archive\" {" },
  ],
  yaml: [
    { title: "Privileged container", category: "IaC: Privileged Container", cwe: "CWE-250", severity: "high", cls: "iac", rule: "KSV017", message: "securityContext.privileged is true.", sink: "privileged: true" },
    { title: "Missing resource limits", category: "IaC: Missing Resource Limits", cwe: "CWE-770", severity: "low", cls: "iac", rule: "KSV011", message: "No CPU/memory limits.", sink: "resources: {}" },
  ],
  docker: [
    { title: "Container runs as root", category: "IaC: Container Runs as Root", cwe: "CWE-250", severity: "medium", cls: "iac", rule: "DS002", message: "No USER instruction.", sink: "FROM python:3.12-slim" },
  ],
  props: [
    { title: "Hardcoded Secret: AWS access key", category: "Hardcoded Secret: AWS Access Key", cwe: "CWE-798", severity: "high", cls: "secret", rule: "aws-access-token", message: "AWS access key id committed.", sink: "aws_access_key_id = AKIADEMO0000EXAMPLE1" },
    { title: "Hardcoded Secret: generic API key", category: "Hardcoded Secret: Generic API Key", cwe: "CWE-798", severity: "medium", cls: "secret", rule: "generic-api-key", message: "High-entropy API key assigned.", sink: "PAYMENT_API_KEY=\"demo_sk_live_4f7a1c9e0b2d\"" },
    { title: "Hardcoded Secret: private key", category: "Hardcoded Secret: Private Key", cwe: "CWE-321", severity: "high", cls: "secret", rule: "private-key", message: "PEM private key header.", sink: "-----BEGIN RSA PRIVATE KEY-----" },
  ],
};

interface Dep { purl: string; name: string; version: string; ecosystem: string; cve: string; cvss: number; vector: string; summary: string; cwe: string }
const DEPS: Record<string, Dep[]> = {
  maven: [
    { purl: "pkg:maven/org.springframework/spring-beans@5.3.17", name: "spring-beans", version: "5.3.17", ecosystem: "maven", cve: "CVE-2022-22965", cvss: 9.8, vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", summary: "Spring4Shell: RCE via data binding on JDK 9+.", cwe: "CWE-94" },
    { purl: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", name: "log4j-core", version: "2.14.1", ecosystem: "maven", cve: "CVE-2021-44228", cvss: 10, vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", summary: "Log4Shell: JNDI lookup RCE.", cwe: "CWE-502" },
    { purl: "pkg:maven/org.apache.commons/commons-text@1.9", name: "commons-text", version: "1.9", ecosystem: "maven", cve: "CVE-2022-42889", cvss: 9.8, vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", summary: "Text4Shell: string interpolation RCE.", cwe: "CWE-94" },
    { purl: "pkg:maven/io.netty/netty-codec-http2@4.1.94.Final", name: "netty-codec-http2", version: "4.1.94.Final", ecosystem: "maven", cve: "CVE-2023-44487", cvss: 7.5, vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", summary: "HTTP/2 rapid reset DoS.", cwe: "CWE-400" },
  ],
  npm: [
    { purl: "pkg:npm/qs@6.5.2", name: "qs", version: "6.5.2", ecosystem: "npm", cve: "CVE-2022-24999", cvss: 7.5, vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", summary: "Prototype pollution in qs.", cwe: "CWE-1321" },
    { purl: "pkg:npm/lodash@4.17.20", name: "lodash", version: "4.17.20", ecosystem: "npm", cve: "CVE-2021-23337", cvss: 7.2, vector: "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", summary: "Command injection via template.", cwe: "CWE-94" },
    { purl: "pkg:npm/semver@7.3.7", name: "semver", version: "7.3.7", ecosystem: "npm", cve: "CVE-2022-25883", cvss: 7.5, vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", summary: "ReDoS in semver range parsing.", cwe: "CWE-1333" },
    { purl: "pkg:npm/express@4.18.2", name: "express", version: "4.18.2", ecosystem: "npm", cve: "CVE-2024-29041", cvss: 6.1, vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", summary: "Open redirect in malformed URLs.", cwe: "CWE-601" },
  ],
  pypi: [
    { purl: "pkg:pypi/requests@2.28.1", name: "requests", version: "2.28.1", ecosystem: "pypi", cve: "CVE-2023-32681", cvss: 6.1, vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:N/A:N", summary: "Proxy-Authorization header leak.", cwe: "CWE-200" },
    { purl: "pkg:pypi/flask@2.2.2", name: "flask", version: "2.2.2", ecosystem: "pypi", cve: "CVE-2023-30861", cvss: 7.5, vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", summary: "Session cookie cached by proxies.", cwe: "CWE-539" },
  ],
  nuget: [
    { purl: "pkg:nuget/Newtonsoft.Json@12.0.3", name: "Newtonsoft.Json", version: "12.0.3", ecosystem: "nuget", cve: "CVE-2024-21907", cvss: 7.5, vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", summary: "Stack overflow on deeply nested JSON.", cwe: "CWE-755" },
    { purl: "pkg:nuget/System.Security.Cryptography.Pkcs@7.0.2", name: "System.Security.Cryptography.Pkcs", version: "7.0.2", ecosystem: "nuget", cve: "CVE-2023-29331", cvss: 7.5, vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", summary: "DoS in certificate parsing.", cwe: "CWE-400" },
  ],
  golang: [
    { purl: "pkg:golang/golang.org/x/net@0.15.0", name: "golang.org/x/net", version: "0.15.0", ecosystem: "golang", cve: "CVE-2023-39325", cvss: 7.5, vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", summary: "HTTP/2 rapid reset.", cwe: "CWE-770" },
  ],
};

interface RepoSpec {
  slug: string; title: string; langs: { lang: Lang; dir: string; ext: string; weight: number }[];
  sast: string[]; sca?: { tool: string; eco: string }; secrets?: boolean; iac?: boolean; count: number;
}

export const DEMO_REPOS: RepoSpec[] = [
  { slug: "payments-api", title: "Payments API (Java / Spring)", langs: [{ lang: "java", dir: "src/main/java/az/demo/payments", ext: "java", weight: 1 }], sast: ["fortify-fpr", "semgrep"], sca: { tool: "sonatype-iq", eco: "maven" }, secrets: true, count: 150 },
  { slug: "customer-portal", title: "Customer portal (TypeScript)", langs: [{ lang: "ts", dir: "apps/portal/src", ext: "ts", weight: 1 }], sast: ["codeql", "semgrep"], sca: { tool: "sonatype-iq", eco: "npm" }, secrets: true, count: 120 },
  { slug: "fleet-telemetry", title: "Fleet telemetry (Python)", langs: [{ lang: "python", dir: "telemetry", ext: "py", weight: 1 }], sast: ["semgrep", "codeql"], sca: { tool: "trivy", eco: "pypi" }, iac: true, count: 110 },
  { slug: "hr-onboarding", title: "HR onboarding (C# / .NET)", langs: [{ lang: "csharp", dir: "src/Onboarding.Web", ext: "cs", weight: 1 }], sast: ["fortify-fpr"], sca: { tool: "sonatype-iq", eco: "nuget" }, count: 110 },
  { slug: "edge-gateway", title: "Edge gateway (Go + nginx)", langs: [{ lang: "go", dir: "internal/proxy", ext: "go", weight: 3 }, { lang: "nginx", dir: "deploy/nginx", ext: "conf", weight: 1 }], sast: ["semgrep", "codeql"], sca: { tool: "trivy", eco: "golang" }, count: 80 },
  { slug: "platform-infra", title: "Platform infrastructure (Terraform / K8s)", langs: [{ lang: "hcl", dir: "terraform/modules", ext: "tf", weight: 2 }, { lang: "yaml", dir: "k8s/base", ext: "yaml", weight: 2 }, { lang: "docker", dir: "images", ext: "Dockerfile", weight: 1 }], sast: ["trivy"], secrets: true, count: 70 },
];

// ─── deterministic randomness ──────────────────────────────────────────────────
function prng(seed: string) {
  let h = 2166136261;
  for (let i = 0; i < seed.length; i++) h = Math.imul(h ^ seed.charCodeAt(i), 16777619);
  return () => { h = Math.imul(h ^ (h >>> 15), 2246822507); h = Math.imul(h ^ (h >>> 13), 3266489909); h ^= h >>> 16; return (h >>> 0) / 4294967296; };
}
const pick = <T>(r: () => number, xs: readonly T[]): T => xs[Math.floor(r() * xs.length)]!;

// ─── synthetic source files ────────────────────────────────────────────────────
const FILLER: Record<Lang, string[]> = {
  java: ["        validator.requireNonNull(context);", "        metrics.increment(\"requests\");", "        var started = System.nanoTime();", "        if (cache.isWarm()) { return cache.get(key); }", "        // business rules owned by the payments team", "        audit.record(Action.READ, principal);"],
  ts: ["  const started = performance.now();", "  logger.debug({ route: req.path }, \"handling request\");", "  if (!session) return res.status(401).end();", "  // portal feature flag: new-search", "  metrics.histogram(\"latency\").observe(performance.now() - started);"],
  python: ["    started = time.monotonic()", "    log.debug(\"handling %s\", request.path)", "    if not current_user.is_authenticated:", "        abort(401)", "    # telemetry batch size is bounded upstream"],
  csharp: ["        var started = Stopwatch.StartNew();", "        _logger.LogDebug(\"Handling {Path}\", Request.Path);", "        if (!User.Identity?.IsAuthenticated ?? true) return Unauthorized();", "        // onboarding workflow v2"],
  go: ["\tstart := time.Now()", "\tlog.Printf(\"proxy %s\", r.URL.Path)", "\tif r.Method != http.MethodGet {", "\t\thttp.Error(w, \"method not allowed\", http.StatusMethodNotAllowed)", "\t\treturn", "\t}"],
  nginx: ["    proxy_read_timeout 60s;", "    proxy_http_version 1.1;", "    client_max_body_size 10m;", "    # upstream pool managed by consul-template"],
  hcl: ["  tags = local.common_tags", "  lifecycle {", "    prevent_destroy = true", "  }", "  # managed by platform team"],
  yaml: ["        imagePullPolicy: IfNotPresent", "        ports:", "          - containerPort: 8080", "        env:", "          - name: LOG_LEVEL", "            value: info"],
  docker: ["RUN pip install --no-cache-dir -r requirements.txt", "COPY . /app", "WORKDIR /app", "EXPOSE 8080"],
  props: ["LOG_LEVEL=info", "FEATURE_NEW_CHECKOUT=true", "# local overrides", "HTTP_TIMEOUT_MS=5000"],
};
const HEADER: Record<Lang, (name: string) => string[]> = {
  java: (n) => ["package example.demo;", "", "import java.io.*;", "import java.sql.*;", "import org.springframework.web.bind.annotation.*;", "", `public class ${n} {`],
  ts: (n) => [`import type { Request, Response } from "express";`, `import { db, logger, metrics } from "../platform";`, "", `// ${n}`],
  python: (n) => ["import hashlib, os, subprocess, time", "import requests, yaml", "from flask import request, send_file, abort", "", `# ${n}`],
  csharp: (n) => ["using System.Data.SqlClient;", "using Microsoft.AspNetCore.Mvc;", "", "namespace Onboarding.Web;", "", `public class ${n} : Controller`, "{"],
  go: () => ["package proxy", "", "import (", "\t\"crypto/tls\"", "\t\"net/http\"", "\t\"os/exec\"", ")", ""],
  nginx: () => ["server {", "  listen 443 ssl http2;", "  location / {"],
  hcl: () => ["terraform {", "  required_version = \">= 1.6\"", "}", ""],
  yaml: () => ["apiVersion: apps/v1", "kind: Deployment", "spec:", "  template:", "    spec:", "      containers:"],
  docker: () => ["# syntax=docker/dockerfile:1"],
  props: () => ["# environment"],
};

interface FileSpec { content: string }
interface Spec {
  repo: RepoSpec; lang: Lang; file: string; tmpl: Template; sinkLine: number; sourceLine?: number; viaLine?: number;
  tools: string[]; severity: Sev; humanFp: boolean; suppressed: boolean; idx: number; scannedAt: Date;
}

function buildFile(s: Spec): FileSpec {
  const r = prng(`${s.repo.slug}:${s.file}`);
  const name = s.file.split("/").pop()!.replace(/\.[^.]+$/, "").replace(/[^A-Za-z0-9]/g, "") || "Module";
  const lines = [...HEADER[s.lang](name)];
  const total = s.sinkLine + 6 + Math.floor(r() * 10);
  while (lines.length < total) lines.push(pick(r, FILLER[s.lang]));
  if (s.sourceLine) lines[s.sourceLine - 1] = (s.lang === "java" || s.lang === "csharp" ? "    " : "") + s.tmpl.source;
  if (s.viaLine && s.tmpl.via) lines[s.viaLine - 1] = (s.lang === "java" ? "        " : "  ") + s.tmpl.via;
  lines[s.sinkLine - 1] = (s.lang === "java" || s.lang === "csharp" ? "        " : s.lang === "go" ? "\t" : s.lang === "ts" || s.lang === "python" ? "    " : "") + s.tmpl.sink;
  if (s.lang === "java" || s.lang === "csharp") lines.push("    }", "}");
  if (s.lang === "nginx") lines.push("  }", "}");
  return { content: lines.join("\n") + "\n" };
}

let SPECS: Spec[] | null = null;
let FILES: Map<string, Map<string, string>> | null = null;

function langPick(r: () => number, langs: RepoSpec["langs"]) {
  const total = langs.reduce((a, l) => a + l.weight, 0);
  let x = r() * total;
  for (const l of langs) { x -= l.weight; if (x <= 0) return l; }
  return langs[0]!;
}

/** All demo finding specs (deterministic). */
function specs(): Spec[] {
  if (SPECS) return SPECS;
  const out: Spec[] = [];
  const now = Date.UTC(2026, 9, 27, 6, 0, 0);
  for (const repo of DEMO_REPOS) {
    const r = prng(`demo:${repo.slug}`);
    for (let i = 0; i < repo.count; i++) {
      const l = langPick(r, repo.langs);
      const tmpl = pick(r, T[l.lang]!);
      const area = pick(r, ["accounts", "billing", "auth", "reports", "admin", "search", "webhooks", "export", "profile", "jobs"]);
      const base = l.ext === "Dockerfile" ? `${l.dir}/${area}/Dockerfile` : `${l.dir}/${area}/${area}${(i % 7) + 1}_${i}.${l.ext}`;
      const file = l.lang === "java" || l.lang === "csharp" ? base.replace(/\/([a-z]+)(\d+)_(\d+)\./, (_m, a, n, k) => `/${a[0].toUpperCase()}${a.slice(1)}${["Controller", "Service", "Repository", "Handler"][Number(n) % 4]}${k}.`) : base;
      const sinkLine = 18 + Math.floor(r() * 40);
      const sourceLine = tmpl.source ? Math.max(9, sinkLine - 3 - Math.floor(r() * 6)) : undefined;
      const viaLine = tmpl.via && sourceLine ? sourceLine + 1 : undefined;
      const jitter = r();
      const order: Sev[] = ["critical", "high", "medium", "low", "info"];
      const si = order.indexOf(tmpl.severity);
      const severity = jitter < 0.12 && si < 4 ? order[si + 1]! : jitter > 0.94 && si > 0 ? order[si - 1]! : tmpl.severity;
      const cls = tmpl.cls ?? "sast";
      const tools = cls === "iac" ? ["trivy"]
        : r() < 0.18 && repo.sast.length > 1 ? [...repo.sast] // seen by two scanners → one deduplicated hypothesis
        : [pick(r, repo.sast)];
      const fortify = tools.includes("fortify-fpr");
      const trivial = /comment|cookie|missing .* header|hardcoded|debug|middleware|randomness|log forging/i.test(tmpl.category);
      out.push({
        repo, lang: l.lang, file, tmpl, sinkLine, sourceLine, viaLine, tools, severity, idx: out.length,
        humanFp: fortify && r() < (trivial ? 0.7 : 0.25),
        suppressed: fortify && r() < 0.05,
        scannedAt: new Date(now - Math.floor(r() * 28) * 86400_000 - Math.floor(r() * 20) * 3600_000),
      });
    }
    if (repo.secrets) {
      for (let i = 0; i < 6; i++) {
        const tmpl = pick(r, T.props!);
        const file = pick(r, [".env.example", "config/application-local.properties", "test/fixtures/keys.env", "scripts/deploy.env", "docs/setup.md"]);
        const sinkLine = 3 + Math.floor(r() * 12);
        out.push({ repo, lang: "props", file: `${file.replace(/(\.[a-z]+)$/, `-${i}$1`)}`, tmpl, sinkLine, tools: ["gitleaks"], severity: tmpl.severity, idx: out.length, humanFp: false, suppressed: false, scannedAt: new Date(now - Math.floor(r() * 20) * 86400_000) });
      }
    }
  }
  SPECS = out;
  return out;
}

function files(): Map<string, Map<string, string>> {
  if (FILES) return FILES;
  const m = new Map<string, Map<string, string>>();
  for (const s of specs()) {
    const pid = demoProjectId(s.repo.slug);
    if (!m.has(pid)) m.set(pid, new Map());
    m.get(pid)!.set(s.file, buildFile(s).content);
  }
  // a manifest per SCA repo so dependency evidence has something real to read
  for (const repo of DEMO_REPOS) if (repo.sca) {
    const deps = DEPS[repo.sca.eco] ?? [];
    const manifest = repo.sca.eco === "npm" ? ["package.json", JSON.stringify({ name: repo.slug, dependencies: Object.fromEntries(deps.map((d) => [d.name, d.version])) }, null, 2)]
      : repo.sca.eco === "pypi" ? ["requirements.txt", deps.map((d) => `${d.name}==${d.version}`).join("\n")]
      : repo.sca.eco === "golang" ? ["go.mod", `module demo/${repo.slug}\n\ngo 1.22\n\nrequire (\n${deps.map((d) => `\t${d.name} v${d.version}`).join("\n")}\n)`]
      : repo.sca.eco === "nuget" ? ["src/Onboarding.Web/Onboarding.Web.csproj", `<Project Sdk="Microsoft.NET.Sdk.Web">\n  <ItemGroup>\n${deps.map((d) => `    <PackageReference Include="${d.name}" Version="${d.version}" />`).join("\n")}\n  </ItemGroup>\n</Project>`]
      : ["pom.xml", `<project>\n  <dependencies>\n${deps.map((d) => { const [g, a] = d.purl.replace("pkg:maven/", "").split("@")[0]!.split("/"); return `    <dependency><groupId>${g}</groupId><artifactId>${a}</artifactId><version>${d.version}</version></dependency>`; }).join("\n")}\n  </dependencies>\n</project>`];
    m.get(demoProjectId(repo.slug))?.set(manifest[0]!, manifest[1]! + "\n");
  }
  FILES = m;
  return m;
}

/** Serves the demo trees at DEMO_COMMIT (and as branch tip) — demo project ids only. */
export function demoSourceClient(): SourceClient {
  return {
    async file(projectId, path, ref): Promise<FileResult> {
      if (ref !== DEMO_COMMIT) return { status: "missing" };
      const content = files().get(projectId)?.get(path);
      return content === undefined ? { status: "missing" } : { status: "ok", content, commitId: ref, blobId: sha256(content).slice(0, 40), contentSha256: sha256(content) };
    },
    async commitAt() { return null; },
    async branchHead(projectId) { return files().has(projectId) ? DEMO_COMMIT : null; },
  };
}
export const isDemoProject = (projectId: string | undefined | null) => !!projectId && projectId.startsWith(`fixture:${DEMO_GROUP}/`);

// ─── parsed scans ──────────────────────────────────────────────────────────────
const TOOL_CLASS: Record<string, FindingClass> = { "fortify-fpr": "sast", semgrep: "sast", codeql: "sast", trivy: "iac", gitleaks: "secret", "sonatype-iq": "sca" };
const RAW_SEVERITY: Record<string, (s: Sev) => string> = {
  "fortify-fpr": (s) => ({ critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Low" })[s],
  semgrep: (s) => (s === "critical" || s === "high" ? "ERROR" : s === "medium" ? "WARNING" : "INFO"),
  codeql: (s) => (s === "critical" || s === "high" ? "error" : s === "medium" ? "warning" : "note"),
  trivy: (s) => s.toUpperCase(), gitleaks: () => "high", "sonatype-iq": (s) => s,
};

function observationFor(s: Spec, toolKey: string): CanonicalObservation {
  const loc = { file: s.file, line: s.sinkLine, snippet: s.tmpl.sink };
  const trace = s.sourceLine && s.tmpl.source ? [[
    { role: "source" as const, file: s.file, line: s.sourceLine, snippet: s.tmpl.source },
    ...(s.viaLine && s.tmpl.via ? [{ role: "passthrough" as const, file: s.file, line: s.viaLine, snippet: s.tmpl.via }] : []),
    { role: "sink" as const, file: s.file, line: s.sinkLine, snippet: s.tmpl.sink },
  ]] : undefined;
  const id = `demo-${s.repo.slug}-${s.idx}`;
  const ruleId = toolKey === "fortify-fpr" ? `${s.tmpl.category}` : toolKey === "codeql" ? s.tmpl.rule.replace(/^[a-z]+\./, "js/") : s.tmpl.rule;
  return {
    findingClass: s.tmpl.cls ?? "sast", title: s.tmpl.title, category: s.tmpl.category, cwe: s.tmpl.cwe,
    normalizedSeverity: s.severity, severityRaw: RAW_SEVERITY[toolKey]?.(s.severity) ?? s.severity, confidenceRaw: toolKey === "fortify-fpr" ? 4 : undefined,
    toolRuleId: ruleId, toolFindingId: `${id}-${toolKey}`, message: s.tmpl.message,
    findingLocation: { file: s.file, line: s.sinkLine, sink: s.tmpl.sink.slice(0, 80) },
    location: loc, codeFlows: trace,
    humanVerdict: s.humanFp && toolKey === "fortify-fpr" ? { outcome: "refuted_fp", reasoning: "Analysis = Not an Issue (imported from Fortify SSC audit)" } : undefined,
    sourceState: s.suppressed && toolKey === "fortify-fpr" ? { suppressed: true } : undefined,
    // fortify: tool-native instance id; others merge across tools on cwe/category + path + sink
    fingerprintHints: toolKey === "fortify-fpr" ? { toolInstanceId: `FDEMO${s.idx.toString(16).padStart(8, "0")}` } : { sink: s.tmpl.sink.slice(0, 80) },
    raw: { demo: true, tool: toolKey, rule: ruleId, file: s.file, line: s.sinkLine },
  };
}

function scaObservations(repo: RepoSpec): CanonicalObservation[] {
  if (!repo.sca) return [];
  const manifest = { npm: "package.json", pypi: "requirements.txt", golang: "go.mod", nuget: "src/Onboarding.Web/Onboarding.Web.csproj", maven: "pom.xml" }[repo.sca.eco] ?? "manifest";
  return (DEPS[repo.sca.eco] ?? []).map((d) => {
    const sev: Sev = d.cvss >= 9 ? "critical" : d.cvss >= 7 ? "high" : d.cvss >= 4 ? "medium" : "low";
    return {
      findingClass: "sca", title: `${d.cve} in ${d.name} ${d.version}`, category: "Vulnerable dependency", cwe: d.cwe,
      normalizedSeverity: sev, severityRaw: String(d.cvss), toolRuleId: d.cve, toolFindingId: `demo-${repo.slug}-${d.cve}`,
      message: d.summary,
      findingLocation: { purl: d.purl, packageName: d.name, version: d.version, ecosystem: d.ecosystem, file: manifest },
      location: { purl: d.purl, packageName: d.name, version: d.version, file: manifest },
      vulnerability: { externalId: d.cve, cvssScore: d.cvss, cvssVector: d.vector, summary: d.summary, cwe: [d.cwe] },
      fingerprintHints: { purl: d.purl, packageName: d.name, vulnerabilityId: d.cve },
      raw: { demo: true, purl: d.purl, cve: d.cve, dependency: { direct: !d.name.includes("netty") } },
    };
  });
}

/** One ParsedScan per (repository, tool) — everything pinned to DEMO_COMMIT. */
export function demoScans(): ParsedScan[] {
  const out: ParsedScan[] = [];
  for (const repo of DEMO_REPOS) {
    const repository = { source: "gitlab" as const, pathWithNamespace: `${DEMO_GROUP}/${repo.slug}`, defaultBranch: "main", url: `https://gitlab.example/demo/${repo.slug}` };
    const mine = specs().filter((s) => s.repo === repo);
    const toolKeys = [...new Set(mine.flatMap((s) => s.tools))];
    for (const toolKey of toolKeys) {
      const obs = mine.filter((s) => s.tools.includes(toolKey)).map((s) => observationFor(s, toolKey));
      const dates = mine.filter((s) => s.tools.includes(toolKey)).map((s) => +s.scannedAt);
      out.push({
        repository,
        scan: {
          toolKey, adapterKey: toolKey === "fortify-fpr" ? "fortify-fpr" : "sarif", toolVersion: "demo", scanType: TOOL_CLASS[toolKey] ?? "sast",
          ingestionSource: "file", sourceRef: `fixture:demo/${repo.slug}/${toolKey}`, commitSha: DEMO_COMMIT, branch: "main",
          scannedAt: new Date(Math.max(...dates)), stats: { demo: true, findings: obs.length },
        },
        observations: obs,
      });
    }
    const sca = scaObservations(repo);
    if (sca.length && repo.sca) out.push({
      repository,
      scan: { toolKey: repo.sca.tool, adapterKey: repo.sca.tool === "trivy" ? "sarif" : "sonatype-iq", toolVersion: "demo", scanType: "sca", ingestionSource: "file", sourceRef: `fixture:demo/${repo.slug}/${repo.sca.tool}-sca`, commitSha: DEMO_COMMIT, branch: "main", scannedAt: new Date(Date.UTC(2026, 9, 26, 4)), stats: { demo: true } },
      observations: sca,
    });
  }
  return out;
}

export const demoRepositoryPaths = () => DEMO_REPOS.map((r) => `${DEMO_GROUP}/${r.slug}`);
