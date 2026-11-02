/**
 * Repository discovery (design rule) — maps each repo in the Hypothesis Base (keyed by scanner app name)
 * to its real GitLab project, enriching the row with the project id, URL, default branch, and
 * full path. This unblocks Phase 1 evidence-v2 (fetch source at the scanned commit) and Phase 2
 * (code checkout). The scanner app name stays the stable key — we only add the GitLab mapping.
 */
import { eq } from "drizzle-orm";
import { db } from "../db/index.ts";
import { repository } from "../db/schema.ts";

interface GitlabProject {
  id: number; path: string; path_with_namespace: string;
  http_url_to_repo: string; default_branch: string | null;
}

/** Explicit environment credentials only. */
function gitlabToken(): string {
  if (!process.env.GITLAB_TOKEN) throw new Error("GITLAB_TOKEN is not set");
  return process.env.GITLAB_TOKEN;
}

function gitlabUrl(): string {
  if (!process.env.GITLAB_URL) throw new Error("GITLAB_URL is not set");
  return process.env.GITLAB_URL;
}

export class GitlabClient {
  constructor(
    private baseUrl = gitlabUrl(),
    private token = gitlabToken(),
  ) {}
  async searchProjects(name: string): Promise<GitlabProject[]> {
    const url = `${this.baseUrl}/api/v4/projects?search=${encodeURIComponent(name)}&simple=true&per_page=20`;
    const res = await fetch(url, { headers: { "PRIVATE-TOKEN": this.token } });
    if (!res.ok) throw new Error(`GitLab search → HTTP ${res.status}`);
    return (await res.json()) as GitlabProject[];
  }
}

export interface DiscoverResult { matched: number; unmatched: string[]; ambiguous: string[] }

export async function discoverRepositories(): Promise<DiscoverResult> {
  const client = new GitlabClient();
  const repos = await db.select().from(repository);
  const out: DiscoverResult = { matched: 0, unmatched: [], ambiguous: [] };

  for (const r of repos) {
    const appName = r.pathWithNamespace.split("/").pop() ?? r.pathWithNamespace;
    const results = await client.searchProjects(appName);
    const exact = results.filter((p) => p.path.toLowerCase() === appName.toLowerCase());
    if (exact.length === 0) { out.unmatched.push(appName); continue; }
    if (exact.length > 1) out.ambiguous.push(appName); // take the first, flag it
    const p = exact[0]!;
    await db.update(repository).set({
      externalId: String(p.id),
      url: p.http_url_to_repo,
      defaultBranch: p.default_branch ?? undefined,
      metadata: { ...(r.metadata ?? {}), gitlabPath: p.path_with_namespace, gitlabProjectId: p.id },
      updatedAt: new Date(),
    }).where(eq(repository.id, r.id));
    out.matched++;
  }
  return out;
}
