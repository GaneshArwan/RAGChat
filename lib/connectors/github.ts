import { ConnectorDocument, ConnectorPayload, drainResponse, encodePathSegment, encodePathSegments, readResponseJsonBounded, safeFetch, sanitizeConnectorSourceName } from "./types";

const TEXT_FILE_EXTS = /\.(md|mdx|txt|ts|tsx|js|jsx|py|go|rs|java|rb|sql|yml|yaml|json|toml|sh|env\.example)$/i;

export async function fetchGitHubConnector(input: ConnectorPayload): Promise<ConnectorDocument[]> {
  const repo = input.repo?.trim();
  if (!repo || !/^[\w.-]+\/[\w.-]+$/.test(repo)) {
    throw new Error("GitHub repository must be in owner/repo format");
  }
  const [owner, repoName] = repo.split("/");
  const safeRepo = `${encodePathSegment(owner, "GitHub owner")}/${encodePathSegment(repoName, "GitHub repo")}`;
  const branch = input.branch?.trim() || "main";
  const safeBranch = encodePathSegment(branch, "GitHub branch");
  const prefix = (input.pathPrefix || "").replace(/^\/+/, "");
  const token = input.apiToken?.trim() || process.env.GITHUB_TOKEN;

  const headers: Record<string, string> = {
    Accept: "application/vnd.github+json",
    "User-Agent": "RAGChat-Enterprise/1.0",
  };
  if (token) headers.Authorization = `Bearer ${token}`;

  const treeUrl = `https://api.github.com/repos/${safeRepo}/git/trees/${safeBranch}?recursive=1`;
  const treeRes = await safeFetch(treeUrl, { headers });
  if (!treeRes.ok) {
    await drainResponse(treeRes);
    throw new Error(`GitHub tree fetch failed (${treeRes.status}). Check repo/branch or token.`);
  }
  const treeData = await readResponseJsonBounded(treeRes, 2 * 1024 * 1024);
  const candidates = (Array.isArray(treeData?.tree) ? treeData.tree : [])
    .filter((item: any) =>
      item?.type === "blob" &&
      typeof item?.path === "string" &&
      TEXT_FILE_EXTS.test(item.path) &&
      (!prefix || item.path.startsWith(prefix)) &&
      (item.size || 0) <= 200_000
    )
    .slice(0, 20);

  const docs: ConnectorDocument[] = [];
  for (const item of candidates) {
    let encodedPath: string;
    try {
      encodedPath = encodePathSegments(item.path, "GitHub file path");
    } catch {
      continue;
    }
    const fileUrl = `https://api.github.com/repos/${safeRepo}/contents/${encodedPath}?ref=${safeBranch}`;
    const fileRes = await safeFetch(fileUrl, { headers });
    if (!fileRes.ok) {
      await drainResponse(fileRes);
      continue;
    }
    const fileJson = await readResponseJsonBounded(fileRes, 2 * 1024 * 1024);
    if (typeof fileJson?.content !== "string") continue;
    const decoded = Buffer.from(fileJson.content, "base64").toString("utf-8").trim();
    if (!decoded) continue;

    docs.push({
      sourceName: sanitizeConnectorSourceName(`github_${repo}_${item.path}`),
      content: `# ${repo}/${item.path}\nBranch: ${branch}\n\n${decoded}`,
      metadata: { source: `https://github.com/${repo}/blob/${branch}/${item.path}`, section: item.path, page: 1 },
    });
  }

  if (input.includeIssues) {
    const issuesRes = await safeFetch(`https://api.github.com/repos/${safeRepo}/issues?state=open&per_page=15`, { headers });
    if (issuesRes.ok) {
      const issues = await readResponseJsonBounded(issuesRes, 2 * 1024 * 1024);
      if (Array.isArray(issues) && issues.length > 0) {
        const summary = issues
          .filter((iss: any): iss is Record<string, any> => Boolean(iss) && typeof iss === "object")
          .map((iss) => `## Issue #${iss.number ?? ""}: ${typeof iss.title === "string" ? iss.title : ""}\nState: ${typeof iss.state === "string" ? iss.state : ""}\n${typeof iss.body === "string" ? iss.body.slice(0, 1500) : ""}`)
          .join("\n\n");
        if (summary) {
          docs.push({
            sourceName: sanitizeConnectorSourceName(`github_${repo}_issues.md`),
            content: summary,
            metadata: { source: `https://github.com/${repo}/issues`, section: "Open Issues", page: 1 },
          });
        }
      }
    } else {
      await drainResponse(issuesRes);
    }
  }

  if (docs.length === 0) {
    throw new Error("No matching text/code files found in GitHub repository");
  }
  return docs;
}
