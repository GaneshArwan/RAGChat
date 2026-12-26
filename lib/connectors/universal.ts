import { clampPositiveInt, ConnectorDocument, ConnectorPayload, drainResponse, readResponseJsonBounded, readResponseTextBounded, safeFetch, sanitizeConnectorSourceName } from "./types";

const FORBIDDEN_CUSTOM_HEADERS = new Set([
  "host",
  "content-length",
  "transfer-encoding",
  "connection",
  "cookie",
]);

function validateAuthHeaderName(name?: string): string {
  const headerName = (name || "Authorization").trim();
  if (!/^[A-Za-z0-9-]{1,64}$/.test(headerName) || FORBIDDEN_CUSTOM_HEADERS.has(headerName.toLowerCase())) {
    throw new Error("Invalid custom auth header name");
  }
  return headerName;
}

function parseEndpointUrl(rawUrl: string, label: string): { parsedUrl: URL; displayUrl: string } {
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid ${label} URL`);
  }
  if (!["http:", "https:"].includes(parsedUrl.protocol)) {
    throw new Error(`${label} URL must use HTTP or HTTPS`);
  }
  if (parsedUrl.username || parsedUrl.password) {
    throw new Error(`${label} URL must not contain embedded credentials`);
  }
  return {
    parsedUrl,
    displayUrl: `${parsedUrl.origin}${parsedUrl.pathname}`,
  };
}

function stripGraphqlCommentsAndStrings(src: string): string {
  let out = "";
  let i = 0;
  while (i < src.length) {
    const ch = src[i];
    if (ch === "#") {
      while (i < src.length && src[i] !== "\r" && src[i] !== "\n") i++;
      out += " ";
      continue;
    }
    if (src.startsWith('"""', i)) {
      i += 3;
      while (i < src.length) {
        if (src.startsWith('\\"""', i)) {
          i += 4;
          continue;
        }
        if (src.startsWith('"""', i)) {
          i += 3;
          break;
        }
        i++;
      }
      out += " ";
      continue;
    }
    if (ch === '"') {
      i++;
      while (i < src.length && src[i] !== "\r" && src[i] !== "\n") {
        if (src[i] === "\\") {
          i += 2;
          continue;
        }
        if (src[i] === '"') {
          i++;
          break;
        }
        i++;
      }
      out += " ";
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

export function assertReadOnlyGraphql(query: string): string {
  const trimmed = (query || "").trim();
  if (!trimmed) throw new Error("GraphQL query is required");
  const stripped = stripGraphqlCommentsAndStrings(trimmed);
  if (/\b(mutation|subscription)\b/i.test(stripped)) {
    throw new Error("Only read-only GraphQL queries are permitted");
  }
  const head = stripped.trim();
  if (!head || !/^(?:\{|query\b|fragment\b)/i.test(head)) {
    throw new Error("Only read-only GraphQL queries are permitted");
  }
  return trimmed;
}

export async function fetchGraphqlConnector(input: ConnectorPayload): Promise<ConnectorDocument[]> {
  const endpoint = input.url?.trim() || input.baseUrl?.trim() || "";
  if (!endpoint) throw new Error("GraphQL endpoint URL is required");
  const { parsedUrl, displayUrl } = parseEndpointUrl(endpoint, "GraphQL endpoint");
  const query = assertReadOnlyGraphql(input.sqlQuery || input.query || "");

  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    Accept: "application/json",
  };
  if (input.apiToken?.trim()) {
    const headerName = validateAuthHeaderName(input.authHeaderName);
    headers[headerName] = headerName.toLowerCase() === "authorization"
      ? `Bearer ${input.apiToken.trim()}`
      : input.apiToken.trim();
  }

  const res = await safeFetch(endpoint, {
    method: "POST",
    headers,
    body: JSON.stringify({ query }),
  });
  if (!res.ok) {
    await drainResponse(res);
    throw new Error(`GraphQL endpoint failed (${res.status})`);
  }
  const data = await readResponseJsonBounded(res, 2 * 1024 * 1024);
  if (data?.errors && !data?.data) {
    throw new Error(`GraphQL returned errors: ${JSON.stringify(data.errors).slice(0, 500)}`);
  }

  return [{
    sourceName: sanitizeConnectorSourceName(`graphql_${parsedUrl.hostname}.json`),
    content: `# GraphQL Response (${displayUrl})\n\n${JSON.stringify(data?.data ?? data).slice(0, 60000)}`,
    metadata: { source: displayUrl, section: "GraphQL Query", page: 1 },
  }];
}

export async function fetchRestApiConnector(input: ConnectorPayload): Promise<ConnectorDocument[]> {
  const endpoint = input.url?.trim() || input.baseUrl?.trim() || "";
  if (!endpoint) throw new Error("REST API endpoint URL is required");
  const { parsedUrl, displayUrl } = parseEndpointUrl(endpoint, "REST API endpoint");

  const headers: Record<string, string> = { Accept: "application/json, text/plain" };
  if (input.apiToken?.trim()) {
    const headerName = validateAuthHeaderName(input.authHeaderName);
    headers[headerName] = headerName.toLowerCase() === "authorization"
      ? `Bearer ${input.apiToken.trim()}`
      : input.apiToken.trim();
  }

  const res = await safeFetch(endpoint, { method: "GET", headers });
  if (!res.ok) {
    await drainResponse(res);
    throw new Error(`REST API failed (${res.status})`);
  }
  const raw = await readResponseTextBounded(res, 2 * 1024 * 1024);
  let formatted = raw;
  try {
    const parsed = JSON.parse(raw);
    formatted = Array.isArray(parsed)
      ? parsed.slice(0, clampPositiveInt(input.maxRows, 200, 500)).map((item, i) => `Record ${i + 1}: ${JSON.stringify(item)}`).join("\n")
      : JSON.stringify(parsed);
  } catch {
    // Plain text response
  }

  if (!formatted.trim()) throw new Error("REST API returned empty response");
  return [{
    sourceName: sanitizeConnectorSourceName(`rest_${parsedUrl.hostname}_${parsedUrl.pathname}.txt`),
    content: `# REST API (${displayUrl})\n\n${formatted.slice(0, 60000)}`,
    metadata: { source: displayUrl, section: parsedUrl.pathname || "REST API", page: 1 },
  }];
}
