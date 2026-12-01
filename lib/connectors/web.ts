import crypto from "node:crypto";
import { ConnectorDocument, ConnectorPayload, decodeXmlEntities, drainResponse, htmlToText, readResponseTextBounded, safeFetch, sanitizeConnectorSourceName } from "./types";

function extractLinksFromSitemap(xml: string, maxPages: number): string[] {
  const urls: string[] = [];
  const matches = xml.matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/gi);
  for (const m of matches) {
    if (urls.length >= maxPages) break;
    urls.push(decodeXmlEntities(m[1].trim()));
  }
  return urls;
}

function extractLinksFromHtml(html: string, baseUrl: string, maxPages: number): string[] {
  const base = new URL(baseUrl);
  const links = new Set<string>();
  const matches = html.matchAll(/href=["']([^"'#]+)["']/gi);
  for (const m of matches) {
    if (links.size >= maxPages) break;
    try {
      const resolved = new URL(decodeXmlEntities(m[1]), base);
      if (resolved.origin === base.origin && !/\.(png|jpg|jpeg|gif|svg|css|js|ico|pdf|zip)$/i.test(resolved.pathname)) {
        links.add(resolved.toString());
      }
    } catch {
      // Ignore malformed href
    }
  }
  return Array.from(links);
}

export async function fetchWebConnector(input: ConnectorPayload): Promise<ConnectorDocument[]> {
  if (!input.url) throw new Error("Web URL is required");
  const maxPages = Math.min(25, input.maxPages || 5);
  let startUrl: string;
  try {
    startUrl = new URL(input.url.trim()).toString();
  } catch {
    throw new Error("Invalid Web URL");
  }

  const initialRes = await safeFetch(startUrl, {
    headers: { "User-Agent": "RAGChat-Enterprise-Crawler/1.0" },
  });
  if (!initialRes.ok) {
    await drainResponse(initialRes);
    throw new Error(`Failed to fetch URL (${initialRes.status})`);
  }

  const contentType = initialRes.headers.get("content-type") || "";
  const body = await readResponseTextBounded(initialRes, 2 * 1024 * 1024);

  const targets: string[] =
    contentType.includes("xml") || startUrl.endsWith(".xml")
      ? extractLinksFromSitemap(body, maxPages)
      : [startUrl, ...extractLinksFromHtml(body, startUrl, Math.max(0, maxPages - 1))];

  const uniqueTargets = Array.from(new Set(targets)).slice(0, maxPages);
  const docs: ConnectorDocument[] = [];

  for (const target of uniqueTargets) {
    try {
      let html: string;
      if (target === startUrl && !contentType.includes("xml")) {
        html = body;
      } else {
        const res = await safeFetch(target, { headers: { "User-Agent": "RAGChat-Enterprise-Crawler/1.0" } });
        if (!res.ok) {
          await drainResponse(res);
          continue;
        }
        html = await readResponseTextBounded(res, 2 * 1024 * 1024);
      }
      const titleMatch = html.match(/<title[^>]*>([^<]+)<\/title>/i);
      const title = titleMatch ? titleMatch[1].trim() : target;
      const text = htmlToText(html);
      if (text.length < 40) continue;

      const parsedTarget = new URL(target);
      const querySuffix = parsedTarget.search
        ? `_${crypto.createHash("sha256").update(parsedTarget.search, "utf8").digest("hex").slice(0, 8)}`
        : "";
      docs.push({
        sourceName: sanitizeConnectorSourceName(`${parsedTarget.hostname}_${parsedTarget.pathname}${querySuffix}.txt`),
        content: `# ${title}\nURL: ${target}\n\n${text.slice(0, 50000)}`,
        metadata: { source: target, section: title.slice(0, 80), page: 1 },
      });
    } catch {
      // Skip unreachable sub-pages without failing whole crawl
    }
  }

  if (docs.length === 0) {
    throw new Error("No extractable text content found at URL");
  }
  return docs;
}
