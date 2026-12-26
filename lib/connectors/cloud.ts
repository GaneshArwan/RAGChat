import crypto from "crypto";
import { canUseServerEnvCreds } from "../config";
import { ConnectorDocument, ConnectorPayload, decodeXmlEntities, drainResponse, encodePathSegment, encodePathSegments, normalizeCleanBaseUrl, parseCsv, readResponseJsonBounded, readResponseTextBounded, safeFetch, sanitizeConnectorSourceName } from "./types";

const TEXT_EXTENSIONS = /\.(txt|md|mdx|csv|json|ts|tsx|js|jsx|py|sql|yml|yaml|xml|log)$/i;

function hmac(key: crypto.BinaryLike, data: string): Buffer {
  return crypto.createHmac("sha256", key).update(data, "utf8").digest();
}

function sha256Hex(data: string): string {
  return crypto.createHash("sha256").update(data, "utf8").digest("hex");
}

export function awsUriEncode(str: string): string {
  return encodeURIComponent(str).replace(/[!'()*]/g, (c) =>
    `%${c.charCodeAt(0).toString(16).toUpperCase()}`
  );
}

function canonicalizeAwsPath(pathname: string): string {
  return pathname
    .split("/")
    .map((seg) => {
      let decoded = seg;
      try {
        decoded = decodeURIComponent(seg);
      } catch {
        // Preserve raw segment if not valid percent encoding
      }
      return awsUriEncode(decoded);
    })
    .join("/");
}

export function buildAwsCanonicalRequest(
  method: string,
  urlStr: string,
  amzDate: string,
  payloadHash: string
): { canonicalRequest: string; canonicalQuery: string; canonicalUri: string; signedHeaders: string } {
  const parsed = new URL(urlStr);
  const canonicalHeaders = `host:${parsed.host}\nx-amz-content-sha256:${payloadHash}\nx-amz-date:${amzDate}\n`;
  const signedHeaders = "host;x-amz-content-sha256;x-amz-date";
  const canonicalUri = canonicalizeAwsPath(parsed.pathname);
  const canonicalQuery = Array.from(parsed.searchParams.entries())
    .map(([k, v]) => [awsUriEncode(k), awsUriEncode(v)] as const)
    .sort(([ka, va], [kb, vb]) => (ka < kb ? -1 : ka > kb ? 1 : va < vb ? -1 : va > vb ? 1 : 0))
    .map(([k, v]) => `${k}=${v}`)
    .join("&");

  const canonicalRequest = [
    method,
    canonicalUri,
    canonicalQuery,
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join("\n");

  return { canonicalRequest, canonicalQuery, canonicalUri, signedHeaders };
}

function buildAwsHeaders(
  method: string,
  urlStr: string,
  region: string,
  accessKeyId: string,
  secretAccessKey: string
): Record<string, string> {
  const now = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, "");
  const dateStamp = amzDate.slice(0, 8);
  const payloadHash = sha256Hex("");

  const { canonicalRequest, signedHeaders } = buildAwsCanonicalRequest(method, urlStr, amzDate, payloadHash);

  const credentialScope = `${dateStamp}/${region}/s3/aws4_request`;
  const stringToSign = [
    "AWS4-HMAC-SHA256",
    amzDate,
    credentialScope,
    sha256Hex(canonicalRequest),
  ].join("\n");

  const kDate = hmac(`AWS4${secretAccessKey}`, dateStamp);
  const kRegion = hmac(kDate, region);
  const kService = hmac(kRegion, "s3");
  const kSigning = hmac(kService, "aws4_request");
  const signature = crypto.createHmac("sha256", kSigning).update(stringToSign, "utf8").digest("hex");

  return {
    "x-amz-date": amzDate,
    "x-amz-content-sha256": payloadHash,
    Authorization: `AWS4-HMAC-SHA256 Credential=${accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`,
  };
}

export async function fetchS3Connector(input: ConnectorPayload): Promise<ConnectorDocument[]> {
  const bucket = input.bucket?.trim();
  const region = input.region?.trim() || process.env.AWS_REGION || "us-east-1";
  if (bucket && (!/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(bucket) || bucket.includes("..") || /^\d+\.\d+\.\d+\.\d+$/.test(bucket))) {
    throw new Error("Invalid S3 bucket name");
  }
  const rawEndpoint = input.endpoint?.trim() || process.env.S3_ENDPOINT?.trim() || "";
  const hasCustomEndpoint = Boolean(rawEndpoint);
  if (hasCustomEndpoint ? !/^[a-z0-9-]{1,32}$/.test(region) : !/^[a-z]{2}(?:-[a-z]+)+-\d+$/.test(region)) {
    throw new Error("Invalid AWS region format");
  }
  const allowEnvAws = canUseServerEnvCreds(input.endpoint, process.env.S3_ENDPOINT);
  const accessKeyId = input.accessKeyId?.trim() || (allowEnvAws ? process.env.AWS_ACCESS_KEY_ID || "" : "");
  const secretAccessKey = input.secretAccessKey?.trim() || (allowEnvAws ? process.env.AWS_SECRET_ACCESS_KEY || "" : "");
  const cleanEndpoint = rawEndpoint
    ? normalizeCleanBaseUrl(rawEndpoint, "S3 Endpoint URL")
    : "";
  let endpointBase = cleanEndpoint || `https://${bucket}.s3.${region}.amazonaws.com`;
  if (cleanEndpoint && bucket) {
    const parsedEndpoint = new URL(endpointBase);
    const cleanPath = parsedEndpoint.pathname.replace(/\/+$/, "");
    if (!cleanPath.endsWith(`/${bucket}`)) {
      endpointBase = `${endpointBase}/${encodePathSegment(bucket, "S3 bucket")}`;
    }
  }

  if (!bucket || !accessKeyId || !secretAccessKey) {
    throw new Error("S3 bucket, Access Key ID, and Secret Access Key are required");
  }

  const listParams: Array<[string, string]> = [
    ["list-type", "2"],
    ["max-keys", "25"],
  ];
  if (input.prefix?.trim()) listParams.push(["prefix", input.prefix.trim()]);
  const listQuery = listParams
    .map(([k, v]) => `${awsUriEncode(k)}=${awsUriEncode(v)}`)
    .join("&");
  const listUrl = `${endpointBase}/?${listQuery}`;

  const listRes = await safeFetch(listUrl, {
    headers: buildAwsHeaders("GET", listUrl, region, accessKeyId, secretAccessKey),
  });
  if (!listRes.ok) {
    await drainResponse(listRes);
    throw new Error(`S3 ListObjectsV2 failed (${listRes.status})`);
  }

  const xml = await readResponseTextBounded(listRes, 2 * 1024 * 1024);
  const keys = Array.from(xml.matchAll(/<Key>([^<]+)<\/Key>/g))
    .map(m => decodeXmlEntities(m[1]))
    .filter(k => TEXT_EXTENSIONS.test(k))
    .slice(0, 20);

  const docs: ConnectorDocument[] = [];
  for (const key of keys) {
    let encodedPath: string;
    try {
      encodedPath = encodePathSegments(key, "S3 object key").replace(/[!'()*]/g, (c) =>
        `%${c.charCodeAt(0).toString(16).toUpperCase()}`
      );
    } catch {
      continue;
    }
    const objUrl = `${endpointBase}/${encodedPath}`;
    const objRes = await safeFetch(objUrl, {
      headers: buildAwsHeaders("GET", objUrl, region, accessKeyId, secretAccessKey),
    });
    if (!objRes.ok) {
      await drainResponse(objRes);
      continue;
    }
    const raw = await readResponseTextBounded(objRes, 2 * 1024 * 1024);
    const content = key.toLowerCase().endsWith(".csv") ? parseCsv(raw) : raw;
    if (!content.trim()) continue;

    docs.push({
      sourceName: sanitizeConnectorSourceName(`s3_${bucket}_${key}`),
      content: `# s3://${bucket}/${key}\n\n${content.slice(0, 60000)}`,
      metadata: { source: `s3://${bucket}/${key}`, section: key, page: 1 },
    });
  }

  if (docs.length === 0) throw new Error("No readable text objects found in S3 bucket");
  return docs;
}

export async function fetchGoogleDriveConnector(input: ConnectorPayload): Promise<ConnectorDocument[]> {
  const token = input.apiToken?.trim() || process.env.GOOGLE_DRIVE_ACCESS_TOKEN || "";
  if (!token) throw new Error("Google Drive OAuth Access Token is required");

  const headers = { Authorization: `Bearer ${token}` };
  const queryParts = ["trashed = false"];
  const folderId = input.folderId?.trim();
  if (folderId) {
    if (!/^[a-zA-Z0-9_-]{1,128}$/.test(folderId)) {
      throw new Error("Invalid Google Drive folder ID");
    }
    queryParts.push(`'${folderId}' in parents`);
  }
  const q = encodeURIComponent(queryParts.join(" and "));
  const listRes = await safeFetch(
    `https://www.googleapis.com/drive/v3/files?q=${q}&pageSize=20&fields=files(id,name,mimeType)`,
    { headers }
  );
  if (!listRes.ok) {
    await drainResponse(listRes);
    throw new Error(`Google Drive API failed (${listRes.status})`);
  }

  const data = await readResponseJsonBounded(listRes, 2 * 1024 * 1024);
  const files = Array.isArray(data?.files) ? data.files : [];
  const docs: ConnectorDocument[] = [];

  for (const f of files) {
    if (!f || typeof f !== "object") continue;
    let encodedId: string;
    try {
      encodedId = encodePathSegment(String(f?.id || ""), "Google Drive file ID");
    } catch {
      continue;
    }
    let text = "";
    const mimeType = typeof f.mimeType === "string" ? f.mimeType : "";
    if (mimeType === "application/vnd.google-apps.document") {
      const expRes = await safeFetch(
        `https://www.googleapis.com/drive/v3/files/${encodedId}/export?mimeType=text/plain`,
        { headers }
      );
      if (expRes.ok) text = await readResponseTextBounded(expRes, 2 * 1024 * 1024);
      else await drainResponse(expRes);
    } else if (mimeType.startsWith("text/") || mimeType === "application/json") {
      const dlRes = await safeFetch(
        `https://www.googleapis.com/drive/v3/files/${encodedId}?alt=media`,
        { headers }
      );
      if (dlRes.ok) text = await readResponseTextBounded(dlRes, 2 * 1024 * 1024);
      else await drainResponse(dlRes);
    }

    if (!text.trim()) continue;
    docs.push({
      sourceName: sanitizeConnectorSourceName(`gdrive_${f.name}`),
      content: `# ${f.name}\n\n${text.slice(0, 60000)}`,
      metadata: { source: `gdrive://${f.id}`, section: f.name, page: 1 },
    });
  }

  if (docs.length === 0) throw new Error("No supported text/Google Docs files found in Drive");
  return docs;
}

export async function fetchSharePointConnector(input: ConnectorPayload): Promise<ConnectorDocument[]> {
  const token = input.apiToken?.trim() || process.env.MS_GRAPH_ACCESS_TOKEN || "";
  if (!token) throw new Error("Microsoft Graph Access Token is required");

  const headers = { Authorization: `Bearer ${token}` };
  let listEndpoint = "https://graph.microsoft.com/v1.0/me/drive/root/children?$top=25";
  if (input.siteId?.trim()) {
    listEndpoint = `https://graph.microsoft.com/v1.0/sites/${encodePathSegment(input.siteId, "SharePoint site ID")}/drive/root/children?$top=25`;
  } else if (input.driveId?.trim()) {
    listEndpoint = `https://graph.microsoft.com/v1.0/drives/${encodePathSegment(input.driveId, "SharePoint drive ID")}/root/children?$top=25`;
  }

  const res = await safeFetch(listEndpoint, { headers });
  if (!res.ok) {
    await drainResponse(res);
    throw new Error(`Microsoft Graph API failed (${res.status})`);
  }

  const data = await readResponseJsonBounded(res, 2 * 1024 * 1024);
  const items = (Array.isArray(data?.value) ? data.value : []).filter(
    (item: any) => item?.file && typeof item.name === "string" && TEXT_EXTENSIONS.test(item.name)
  );

  const docs: ConnectorDocument[] = [];
  for (const item of items.slice(0, 15)) {
    const dlUrl = item["@microsoft.graph.downloadUrl"];
    if (!dlUrl) continue;
    const dlRes = await safeFetch(dlUrl);
    if (!dlRes.ok) {
      await drainResponse(dlRes);
      continue;
    }
    const text = await readResponseTextBounded(dlRes, 2 * 1024 * 1024);
    if (!text.trim()) continue;

    docs.push({
      sourceName: sanitizeConnectorSourceName(`sharepoint_${item.name}`),
      content: `# ${item.name}\n\n${text.slice(0, 60000)}`,
      metadata: { source: item.webUrl || item.id, section: item.name, page: 1 },
    });
  }

  if (docs.length === 0) throw new Error("No supported text files found in SharePoint / OneDrive");
  return docs;
}
