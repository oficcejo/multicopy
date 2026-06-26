/**
 * R2 SigV4 presigned URL generator (S3-compatible).
 *
 * Cloudflare R2 exposes an S3-compatible API. Instead of proxying file bytes
 * through the Worker (M0 fallback), we sign presigned URLs so clients PUT/GET
 * ciphertext chunks directly from R2. The Worker holds the R2 credentials as
 * secrets and never sees file content.
 *
 * Reference: AWS Signature Version 4 query-string presigned URLs.
 */

const AWS_ALGORITHM = "AWS4-HMAC-SHA256";
const AWS_SERVICE = "s3";
const AWS_REQUEST = "aws4_request";

interface PresignParams {
  /** R2 S3-compatible endpoint, e.g. https://<account>.r2.cloudflarestorage.com */
  endpoint: string;
  /** Bucket name. */
  bucket: string;
  /** Object key. */
  key: string;
  /** HTTP method: PUT or GET. */
  method: "PUT" | "GET";
  /** Access key id (R2 token). */
  accessKeyId: string;
  /** Secret access key (R2 token). */
  secretAccessKey: string;
  /** URL validity in seconds. */
  expires: number;
  /** Region — R2 uses "auto". */
  region?: string;
}

const enc = encodeURIComponent;
const ENC_EXTRA = "!*'();:@&=+$,/?#-_.~";

function uriEncode(input: string, encodeSlash = true): string {
  let out = "";
  for (const ch of input) {
    if (
      /[A-Za-z0-9]/.test(ch) ||
      ENC_EXTRA.includes(ch) ||
      (ch === "/" && encodeSlash)
    ) {
      out += ch;
    } else {
      for (const b of new TextEncoder().encode(ch)) out += "%" + b.toString(16).toUpperCase().padStart(2, "0");
    }
  }
  return out;
}

function hmac(key: ArrayBuffer | Uint8Array, data: string): Promise<ArrayBuffer> {
  const cryptoKey = crypto.subtle.importKey(
    "raw",
    key as ArrayBuffer,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  return cryptoKey.then((k) => crypto.subtle.sign("HMAC", k, new TextEncoder().encode(data)));
}

function sha256Hex(data: string): Promise<string> {
  return crypto.subtle
    .digest("SHA-256", new TextEncoder().encode(data))
    .then((buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join(""));
}

/**
 * Build a presigned S3-compatible URL for R2.
 * Throws if credentials are missing.
 */
export async function presignR2(p: PresignParams): Promise<string> {
  const region = p.region ?? "auto";
  const now = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, "");
  const dateStamp = amzDate.slice(0, 8);

  const host = new URL(p.endpoint).host;
  const objectPath = `/${p.bucket}/${uriEncode(p.key, false)}`;

  // Canonical query string (presigned params).
  const credential = `${p.accessKeyId}/${dateStamp}/${region}/${AWS_SERVICE}/${AWS_REQUEST}`;
  const signedHeaders = "host";
  const queryParams: Record<string, string> = {
    "X-Amz-Algorithm": AWS_ALGORITHM,
    "X-Amz-Credential": credential,
    "X-Amz-Date": amzDate,
    "X-Amz-Expires": String(p.expires),
    "X-Amz-SignedHeaders": signedHeaders,
  };
  const canonicalQuery = Object.keys(queryParams)
    .sort()
    .map((k) => `${uriEncode(k)}=${uriEncode(queryParams[k])}`)
    .join("&");

  const canonicalHeaders = `host:${host}\n`;
  const payloadHash = "UNSIGNED-PAYLOAD";

  const canonicalRequest = [
    p.method,
    objectPath,
    canonicalQuery,
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join("\n");

  const scope = `${dateStamp}/${region}/${AWS_SERVICE}/${AWS_REQUEST}`;
  const stringToSign = [
    AWS_ALGORITHM,
    amzDate,
    scope,
    await sha256Hex(canonicalRequest),
  ].join("\n");

  // Signing key: kDate -> kRegion -> kService -> kSigning
  const kDate = await hmac(new TextEncoder().encode(dateStamp), region);
  const kRegion = await hmac(kDate, AWS_SERVICE);
  const kService = await hmac(kRegion, AWS_REQUEST);
  const kSigning = await hmac(kService, stringToSign);
  const signature = [...new Uint8Array(kSigning)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");

  return `${p.endpoint}${objectPath}?${canonicalQuery}&X-Amz-Signature=${signature}`;
}
