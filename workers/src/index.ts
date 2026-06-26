/**
 * MultiCopy coordination service (Cloudflare Workers) — M1.
 *
 * Routes:
 *  - POST /pair/init            -> issue 6-digit code + pairToken (KV, 60s)
 *  - POST /pair/claim           -> claim code, exchange device info
 *  - GET  /pair/poll/:code      -> initiator long-polls for the claimer's device info
 *  - GET  /ws/:channel          -> upgrade to websocket, relayed by RealtimeChannel DO
 *  - POST /r2/presign           -> return a SigV4 presigned R2 URL (PUT/GET)
 *  - GET  /health               -> liveness
 *
 * M1 changes vs M0:
 *  - Realtime Pub/Sub via Durable Objects (was stubbed).
 *  - Real R2 SigV4 presigned URLs (was byte-proxying through the Worker).
 *  - Full pairing handshake: initiator can poll for the claimer.
 */

import { RealtimeChannel } from "./realtime";
import { presignR2 } from "./presign";

export interface Env {
  TRANSIT: R2Bucket;
  DB: D1Database;
  PAIR_CODES: KVNamespace;
  REALTIME: DurableObjectNamespace;
  COORDINATOR_ORIGIN: string;
  PAIR_CODE_TTL_SECS: number;
  // R2 S3-compatible API credentials (set via `wrangler secret put`).
  R2_S3_ENDPOINT: string; // e.g. https://<accountid>.r2.cloudflarestorage.com
  R2_BUCKET: string; // e.g. multicopy-transit
  R2_ACCESS_KEY_ID: string;
  R2_SECRET_ACCESS_KEY: string;
  R2_PRESIGN_EXPIRES: number; // seconds, e.g. 300
}

const CORS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
};

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", ...CORS },
  });
}

function genPairCode(): string {
  return String(Math.floor(100000 + Math.random() * 900000));
}

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    if (req.method === "OPTIONS") return new Response(null, { headers: CORS });

    const url = new URL(req.url);
    const { pathname } = url;

    try {
      // ---------- Pairing: init ----------
      if (pathname === "/pair/init" && req.method === "POST") {
        const body = (await req.json().catch(() => ({}))) as {
          device?: { device_id: string; name: string; platform: string; pubkey_b64: string };
        };
        const code = genPairCode();
        const pairToken = crypto.randomUUID();
        await env.PAIR_CODES.put(
          `pair:${code}`,
          JSON.stringify({
            pairToken,
            claimed: false,
            initiator: body.device ?? null,
            peer: null, // filled by claimer
          }),
          { expirationTtl: env.PAIR_CODE_TTL_SECS },
        );
        return json({ pair_code: code, pair_token: pairToken });
      }

      // ---------- Pairing: claim ----------
      if (pathname === "/pair/claim" && req.method === "POST") {
        const { pair_code, device } = (await req.json()) as {
          pair_code: string;
          device: { device_id: string; name: string; platform: string; pubkey_b64: string };
        };
        const raw = await env.PAIR_CODES.get(`pair:${pair_code}`);
        if (!raw) return json({ error: "pairing code expired or invalid" }, 410);
        const entry = JSON.parse(raw) as {
          pairToken: string;
          claimed: boolean;
          initiator: unknown | null;
          peer: unknown | null;
        };
        if (entry.claimed) return json({ error: "pairing code already used" }, 409);

        await env.PAIR_CODES.put(
          `pair:${pair_code}`,
          JSON.stringify({ ...entry, claimed: true, peer: device }),
          { expirationTtl: env.PAIR_CODE_TTL_SECS },
        );

        await env.DB.prepare(
          "INSERT OR REPLACE INTO devices (device_id, name, platform, pubkey_b64, created_at) VALUES (?, ?, ?, ?, ?)",
        )
          .bind(device.device_id, device.name, device.platform, device.pubkey_b64, Date.now())
          .run();

        return json({ pair_token: entry.pairToken, peer: entry.initiator, device });
      }

      // ---------- Pairing: initiator polls for claimer ----------
      if (pathname.startsWith("/pair/poll/") && req.method === "GET") {
        const code = decodeURIComponent(pathname.slice("/pair/poll/".length));
        const raw = await env.PAIR_CODES.get(`pair:${code}`);
        if (!raw) return json({ error: "expired" }, 410);
        const entry = JSON.parse(raw) as { claimed: boolean; peer: unknown | null };
        return json({ claimed: entry.claimed, peer: entry.peer });
      }

      // ---------- Realtime websocket ----------
      if (pathname.startsWith("/ws/") && req.method === "GET") {
        const channel = decodeURIComponent(pathname.slice("/ws/".length));
        if (!channel) return json({ error: "missing channel" }, 400);
        // Derive a stable DO id from the channel name.
        const id = env.REALTIME.idFromName(channel);
        const stub = env.REALTIME.get(id);
        // Forward the upgrade request to the DO, passing the channel as path.
        return stub.fetch(new Request(`https://realtime/${channel}`, req));
      }

      // ---------- R2 presign ----------
      if (pathname === "/r2/presign" && req.method === "POST") {
        const { key, method } = (await req.json()) as { key: string; method: "PUT" | "GET" };
        if (!key || !method) return json({ error: "missing key/method" }, 400);
        const presigned = await presignR2({
          endpoint: env.R2_S3_ENDPOINT,
          bucket: env.R2_BUCKET,
          key,
          method,
          accessKeyId: env.R2_ACCESS_KEY_ID,
          secretAccessKey: env.R2_SECRET_ACCESS_KEY,
          expires: env.R2_PRESIGN_EXPIRES || 300,
        });
        return json({ url: presigned, method });
      }

      // ---------- Health ----------
      if (pathname === "/health")
        return json({ ok: true, service: "multicopy-coordinator", version: "M1" });

      return json({ error: "not found" }, 404);
    } catch (e) {
      return json({ error: (e as Error).message }, 500);
    }
  },
};

export { RealtimeChannel };
