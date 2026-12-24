// A throwaway webhook receiver for the scripted bearer automation run. It keeps
// only deliveries whose signature and timestamp verify. See the operator guide.
import { DurableObject } from "cloudflare:workers";

const MAX_SKEW_MS = 5 * 60 * 1000;
const MAX_BODY_BYTES = 16 * 1024;
const encoder = new TextEncoder();

async function verified(secret, message, timestamp, signature) {
  const sentAt = Date.parse(timestamp);
  if (!(Math.abs(Date.now() - sentAt) <= MAX_SKEW_MS)) return false;
  if (!/^[0-9a-f]{64}$/.test(signature)) return false;
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["verify"],
  );
  const bytes = Uint8Array.from(signature.match(/../g), (pair) => parseInt(pair, 16));
  // crypto.subtle.verify compares in constant time.
  return crypto.subtle.verify("HMAC", key, bytes, encoder.encode(message));
}

export class Inbox extends DurableObject {
  async add(event) {
    // Keyed by record, so a retried delivery is stored once.
    await this.ctx.storage.put(event.eventRecordId, event);
  }

  async list() {
    return [...(await this.ctx.storage.list()).values()];
  }

  async clear() {
    await this.ctx.storage.deleteAll();
  }
}

export default {
  async fetch(request, env) {
    if (!env.WEBHOOK_SIGNING_KEY) return new Response(null, { status: 503 });
    const { pathname } = new URL(request.url);
    const timestamp = request.headers.get("X-BrewMDM-Timestamp") ?? "";
    const signature = request.headers.get("X-BrewMDM-Signature") ?? "";
    const inbox = env.INBOX.get(env.INBOX.idFromName("run"));

    if (request.method === "POST" && pathname === "/") {
      if (Number(request.headers.get("Content-Length") ?? 0) > MAX_BODY_BYTES) {
        return new Response(null, { status: 413 });
      }
      const body = await request.text();
      // The server signs the timestamp, a newline and the body as sent.
      if (!(await verified(env.WEBHOOK_SIGNING_KEY, `${timestamp}\n${body}`, timestamp, signature))) {
        return new Response(null, { status: 401 });
      }
      await inbox.add(JSON.parse(body));
      return new Response(null, { status: 204 });
    }

    if (pathname === "/events" && (request.method === "GET" || request.method === "DELETE")) {
      // The script signs its own reads with the same key.
      const message = `${timestamp}\n${request.method} /events`;
      if (!(await verified(env.WEBHOOK_SIGNING_KEY, message, timestamp, signature))) {
        return new Response(null, { status: 401 });
      }
      if (request.method === "GET") return Response.json({ events: await inbox.list() });
      await inbox.clear();
      return new Response(null, { status: 204 });
    }

    return new Response(null, { status: 404 });
  },
};
