/**
 * RelayShade Cloudflare Worker forwarder.
 *
 * Optional middle hop:
 *   iOS -> Apps Script -> Cloudflare Worker -> VPS tunnel endpoint
 *
 * This does not decrypt packets. It only checks a worker-side auth key and
 * forwards encrypted packet envelopes to your VPS. The reason to keep this
 * hop separate is operational: Cloudflare has a higher request ceiling than
 * Apps Script, and the Worker can absorb retries, edge latency, and future
 * batch fan-out without exposing plaintext.
 */

const WORKER_AUTH = "CHANGE_ME_WORKER_AUTH";
const VPS_TUNNEL_URL = "https://your-vps.example.com/tunnel";

if (!WORKER_AUTH || WORKER_AUTH.startsWith("CHANGE_ME")) {
  throw new Error("WORKER_AUTH is not configured");
}

if (!VPS_TUNNEL_URL || VPS_TUNNEL_URL.includes("your-vps.example.com")) {
  throw new Error("VPS_TUNNEL_URL is not configured");
}

export default {
  async fetch(request) {
    if (request.method !== "POST") {
      return json({ e: "method_not_allowed" }, 405);
    }

    let body;
    try {
      body = await request.json();
    } catch (_err) {
      return json({ e: "bad_json" }, 400);
    }

    if (!body || body.k !== WORKER_AUTH) {
      return json({ e: "unauthorized" }, 401);
    }
    if (!body.p || typeof body.p !== "string") {
      return json({ e: "missing_packet" }, 400);
    }

    const upstream = await fetch(VPS_TUNNEL_URL, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ p: body.p }),
      redirect: "manual",
    });

    return new Response(await upstream.text(), {
      status: upstream.status,
      headers: { "content-type": "application/json" },
    });
  },
};

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json" },
  });
}
