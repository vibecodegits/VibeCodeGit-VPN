export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "GET" && url.pathname === "/healthz") {
      return json({ ok: true, service: "vibecodegits-relay" });
    }

    if (request.method !== "POST") {
      return json({ error: "method_not_allowed" }, 405);
    }

    const expectedAuth = env.WORKER_AUTH || "";
    const receivedAuth = request.headers.get("x-relay-auth") || "";
    if (!timingSafeEqual(expectedAuth, receivedAuth)) {
      return json({ error: "unauthorized" }, 401);
    }

    const upstream = env.VPS_TUNNEL_URL || "";
    if (!upstream) {
      return json({ error: "missing_upstream" }, 500);
    }

    const contentLength = Number(request.headers.get("content-length") || "0");
    if (contentLength > 2 * 1024 * 1024) {
      return json({ error: "payload_too_large" }, 413);
    }

    const body = await request.text();
    const upstreamResponse = await fetch(upstream, {
      method: "POST",
      headers: {
        "content-type": request.headers.get("content-type") || "application/octet-stream",
        "x-relay-auth": receivedAuth,
      },
      body,
    });

    return new Response(upstreamResponse.body, {
      status: upstreamResponse.status,
      headers: {
        "content-type": upstreamResponse.headers.get("content-type") || "application/octet-stream",
        "cache-control": "no-store",
      },
    });
  },
};

function timingSafeEqual(expected, received) {
  if (!expected || !received) return false;

  const expectedBytes = new TextEncoder().encode(expected);
  const receivedBytes = new TextEncoder().encode(received);
  const max = Math.max(expectedBytes.length, receivedBytes.length);
  let diff = expectedBytes.length ^ receivedBytes.length;

  for (let index = 0; index < max; index += 1) {
    diff |= (expectedBytes[index] || 0) ^ (receivedBytes[index] || 0);
  }

  return diff === 0;
}

function json(value, status = 200) {
  return new Response(JSON.stringify(value), {
    status,
    headers: {
      "content-type": "application/json",
      "cache-control": "no-store",
    },
  });
}
