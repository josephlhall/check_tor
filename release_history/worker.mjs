// Serve one public document. Ownership of the bucket's contents confers no
// authority over the response headers, public route or withdrawal switch.
const key = "history.html";
const limit = 1024 * 1024;
const style = "sha256-Io6BruxVF/YegWUlP99EDmAzlCy8nbM5KCohfGs6bS0=";
const protections = {
  "Content-Security-Policy": [
    "sandbox", "default-src 'none'", "style-src '" + style + "'",
    "form-action 'none'", "base-uri 'none'", "frame-ancestors 'none'",
  ].join("; "),
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "X-DNS-Prefetch-Control": "off",
  "Referrer-Policy": "no-referrer",
  "Cache-Control": "no-store",
  "Cloudflare-CDN-Cache-Control": "no-store",
};

function respond(request, status, body = "History unavailable.\n") {
  const type = status === 200 ? "text/html" : "text/plain";
  return new Response(request.method === "HEAD" ? null : body, {
    status,
    headers: { ...protections, "Content-Type": type + "; charset=utf-8" },
  });
}

async function readPage(bucket) {
  // Size and body must come from the same R2 read. Buffer before responding
  // so a failed stream never commits a partial successful response.
  const object = await bucket.get(key);
  if (!object || !Number.isSafeInteger(object.size) || object.size <= 0 ||
      object.size > limit || object.httpMetadata?.contentEncoding) {
    await object?.body?.cancel();
    return null;
  }
  const bytes = await object.arrayBuffer();
  if (bytes.byteLength !== object.size) return null;
  new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  return bytes;
}

export default {
  async fetch(request, env) {
    if (!["GET", "HEAD"].includes(request.method) ||
        !/^[a-z0-9.-]+$/.test(env.HISTORY_HOST || "") ||
        request.url !== "https://" + env.HISTORY_HOST + "/" + key) {
      return respond(request, 404);
    }
    if (env.HISTORY_ENABLED !== "yes") return respond(request, 410);

    // Never pass through request headers, R2 metadata, validators or errors.
    let timer;
    try {
      const timeout = new Promise(resolve => {
        timer = setTimeout(() => resolve(null), 5000);
      });
      const bytes = await Promise.race([readPage(env.HISTORY), timeout]);
      if (bytes) return respond(request, 200, bytes);
    } catch {
      // This includes a missing binding and a failed or invalid body.
    } finally {
      clearTimeout(timer);
    }
    return respond(request, 503);
  },
};
