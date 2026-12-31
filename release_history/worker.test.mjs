import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";
import worker from "./worker.mjs";

const config = JSON.parse(readFileSync(new URL("wrangler.example.json", import.meta.url)));
const url = "https://" + config.vars.HISTORY_HOST + "/history.html";
const bytes = new TextEncoder().encode("<!doctype html><p>One report</p>");
const object = {
  size: bytes.length,
  httpMetadata: { contentType: "text/javascript", cacheControl: "public, max-age=3600",
    contentDisposition: "attachment", expires: new Date() },
  customMetadata: { "Set-Cookie": "bad", Location: "https://outside.invalid/" },
  arrayBuffer: async () => bytes.buffer,
};

function request(get, { enabled = "yes", target = url, ...options } = {}) {
  const env = { ...config.vars, HISTORY_ENABLED: enabled, HISTORY: { get } };
  return worker.fetch(new Request(target, options), env);
}

function protectedResponse(response, status) {
  assert.equal(response.status, status);
  const headers = response.headers;
  const csp = headers.get("content-security-policy").split("; ");
  for (const directive of ["sandbox", "default-src 'none'", "base-uri 'none'",
    "form-action 'none'", "frame-ancestors 'none'"]) assert.ok(csp.includes(directive));
  assert.equal(csp.length, 6);
  assert.equal(headers.get("content-type"), status === 200 ?
    "text/html; charset=utf-8" : "text/plain; charset=utf-8");
  assert.equal(headers.get("cache-control"), "no-store");
  assert.equal(headers.get("cloudflare-cdn-cache-control"), "no-store");
  assert.equal(headers.get("x-content-type-options"), "nosniff");
  assert.equal(headers.get("referrer-policy"), "no-referrer");
  for (const name of ["etag", "location", "refresh", "set-cookie", "access-control-allow-origin",
    "content-disposition", "last-modified", "link"]) assert.ok(!headers.has(name));
}

test("disabled template, no alternate public routes, literal stylesheet pin", async () => {
  assert.equal(config.cache.enabled, false);
  assert.equal(config.workers_dev, false);
  assert.equal(config.preview_urls, false);
  assert.equal(config.vars.HISTORY_ENABLED, "no");
  assert.equal(config.r2_buckets.length, 1);
  const code = readFileSync(new URL("page.py", import.meta.url), "utf8");
  const style = code.split('STYLE = """')[1].split('"""')[0];
  const hash = createHash("sha256").update(style).digest("base64");
  const r = await request(async () => object);
  protectedResponse(r, 200);
  assert.ok(r.headers.get("content-security-policy").split("; ").includes("style-src 'sha256-" + hash + "'"));
});

test("only read the fixed key, ignore cookies, range and client validators", async () => {
  const calls = [];
  const get = async (...args) => { calls.push(args); return object; };
  const r = await request(get, { headers: { Range: "bytes=0-1", "If-None-Match": "*", Cookie: "x=y" } });
  protectedResponse(r, 200);
  assert.deepEqual(new Uint8Array(await r.arrayBuffer()), bytes);
  const head = await request(get, { method: "HEAD" });
  protectedResponse(head, 200);
  assert.equal(head.body, null);
  assert.deepEqual(calls, [["history.html"], ["history.html"]]);
});

test("reject unintended paths, aliases, query strings and writes before storage", async () => {
  let calls = 0;
  const get = () => { calls++; return object; };
  for (const target of [url + "/", url + "?x", url.replace("https:", "http:"),
    url.replace("history.html", "%68istory.html"), url.replace("history.html", "other"),
    url.replace("history.example", "alias.example"), url.replace(".invalid", ".invalid:8443")]) {
    protectedResponse(await request(get, { target }), 404);
  }
  for (const method of ["PUT", "POST", "OPTIONS", "DELETE"]) {
    protectedResponse(await request(get, { method }), 404);
  }
  assert.equal(calls, 0);
});

test("withdrawal wins over prior success, replacement, revalidation and missing switch", async () => {
  let calls = 0;
  const get = () => { calls++; return { ...object, customMetadata: { HISTORY_ENABLED: "yes" } }; };
  protectedResponse(await request(get), 200);
  for (const enabled of ["no", "", "true", true, null]) {
    const r = await request(get, { enabled, headers: { "If-None-Match": "*", "X-Enabled": "yes" } });
    protectedResponse(r, 410);
    assert.equal(await r.text(), "History unavailable.\n");
  }
  const env = { HISTORY_HOST: config.vars.HISTORY_HOST, HISTORY: { get } };
  protectedResponse(await worker.fetch(new Request(url), env), 410);
  assert.equal(calls, 1);
});

test("no fallback on missing, corrupt, truncated, oversized, encoded or failed reads", async () => {
  protectedResponse(await request(() => object), 200);
  let loaded = false;
  const oversized = { size: 1048577, arrayBuffer() { loaded = true; } };
  for (const bad of [null, oversized, { size: 0 }, { ...object, size: bytes.length + 1 },
    { ...object, httpMetadata: { contentEncoding: "gzip" } },
    { size: 1, arrayBuffer: () => new Uint8Array([255]).buffer },
    { ...object, arrayBuffer: () => { throw Error("private"); } }]) {
    const r = await request(() => bad);
    protectedResponse(r, 503);
    assert.equal(await r.text(), "History unavailable.\n");
  }
  assert.equal(loaded, false);
  const r = await request(() => { throw Error("private"); });
  protectedResponse(r, 503);
  assert.equal(await r.text(), "History unavailable.\n");
});

test("a stalled body yields a bounded unavailability response", async t => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const pending = request(() => ({ ...object, arrayBuffer: () => new Promise(() => {}) }));
  await Promise.resolve();
  t.mock.timers.tick(5000);
  protectedResponse(await pending, 503);
});
