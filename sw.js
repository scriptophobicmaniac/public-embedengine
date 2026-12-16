// EmbedEngine service worker.
// Every request made by a proxied page passes through here and is sent to
// this server's /p/ route instead of going straight to the website.
//
// Proxied address format:  /p/https/example.com/path?query

const ORIGIN = self.location.origin;

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (event) => event.waitUntil(self.clients.claim()));

// "https://site.com/a" -> "https://this-server/p/https/site.com/a"
function wrap(url) {
  const u = new URL(url);
  return `${ORIGIN}/p/${u.protocol.slice(0, -1)}/${u.host}${u.pathname}${u.search}`;
}

// The reverse of wrap(). Returns "" when the address is not a proxied one.
function unwrap(url) {
  if (!url || !url.startsWith(ORIGIN + "/p/")) return "";
  const m = /^(https?)\/([^/?#]+)([^#]*)/.exec(url.slice(ORIGIN.length + 3));
  return m ? `${m[1]}://${m[2]}${m[3].startsWith("/") ? "" : "/"}${m[3]}` : "";
}

self.addEventListener("fetch", (event) => {
  const req = event.request;
  const url = new URL(req.url);
  if (url.protocol !== "https:" && url.protocol !== "http:") return;

  const own = url.origin === ORIGIN;
  if (own && url.pathname.startsWith("/__ee/")) return;

  if (req.mode === "navigate") {
    if (!own || url.pathname.startsWith("/p/")) return;
    // A proxied page went to "/something": send it to that path on its own site.
    const base = unwrap(req.referrer);
    if (base) event.respondWith(Response.redirect(wrap(new URL(url.pathname + url.search, base)), 307));
    return;
  }

  event.respondWith(route(event, req, url, own));
});

async function route(event, req, url, own) {
  let page = "";
  if (event.clientId) {
    const client = await self.clients.get(event.clientId);
    if (client) page = unwrap(client.url);
  }
  const base = unwrap(req.referrer) || page;

  let target;
  if (!own) target = wrap(url);
  else if (url.pathname.startsWith("/p/")) target = req.url;
  else if (base) target = wrap(new URL(url.pathname + url.search, base));
  else return fetch(req); // EmbedEngine's own files

  const headers = new Headers(req.headers);
  headers.set("x-ee-dest", req.destination || "empty");
  headers.set("x-ee-mode", req.mode);
  if (base) headers.set("x-ee-ref", base);

  const init = {
    method: req.method,
    headers,
    credentials: req.credentials === "omit" ? "omit" : "same-origin",
    redirect: req.redirect,
    cache: req.cache === "only-if-cached" ? "default" : req.cache,
    signal: req.signal
  };
  if (req.method !== "GET" && req.method !== "HEAD") {
    const body = await req.arrayBuffer();
    if (body.byteLength) init.body = body;
  }
  return fetch(target, init);
}
