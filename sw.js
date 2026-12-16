const RENDER_BACKEND = "https://public-embedengine.onrender.com";

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (event) => event.waitUntil(self.clients.claim()));

self.addEventListener("fetch", (event) => {
  const reqUrl = new URL(event.request.url);

  if (
    reqUrl.origin === self.location.origin &&
    !reqUrl.pathname.endsWith("index.html") &&
    !reqUrl.pathname.endsWith("sw.js") &&
    reqUrl.pathname !== "/"
  ) {
    const guessedTarget = "https://example.com" + reqUrl.pathname + reqUrl.search;
    const proxied = `${RENDER_BACKEND}/proxy?url=${encodeURIComponent(guessedTarget)}`;
    event.respondWith(fetch(proxied));
  }
});
