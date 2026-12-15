const CACHE_NAME = "openride-shell-v0.9.5";
const SHELL_URLS = [
  "/assets/openride-ui.css",
  "/assets/openride-ui.js",
  "/assets/openride-local-wallet.js",
  "/vendor/finance-engine/browser.js",
  "/vendor/finance-engine/date-utils.js",
  "/vendor/finance-engine/metrics.js",
  "/vendor/finance-engine/hourly.js",
  "/vendor/finance-engine/vehicle-cpk.js",
  "/vendor/finance-engine/health.js",
  "/vendor/finance-engine/moeda-csv.js",
  "/vendor/finance-engine/analyst-context.js",
  "/vendor/leaflet/leaflet.css",
  "/vendor/leaflet/leaflet.js",
];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(SHELL_URLS)).catch(() => undefined),
  );
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k))),
      ),
  );
  self.clients.claim();
});

// Network-First for HTML & static assets; NEVER cache /api/* or /webhooks/*
self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);
  if (
    event.request.method !== "GET" ||
    url.pathname.startsWith("/api/") ||
    url.pathname.startsWith("/webhooks/") ||
    url.origin !== self.location.origin
  ) {
    return;
  }

  event.respondWith(
    fetch(event.request)
      .then((res) => {
        if (
          res.ok &&
          (url.pathname.startsWith("/vendor/") || url.pathname.startsWith("/assets/"))
        ) {
          const clone = res.clone();
          caches.open(CACHE_NAME).then((cache) => cache.put(event.request, clone));
        }
        return res;
      })
      .catch(async () => {
        const cached = await caches.match(event.request);
        if (cached) return cached;
        return new Response(
          "<!doctype html><html lang=\"pt-BR\"><head><meta charset=\"utf-8\"/><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"/><title>OpenRide — Sem conexão</title></head><body style=\"font-family:system-ui,sans-serif;background:#0b1220;color:#e2e8f0;padding:24px;text-align:center\"><h2>Sem conexão no momento</h2><p>Verifique sua internet e recarregue a página do OpenRide.</p></body></html>",
          { status: 503, headers: { "Content-Type": "text/html; charset=utf-8" } },
        );
      }),
  );
});
