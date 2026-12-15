const CACHE_NAME = "openride-shell-v0.13.0";
const SHELL_URLS = [
  "/meu-painel",
  "/central",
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
    caches
      .open(CACHE_NAME)
      .then((cache) => cache.addAll([...new Set(SHELL_URLS)]))
      .catch(() => undefined),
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

// Wave 13: W3C Web Push (works even when all OpenRide tabs are closed!)
self.addEventListener("push", (event) => {
  let data = {
    title: "OpenRide — Nova atualização",
    body: "Abra o OpenRide para conferir os detalhes.",
    url: "/central",
    tag: "openride-alert",
    nudge: false,
    category: "system",
  };
  try {
    if (event.data) {
      const parsed = event.data.json();
      if (parsed && typeof parsed === "object") {
        data = { ...data, ...parsed };
      }
    }
  } catch {
    try {
      const text = event.data ? event.data.text() : "";
      if (text) data.body = text;
    } catch {
      // keep default payload
    }
  }

  const targetUrl =
    typeof data.url === "string" && data.url.startsWith("/") ? data.url : "/central";
  const isNudge = Boolean(data.nudge);

  event.waitUntil(
    Promise.all([
      self.registration.showNotification(String(data.title || "OpenRide"), {
        body: String(data.body || ""),
        icon: "/favicon.ico",
        badge: "/favicon.ico",
        tag: String(data.tag || "openride-live"),
        renotify: true,
        requireInteraction: isNudge,
        vibrate: isNudge ? [220, 80, 220, 80, 320] : [160, 80, 160],
        data: {
          url: targetUrl,
          nudge: isNudge,
          category: data.category || "system",
        },
      }),
      self.clients
        .matchAll({ type: "window", includeUncontrolled: true })
        .then((windowClients) => {
          for (const client of windowClients) {
            client.postMessage({
              type: "OPENRIDE_WEB_PUSH",
              payload: data,
            });
          }
        })
        .catch(() => undefined),
    ]),
  );
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const rawUrl = event.notification?.data?.url;
  const targetPath = typeof rawUrl === "string" && rawUrl.startsWith("/") ? rawUrl : "/central";
  const targetAbsolute = new URL(targetPath, self.location.origin).toString();

  event.waitUntil(
    self.clients
      .matchAll({ type: "window", includeUncontrolled: true })
      .then((windowClients) => {
        for (const client of windowClients) {
          try {
            const clientUrl = new URL(client.url);
            if (clientUrl.origin === self.location.origin && clientUrl.pathname === targetPath) {
              return client.focus();
            }
          } catch {
            // continue
          }
        }
        return self.clients.openWindow(targetAbsolute);
      }),
  );
});

// Network-First for Local-First cockpit & static assets; NEVER cache /api/*, /webhooks/* or /admin/*
self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);
  if (
    event.request.method !== "GET" ||
    url.pathname.startsWith("/api/") ||
    url.pathname.startsWith("/webhooks/") ||
    url.pathname.startsWith("/admin/") ||
    url.origin !== self.location.origin
  ) {
    return;
  }

  event.respondWith(
    fetch(event.request)
      .then((res) => {
        const isOfflineCockpit = url.pathname === "/meu-painel" || url.pathname === "/central";
        if (
          res.ok &&
          (isOfflineCockpit ||
            url.pathname.startsWith("/vendor/") ||
            url.pathname.startsWith("/assets/"))
        ) {
          const clone = res.clone();
          const cacheKey = isOfflineCockpit ? url.pathname : event.request;
          caches.open(CACHE_NAME).then((cache) => cache.put(cacheKey, clone));
        }
        return res;
      })
      .catch(async () => {
        const cached =
          (await caches.match(event.request)) ||
          (url.pathname === "/meu-painel" || url.pathname === "/central"
            ? await caches.match(url.pathname)
            : undefined);
        if (cached) return cached;
        return new Response(
          "<!doctype html><html lang=\"pt-BR\"><head><meta charset=\"utf-8\"/><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"/><title>OpenRide — Sem conexão</title></head><body style=\"font-family:system-ui,sans-serif;background:#0b1220;color:#e2e8f0;padding:24px;text-align:center\"><h2>Sem conexão no momento</h2><p>Verifique sua internet e recarregue a página do OpenRide.</p></body></html>",
          { status: 503, headers: { "Content-Type": "text/html; charset=utf-8" } },
        );
      }),
  );
});
