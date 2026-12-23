const CACHE_NAME = "openride-shell-v0.20.0";
const SHELL_URLS = [
  "/meu-painel",
  "/central",
  "/assets/theme-init.js",
  "/assets/openride-ui.css",
  "/assets/openride-ui.js",
  "/assets/openride-local-wallet.js",
  "/assets/openride-safety-recorder.js",
  "/assets/pages/central.js",
  "/assets/pages/track.js",
  "/assets/pages/driver/state.js",
  "/assets/pages/driver/wallet.js",
  "/assets/pages/driver/kyc.js",
  "/assets/pages/driver/gps-push.js",
  "/assets/pages/driver/rides-chat.js",
  "/assets/pages/driver/account.js",
  "/assets/pages/driver/agent-identity.js",
  "/assets/pages/driver/main.js",
  "/assets/pages/book-services.js",
  "/assets/pages/protocolo.js",
  "/assets/icons/favicon-32.png",
  "/assets/icons/icon-192.png",
  "/assets/icons/icon-512.png",
  "/assets/icons/badge-96.png",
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

function sanitizeSwPath(raw, fallback = "/central") {
  if (typeof raw !== "string") return fallback;
  const trimmed = raw.trim();
  if (!trimmed.startsWith("/") || trimmed.startsWith("//") || trimmed.startsWith("/\\") || /[\r\n\0]/.test(trimmed)) {
    return fallback;
  }
  try {
    const parsed = new URL(trimmed, self.location.origin);
    if (parsed.origin !== self.location.origin) return fallback;
    return `${parsed.pathname}${parsed.search}${parsed.hash}`;
  } catch {
    return fallback;
  }
}

function shouldDeliverPushMessageToClient(clientUrlStr, targetPath) {
  try {
    const u = new URL(clientUrlStr);
    if (u.origin !== self.location.origin) return false;
    if (targetPath.startsWith("/book")) {
      return u.pathname.startsWith("/book");
    }
    if (targetPath.startsWith("/meu-painel") || targetPath.startsWith("/central")) {
      return u.pathname.startsWith("/meu-painel") || u.pathname.startsWith("/central");
    }
    return true;
  } catch {
    return false;
  }
}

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

  const targetUrl = sanitizeSwPath(data.url, "/central");
  data.url = targetUrl;
  const isNudge = Boolean(data.nudge);

  event.waitUntil(
    Promise.all([
      self.registration.showNotification(String(data.title || "OpenRide"), {
        body: String(data.body || ""),
        icon: "/assets/icons/icon-192.png",
        badge: "/assets/icons/badge-96.png",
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
            if (!shouldDeliverPushMessageToClient(client.url, targetUrl)) continue;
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
  const targetPath = sanitizeSwPath(event.notification?.data?.url, "/central");
  const targetObj = new URL(targetPath, self.location.origin);
  const targetAbsolute = targetObj.toString();

  event.waitUntil(
    self.clients
      .matchAll({ type: "window", includeUncontrolled: true })
      .then(async (windowClients) => {
        for (const client of windowClients) {
          try {
            const clientUrl = new URL(client.url);
            if (clientUrl.origin === self.location.origin && clientUrl.pathname === targetObj.pathname) {
              if (clientUrl.search !== targetObj.search && typeof client.navigate === "function") {
                try {
                  await client.navigate(targetAbsolute);
                } catch {
                  // ignore navigate restriction and still focus
                }
              }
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
        const isStreamedVideo = /\.mp4$/i.test(url.pathname);
        if (
          res.ok &&
          res.status === 200 &&
          !isStreamedVideo &&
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
