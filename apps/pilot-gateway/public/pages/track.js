/* OpenRide Wave 21 — Public Read-Only Trusted-Contact Live Tracking Page (/track/:shareToken) */
(function initOpenRidePublicTrack() {
  const parts = location.pathname.split("/").filter(Boolean);
  const shareToken = parts[0] === "track" && parts[1] ? decodeURIComponent(parts[1]).trim() : "";

  let map = null;
  let baseLayer = null;
  let breadcrumbLine = null;
  let carMarker = null;
  let evtSource = null;

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function makePinIcon(letter, bg) {
    return L.divIcon({
      className: "",
      html: `<div class="pin-badge" style="background:${bg};">${letter}</div>`,
      iconSize: [28, 28],
      iconAnchor: [14, 14],
    });
  }

  function makeCarIcon() {
    return L.divIcon({
      className: "",
      html: `<div class="car-badge" title="Motorista">🚗</div>`,
      iconSize: [34, 34],
      iconAnchor: [17, 17],
    });
  }

  function showError(msg) {
    document.getElementById("trackMainCard")?.classList.add("hidden");
    const errCard = document.getElementById("trackErrorCard");
    const errMsg = document.getElementById("trackErrorMsg");
    if (errCard) errCard.classList.remove("hidden");
    if (errMsg) errMsg.textContent = msg || "Link de acompanhamento inválido ou expirado.";
    if (evtSource) {
      evtSource.close();
      evtSource = null;
    }
  }

  function ensureMap(snap) {
    if (!map) {
      const center = snap.driverPosition
        ? [snap.driverPosition.lat, snap.driverPosition.lng]
        : snap.pickup
          ? [snap.pickup.lat, snap.pickup.lng]
          : [-23.5505, -46.6333];
      map = L.map("trackLiveMap", { zoomControl: true }).setView(center, 14);
      L.tileLayer("https://tile.openstreetmap.org/{z}/{x}/{y}.png", {
        maxZoom: 19,
        attribution: "&copy; OpenStreetMap contributors",
      }).addTo(map);
      baseLayer = L.layerGroup().addTo(map);

      const pts = [];
      if (snap.pickup) {
        L.marker([snap.pickup.lat, snap.pickup.lng], { icon: makePinIcon("A", "#10b981") })
          .bindPopup(`<strong>Embarque (A)</strong><br/>${esc(snap.pickup.label)}`)
          .addTo(baseLayer);
        pts.push([snap.pickup.lat, snap.pickup.lng]);
      }
      if (snap.dropoff) {
        L.marker([snap.dropoff.lat, snap.dropoff.lng], { icon: makePinIcon("B", "#f59e0b") })
          .bindPopup(`<strong>Destino (B)</strong><br/>${esc(snap.dropoff.label)}`)
          .addTo(baseLayer);
        pts.push([snap.dropoff.lat, snap.dropoff.lng]);
      }
      if (pts.length === 2) {
        map.fitBounds(L.latLngBounds(pts), { padding: [36, 36] });
      }
      setTimeout(() => map && map.invalidateSize(), 80);
    }

    if (Array.isArray(snap.breadcrumbs) && snap.breadcrumbs.length >= 2) {
      const coords = snap.breadcrumbs.map((b) => [b.lat, b.lng]);
      if (!breadcrumbLine) {
        breadcrumbLine = L.polyline(coords, { color: "#10b981", weight: 5, opacity: 0.9 }).addTo(map);
      } else {
        breadcrumbLine.setLatLngs(coords);
      }
    }

    if (snap.driverPosition) {
      const ll = [snap.driverPosition.lat, snap.driverPosition.lng];
      const popup = `<strong>${esc(snap.driverDisplayName)}</strong><br/>${Math.round(snap.driverPosition.speedKmh || 0)} km/h`;
      if (!carMarker) {
        carMarker = L.marker(ll, { icon: makeCarIcon() }).bindPopup(popup).addTo(map);
      } else {
        carMarker.setLatLng(ll);
        carMarker.setPopupContent(popup);
      }
    }
  }

  function renderSnapshot(snap) {
    if (!snap) return;
    const order = ["CONFIRMED", "EN_ROUTE_PICKUP", "ARRIVED_PICKUP", "IN_PROGRESS", "COMPLETED"];
    const idx = order.indexOf(snap.liveStatus);
    document.querySelectorAll("#trackStepper .step-chip").forEach((chip) => {
      chip.classList.remove("done", "active", "cancelled");
      const sIdx = order.indexOf(chip.dataset.step);
      if (snap.liveStatus === "CANCELLED") {
        if (sIdx === 0) chip.classList.add("cancelled");
      } else if (sIdx < idx) {
        chip.classList.add("done");
      } else if (sIdx === idx) {
        chip.classList.add(snap.liveStatus === "COMPLETED" ? "done" : "active");
      }
    });

    const statusLabels = {
      CONFIRMED: "Corrida confirmada — aguardando motorista sair para o embarque.",
      EN_ROUTE_PICKUP: "Motorista a caminho do ponto de embarque (A).",
      ARRIVED_PICKUP: "Motorista chegou ao ponto de embarque (A).",
      IN_PROGRESS: "Corrida EM ANDAMENTO até o destino (B).",
      COMPLETED: "Corrida CONCLUÍDA com segurança.",
      CANCELLED: "Esta corrida foi cancelada.",
    };
    const banner = document.getElementById("trackStatusBanner");
    if (banner) banner.textContent = statusLabels[snap.liveStatus] || snap.liveStatus;

    const etaPill = document.getElementById("trackEtaPill");
    if (etaPill) {
      if (snap.dynamicEta) {
        etaPill.className = "pill";
        const targetTxt = snap.dynamicEta.target === "pickup" ? "até embarque" : "até destino";
        etaPill.textContent = `⏱ ~${snap.dynamicEta.etaMin} min (${snap.dynamicEta.distanceKm.toFixed(1).replace(".", ",")} km ${targetTxt})`;
        etaPill.classList.remove("hidden");
      } else {
        etaPill.classList.add("hidden");
      }
    }

    const sosBanner = document.getElementById("trackSosBanner");
    const sosDetails = document.getElementById("trackSosDetails");
    if (sosBanner && sosDetails) {
      if (snap.sosAlert) {
        const who = snap.sosAlert.triggeredBy === "driver" ? "Motorista" : "Passageiro";
        const when = new Date(snap.sosAlert.triggeredAtIso).toLocaleTimeString("pt-BR");
        const coordsHtml =
          snap.sosAlert.lat !== undefined && snap.sosAlert.lng !== undefined
            ? ` · <a href="https://www.google.com/maps?q=${snap.sosAlert.lat},${snap.sosAlert.lng}" target="_blank" rel="noopener">Abrir ponto SOS no Maps ↗</a>`
            : "";
        sosDetails.innerHTML = `Acionado por <strong>${esc(who)}</strong> às ${esc(when)}${coordsHtml}`;
        sosBanner.classList.remove("hidden");
      } else {
        sosBanner.classList.add("hidden");
      }
    }

    const staleEl = document.getElementById("trackGpsStaleBanner");
    if (staleEl) staleEl.classList.toggle("hidden", !snap.gpsStaleWarning);

    const recEl = document.getElementById("trackRecordingBanner");
    if (recEl && snap.recordingStatus) {
      const rs = snap.recordingStatus;
      if (rs.passengerActive || rs.driverActive) {
        const parts = [];
        if (rs.passengerActive) parts.push("Passageiro gravando");
        if (rs.driverActive) parts.push("Motorista gravando");
        recEl.innerHTML = `🎙️ <strong>Gravação de segurança ativa:</strong> ${esc(parts.join(" · "))}`;
        recEl.classList.remove("hidden");
      } else {
        recEl.classList.add("hidden");
      }
    }

    const veh = snap.driverVehicle
      ? [snap.driverVehicle.model, snap.driverVehicle.color, snap.driverVehicle.plate].filter(Boolean).join(" · ")
      : "Não informado";
    const metaGrid = document.getElementById("trackMetaGrid");
    if (metaGrid) {
      metaGrid.innerHTML = `
        <div class="track-metric">
          <div class="t-label">Motorista Verificado</div>
          <div class="t-val">${esc(snap.driverDisplayName)} (${Number(snap.driverCompletedRidesCount || 0)} corridas)</div>
        </div>
        <div class="track-metric">
          <div class="t-label">Veículo</div>
          <div class="t-val">${esc(veh)}</div>
        </div>
        <div class="track-metric">
          <div class="t-label">Embarque (A)</div>
          <div class="t-val">${esc(snap.pickup?.label || "-")}</div>
        </div>
        <div class="track-metric">
          <div class="t-label">Destino (B)</div>
          <div class="t-val">${esc(snap.dropoff?.label || "-")}</div>
        </div>
      `;
    }

    ensureMap(snap);
  }

  async function refreshSnapshot() {
    if (!shareToken) return;
    try {
      const res = await fetch(`/api/public/track/${encodeURIComponent(shareToken)}`);
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.tracking) {
        if (res.status === 404 || res.status === 410) {
          showError(data.error || "Link de acompanhamento indisponível ou expirado.");
        }
        return;
      }
      renderSnapshot(data.tracking);
    } catch {
      // ignore transient offline hiccup
    }
  }

  async function boot() {
    if (!shareToken) {
      showError("Token de acompanhamento ausente na URL.");
      return;
    }
    const connPill = document.getElementById("trackConnPill");
    try {
      const res = await fetch(`/api/public/track/${encodeURIComponent(shareToken)}`);
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.tracking) {
        showError(data.error || "Link de acompanhamento indisponível ou expirado.");
        return;
      }
      renderSnapshot(data.tracking);

      evtSource = new EventSource(`/api/public/track/${encodeURIComponent(shareToken)}/stream`);
      evtSource.onopen = () => {
        if (connPill) {
          connPill.className = "pill";
          connPill.innerHTML = `<span class="live-dot" aria-hidden="true"></span> Monitoramento Ao Vivo · Somente Leitura`;
        }
      };
      evtSource.onerror = () => {
        if (connPill) {
          connPill.className = "pill demo";
          connPill.textContent = "Reconectando sinal ao vivo...";
        }
      };
      evtSource.onmessage = (ev) => {
        try {
          const payload = JSON.parse(ev.data);
          if (payload?.eventType === "tracking_expired" || payload?.code === "TRACKING_LINK_EXPIRED") {
            showError(
              payload.error ||
                "Esta viagem já foi encerrada há mais de 30 minutos e o link de acompanhamento expirou automaticamente por privacidade (LGPD).",
            );
            return;
          }
          renderSnapshot(payload);
        } catch {
          // ignore malformed chunk
        }
      };
      document.addEventListener("visibilitychange", () => {
        if (document.visibilityState === "visible" && evtSource) {
          void refreshSnapshot();
        }
      });
    } catch {
      showError("Não foi possível conectar ao servidor OpenRide.");
    }
  }

  void boot();
})();
