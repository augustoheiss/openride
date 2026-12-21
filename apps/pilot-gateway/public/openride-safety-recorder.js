/* OpenRide Wave 22 — Local-First Safety Audio/Video Recorder + SHA-256 Integrity Seal + 7d Vault + Google Drive */
(function initOpenRideSafetyRecorder() {
  const DB_NAME = "openride_safety_recordings_v1";
  const STORE_CHUNKS = "chunks";
  const MAX_UPLOAD_BYTES = 15 * 1024 * 1024;
  const activeDbHandles = new Set();
  const activeControllers = new Set();

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function openDb() {
    return new Promise((resolve, reject) => {
      if (!("indexedDB" in window)) {
        resolve(null);
        return;
      }
      const req = indexedDB.open(DB_NAME, 1);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(STORE_CHUNKS)) {
          const store = db.createObjectStore(STORE_CHUNKS, { keyPath: "key" });
          store.createIndex("byRecording", "recordingId", { unique: false });
        }
      };
      req.onsuccess = () => {
        const db = req.result;
        activeDbHandles.add(db);
        db.onversionchange = () => {
          try {
            db.close();
          } catch {
            // ignore
          }
          activeDbHandles.delete(db);
        };
        resolve(db);
      };
      req.onerror = () => reject(req.error);
    });
  }

  async function wipeAllSafetyLocalCache() {
    for (const ctrl of [...activeControllers]) {
      try {
        ctrl.wipeMemory?.();
      } catch {
        // ignore
      }
    }
    for (const db of [...activeDbHandles]) {
      try {
        db.close();
      } catch {
        // ignore
      }
      activeDbHandles.delete(db);
    }
    if (!("indexedDB" in window)) return;
    await new Promise((resolve) => {
      let done = false;
      const finish = () => {
        if (done) return;
        done = true;
        resolve();
      };
      const timer = setTimeout(finish, 1500);
      try {
        const req = indexedDB.deleteDatabase(DB_NAME);
        req.onsuccess = () => {
          clearTimeout(timer);
          finish();
        };
        req.onerror = () => {
          clearTimeout(timer);
          finish();
        };
        req.onblocked = () => {
          clearTimeout(timer);
          finish();
        };
      } catch {
        clearTimeout(timer);
        finish();
      }
    });
  }

  async function saveChunkToIdb(recordingId, seq, blob) {
    try {
      const db = await openDb();
      if (!db) return;
      await new Promise((resolve, reject) => {
        const tx = db.transaction(STORE_CHUNKS, "readwrite");
        tx.objectStore(STORE_CHUNKS).put({
          key: `${recordingId}:${String(seq).padStart(6, "0")}`,
          recordingId,
          seq,
          blob,
          savedAt: Date.now(),
        });
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error);
      });
    } catch {
      // Fallback to in-memory chunks if IndexedDB is blocked (private browsing)
    }
  }

  async function loadChunksFromIdb(recordingId) {
    try {
      const db = await openDb();
      if (!db) return [];
      return await new Promise((resolve, reject) => {
        const tx = db.transaction(STORE_CHUNKS, "readonly");
        const idx = tx.objectStore(STORE_CHUNKS).index("byRecording");
        const req = idx.getAll(recordingId);
        req.onsuccess = () => {
          const rows = (req.result || []).sort((a, b) => a.seq - b.seq);
          resolve(rows.map((r) => r.blob));
        };
        req.onerror = () => reject(req.error);
      });
    } catch {
      return [];
    }
  }

  async function clearChunksFromIdb(recordingId) {
    try {
      const db = await openDb();
      if (!db) return;
      await new Promise((resolve) => {
        const tx = db.transaction(STORE_CHUNKS, "readwrite");
        const store = tx.objectStore(STORE_CHUNKS);
        const idx = store.index("byRecording");
        const req = idx.getAllKeys(recordingId);
        req.onsuccess = () => {
          for (const k of req.result || []) store.delete(k);
        };
        tx.oncomplete = () => resolve();
        tx.onerror = () => resolve();
      });
    } catch {
      // ignore
    }
  }

  async function sha256Hex(blobOrBuffer) {
    const ab = blobOrBuffer instanceof ArrayBuffer ? blobOrBuffer : await blobOrBuffer.arrayBuffer();
    const digest = await crypto.subtle.digest("SHA-256", ab);
    return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function blobToBase64(blob) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result || ""));
      reader.onerror = () => reject(new Error("Falha ao ler arquivo de gravação."));
      reader.readAsDataURL(blob);
    });
  }

  function pickMimeType(mediaKind) {
    if (typeof MediaRecorder === "undefined") {
      return mediaKind === "video" ? "video/webm" : "audio/webm";
    }
    const candidates =
      mediaKind === "video"
        ? ["video/webm;codecs=vp8,opus", "video/webm", "video/mp4"]
        : ["audio/webm;codecs=opus", "audio/webm", "audio/ogg;codecs=opus", "audio/mp4"];
    for (const c of candidates) {
      if (typeof MediaRecorder.isTypeSupported === "function" && MediaRecorder.isTypeSupported(c)) {
        return c;
      }
    }
    return mediaKind === "video" ? "video/webm" : "audio/webm";
  }

  function formatDuration(sec) {
    const s = Math.max(0, Math.round(Number(sec || 0)));
    const m = Math.floor(s / 60);
    const rem = s % 60;
    return `${String(m).padStart(2, "0")}:${String(rem).padStart(2, "0")}`;
  }

  function formatBytes(bytes) {
    const b = Number(bytes || 0);
    if (b >= 1024 * 1024) return `${(b / (1024 * 1024)).toFixed(2)} MB`;
    if (b >= 1024) return `${Math.round(b / 1024)} KB`;
    return `${b} B`;
  }

  function buildAuthHeaders(cancelToken, extra) {
    const h = { "Content-Type": "application/json", ...(extra || {}) };
    if (cancelToken) h["x-openride-booking-token"] = cancelToken;
    return h;
  }

  function createSessionController(config) {
    // config: { container, driverId, bookingId, role: 'passenger'|'driver', cancelToken?, nextUrl? }
    const state = {
      recording: false,
      mediaKind: "audio",
      recordingId: null,
      mediaRecorder: null,
      mediaStream: null,
      chunks: [],
      chunkSeq: 0,
      startedAtMs: 0,
      timerId: null,
      localBlobs: new Map(), // recordingId -> { blob, mimeType, sha256, durationSec }
      orphanChunkCounts: new Map(), // recordingId -> number of recovered IndexedDB chunks
      serverRecordings: [],
      recordingStatus: null,
      googleDriveConnected: false,
      googleOAuthEnabled: false,
    };

    const el = config.container;
    if (!el) return null;
    const listenerAbort = new AbortController();

    function apiBase() {
      return `/api/bookings/${encodeURIComponent(config.driverId)}/${encodeURIComponent(config.bookingId)}/recordings`;
    }

    function setMsg(html, isErr) {
      const m = el.querySelector("[data-srec-msg]");
      if (m) m.innerHTML = isErr ? `<span class="error">${html}</span>` : html;
    }

    function updateLiveTimer() {
      const t = el.querySelector("[data-srec-timer]");
      if (!t) return;
      if (!state.recording) {
        t.textContent = "";
        return;
      }
      const sec = Math.floor((Date.now() - state.startedAtMs) / 1000);
      t.textContent = `● GRAVANDO (${state.mediaKind === "video" ? "Vídeo + Áudio" : "Áudio"}) · ${formatDuration(sec)} · Salvo a cada 10s no aparelho`;
    }

    async function refreshFromServer() {
      try {
        const res = await fetch(`${apiBase()}?role=${encodeURIComponent(config.role)}`, {
          credentials: "same-origin",
          headers: config.cancelToken ? { "x-openride-booking-token": config.cancelToken } : {},
        });
        if (!res.ok) return;
        const data = await res.json();
        state.serverRecordings = Array.isArray(data.recordings) ? data.recordings : [];
        state.recordingStatus = data.recordingStatus || null;
        state.googleDriveConnected = Boolean(data.googleDriveConnected);
        state.googleOAuthEnabled = Boolean(data.googleOAuthEnabled);

        // BUG-FE-2: Check IndexedDB for orphaned chunks from recordings interrupted by page reload/crash
        state.orphanChunkCounts.clear();
        for (const r of state.serverRecordings) {
          if (r.status === "RECORDING" && (!state.recording || state.recordingId !== r.recordingId)) {
            const chunks = await loadChunksFromIdb(r.recordingId);
            state.orphanChunkCounts.set(r.recordingId, chunks.length);
          }
        }
        renderBody();
      } catch {
        // ignore transient network errors
      }
    }

    async function recoverOrphanRecording(recordingId, btn) {
      if (btn) btn.disabled = true;
      try {
        const rec = state.serverRecordings.find((r) => r.recordingId === recordingId);
        const chunks = await loadChunksFromIdb(recordingId);
        if (!chunks || chunks.length === 0) {
          setMsg("Nenhum bloco local encontrado no navegador para esta gravação interrompida. Você pode descartá-la.", true);
          return;
        }
        const mimeType = (rec?.mimeType || (rec?.mediaKind === "video" ? "video/webm" : "audio/webm")).split(";")[0];
        const fullBlob = new Blob(chunks, { type: mimeType });
        const hash = await sha256Hex(fullBlob);
        const startedMs = rec?.startedAtIso ? Date.parse(rec.startedAtIso) : NaN;
        const durationSec = Number.isFinite(startedMs)
          ? Math.max(1, Math.min(86_400, Math.round((Date.now() - startedMs) / 1000)))
          : Math.max(1, chunks.length * 10);

        state.localBlobs.set(recordingId, {
          blob: fullBlob,
          mimeType,
          sha256: hash,
          durationSec,
        });

        const res = await fetch(`${apiBase()}/${encodeURIComponent(recordingId)}/seal`, {
          method: "POST",
          credentials: "same-origin",
          headers: buildAuthHeaders(config.cancelToken),
          body: JSON.stringify({
            role: config.role,
            manifestSha256: hash,
            durationSec,
            byteSize: fullBlob.size,
            chunkCount: chunks.length,
            storageMode: "local_device",
          }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          setMsg(esc(data.error || "Não foi possível selar gravação recuperada."), true);
          return;
        }
        setMsg(
          `<span class="ok">♻️ Gravação recuperada do aparelho e selada com SHA-256 (${esc(hash.slice(0, 12))}…) · ${formatBytes(fullBlob.size)}.</span>`,
        );
        await refreshFromServer();
      } finally {
        if (btn) btn.disabled = false;
      }
    }

    async function startRecording(mediaKind) {
      if (state.recording) return;
      if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia || typeof MediaRecorder === "undefined") {
        setMsg("Seu navegador não suporta gravação direta. Use a opção 'Selar Arquivo Externo (Dashcam)' abaixo.", true);
        return;
      }

      const kind = mediaKind === "video" ? "video" : "audio";
      const mimeType = pickMimeType(kind);
      setMsg("Solicitando permissão do microfone/câmera...");

      let stream;
      try {
        stream = await navigator.mediaDevices.getUserMedia(
          kind === "video"
            ? { audio: true, video: { facingMode: "user", width: { ideal: 640 }, height: { ideal: 360 } } }
            : { audio: true, video: false },
        );
      } catch (err) {
        setMsg(`Permissão negada ou dispositivo indisponível (${esc(err?.message || "verifique as permissões do navegador")}).`, true);
        return;
      }

      try {
        const startRes = await fetch(`${apiBase()}/start`, {
          method: "POST",
          credentials: "same-origin",
          headers: buildAuthHeaders(config.cancelToken),
          body: JSON.stringify({
            role: config.role,
            mediaKind: kind,
            mimeType: mimeType.split(";")[0],
            storageMode: "local_device",
          }),
        });
        const startData = await startRes.json().catch(() => ({}));
        if (!startRes.ok || !startData.recording) {
          stream.getTracks().forEach((tr) => tr.stop());
          setMsg(esc(startData.error || "Não foi possível iniciar o registro de gravação."), true);
          return;
        }

        const recordingId = startData.recording.recordingId;
        state.recording = true;
        state.mediaKind = kind;
        state.recordingId = recordingId;
        state.mediaStream = stream;
        state.chunks = [];
        state.chunkSeq = 0;
        state.startedAtMs = Date.now();

        const recOpts = MediaRecorder.isTypeSupported(mimeType) ? { mimeType } : {};
        const mr = new MediaRecorder(stream, recOpts);
        state.mediaRecorder = mr;

        mr.ondataavailable = (ev) => {
          if (ev.data && ev.data.size > 0) {
            state.chunks.push(ev.data);
            const seq = ++state.chunkSeq;
            void saveChunkToIdb(recordingId, seq, ev.data);
          }
        };

        mr.onstop = async () => {
          const durationSec = Math.max(1, Math.round((Date.now() - state.startedAtMs) / 1000));
          const finalMime = (mr.mimeType || mimeType || "audio/webm").split(";")[0];
          const idbChunks = await loadChunksFromIdb(recordingId);
          const allChunks = idbChunks.length >= state.chunks.length && idbChunks.length > 0 ? idbChunks : state.chunks;
          const fullBlob = new Blob(allChunks, { type: finalMime });

          try {
            const hash = await sha256Hex(fullBlob);
            state.localBlobs.set(recordingId, {
              blob: fullBlob,
              mimeType: finalMime,
              sha256: hash,
              durationSec,
            });

            await fetch(`${apiBase()}/${encodeURIComponent(recordingId)}/seal`, {
              method: "POST",
              credentials: "same-origin",
              headers: buildAuthHeaders(config.cancelToken),
              body: JSON.stringify({
                role: config.role,
                manifestSha256: hash,
                durationSec,
                byteSize: fullBlob.size,
                chunkCount: Math.max(1, allChunks.length),
                storageMode: "local_device",
              }),
            });

            setMsg(
              `<span class="ok">✓ Gravação selada com SHA-256 (${esc(hash.slice(0, 12))}…) · ${formatDuration(durationSec)} · ${formatBytes(fullBlob.size)}. Baixe, salve no Cofre 7d ou envie ao seu Google Drive abaixo.</span>`,
            );
            await refreshFromServer();
          } catch (sealErr) {
            setMsg(`Gravação salva localmente, mas erro ao selar hash: ${esc(sealErr?.message || "")}`, true);
          }
        };

        mr.start(10_000); // 10s chunks to IndexedDB for crash resilience!
        state.timerId = setInterval(updateLiveTimer, 1000);
        renderBody();
        updateLiveTimer();
        setMsg(
          `<span class="ok">🎙️ Gravação de segurança iniciada (${kind === "video" ? "vídeo + áudio" : "áudio"}). Blocos de 10s protegidos localmente.</span>`,
        );
      } catch (err) {
        stream.getTracks().forEach((tr) => tr.stop());
        setMsg(esc(err?.message || "Erro ao iniciar gravação."), true);
      }
    }

    function stopRecording() {
      if (!state.recording) return;
      state.recording = false;
      if (state.timerId) {
        clearInterval(state.timerId);
        state.timerId = null;
      }
      try {
        if (state.mediaRecorder && state.mediaRecorder.state !== "inactive") {
          state.mediaRecorder.stop();
        }
      } catch {
        // ignore
      }
      if (state.mediaStream) {
        state.mediaStream.getTracks().forEach((tr) => tr.stop());
        state.mediaStream = null;
      }
      renderBody();
      setMsg("Finalizando gravação e gerando selo criptográfico SHA-256...");
    }

    async function sealExternalFile(file) {
      if (!file) return;
      setMsg(`Calculando selo SHA-256 local de "${esc(file.name)}" (zero upload)...`);
      try {
        const hash = await sha256Hex(file);
        const startRes = await fetch(`${apiBase()}/start`, {
          method: "POST",
          credentials: "same-origin",
          headers: buildAuthHeaders(config.cancelToken),
          body: JSON.stringify({
            role: config.role,
            mediaKind: "external",
            mimeType: (file.type || "video/mp4").slice(0, 80),
            storageMode: "external_seal",
          }),
        });
        const startData = await startRes.json().catch(() => ({}));
        if (!startRes.ok || !startData.recording) {
          setMsg(esc(startData.error || "Erro ao registrar arquivo externo."), true);
          return;
        }
        const recId = startData.recording.recordingId;
        state.localBlobs.set(recId, {
          blob: file,
          mimeType: file.type || "video/mp4",
          sha256: hash,
          durationSec: 0,
        });
        const sealRes = await fetch(`${apiBase()}/${encodeURIComponent(recId)}/seal`, {
          method: "POST",
          credentials: "same-origin",
          headers: buildAuthHeaders(config.cancelToken),
          body: JSON.stringify({
            role: config.role,
            manifestSha256: hash,
            durationSec: 0,
            byteSize: file.size,
            chunkCount: 1,
            storageMode: "external_seal",
          }),
        });
        const sealData = await sealRes.json().catch(() => ({}));
        if (!sealRes.ok) {
          setMsg(esc(sealData.error || "Erro ao selar arquivo externo."), true);
          return;
        }
        setMsg(
          `<span class="ok">✓ Arquivo externo/dashcam selado com prova SHA-256 (<code>${esc(hash.slice(0, 16))}…</code> · ${formatBytes(file.size)})!</span>`,
        );
        await refreshFromServer();
      } catch (err) {
        setMsg(esc(err?.message || "Erro ao ler arquivo externo."), true);
      }
    }

    async function uploadToVault(recordingId, btn) {
      const local = state.localBlobs.get(recordingId);
      if (!local?.blob) {
        setMsg("Mídia local não encontrada nesta aba (já foi fechada ou está apenas em outro aparelho).", true);
        return;
      }
      if (local.blob.size > MAX_UPLOAD_BYTES) {
        setMsg("Arquivo maior que 15 MB (limite do cofre temporário). Baixe localmente ou salve no seu Google Drive.", true);
        return;
      }
      if (btn) btn.disabled = true;
      setMsg("Criptografando e enviando cópia para o Cofre de Emergência (AES-256-GCM · 7 dias)...");
      try {
        const dataBase64 = await blobToBase64(local.blob);
        const res = await fetch(`${apiBase()}/${encodeURIComponent(recordingId)}/upload-vault`, {
          method: "POST",
          credentials: "same-origin",
          headers: buildAuthHeaders(config.cancelToken),
          body: JSON.stringify({
            role: config.role,
            dataBase64,
            durationSec: local.durationSec || 0,
          }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          setMsg(esc(data.error || "Falha ao enviar para o cofre."), true);
          return;
        }
        // RT-P1-9 (LGPD): Purge plaintext IndexedDB chunks immediately once encrypted vault upload succeeds
        await clearChunksFromIdb(recordingId);
        state.orphanChunkCounts.delete(recordingId);
        setMsg(`<span class="ok">✓ Cópia criptografada salva no Cofre de Emergência por 7 dias (cache local limpo)!</span>`);
        await refreshFromServer();
      } finally {
        if (btn) btn.disabled = false;
      }
    }

    async function uploadToDrive(recordingId, btn) {
      const local = state.localBlobs.get(recordingId);
      if (local?.blob && local.blob.size > MAX_UPLOAD_BYTES) {
        setMsg("Arquivo acima de 15 MB — baixe o arquivo localmente e envie diretamente no app do Google Drive.", true);
        return;
      }
      if (btn) btn.disabled = true;
      setMsg("Enviando gravação diretamente para sua pasta 'OpenRide Seguranca' no Google Drive...");
      try {
        const payload = { role: config.role };
        if (local?.blob) {
          payload.dataBase64 = await blobToBase64(local.blob);
          payload.durationSec = local.durationSec || 0;
        }
        const res = await fetch(`${apiBase()}/${encodeURIComponent(recordingId)}/upload-drive`, {
          method: "POST",
          credentials: "same-origin",
          headers: buildAuthHeaders(config.cancelToken),
          body: JSON.stringify(payload),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          if (data.code === "GOOGLE_DRIVE_NOT_CONNECTED" && data.connectUrl) {
            const next = encodeURIComponent(config.nextUrl || location.pathname);
            setMsg(
              `${esc(data.error)} <a href="${esc(data.connectUrl)}&next=${next}" style="font-weight:700;">Conectar Google Drive agora →</a>`,
              true,
            );
            return;
          }
          setMsg(esc(data.error || "Falha ao enviar ao Google Drive."), true);
          return;
        }
        // RT-P1-9 (LGPD): Purge plaintext IndexedDB chunks immediately once Google Drive upload succeeds
        await clearChunksFromIdb(recordingId);
        state.orphanChunkCounts.delete(recordingId);
        const linkHtml = data.driveWebUrl
          ? ` <a href="${esc(data.driveWebUrl)}" target="_blank" rel="noopener">Abrir no Google Drive ↗</a>`
          : "";
        setMsg(`<span class="ok">✓ Gravação salva na sua pasta "OpenRide Seguranca" no Google Drive!${linkHtml}</span>`);
        await refreshFromServer();
      } finally {
        if (btn) btn.disabled = false;
      }
    }

    // RT-P2-11: Download encrypted vault recording via fetch() + header + Blob (never put ?token= in URL/history!)
    async function downloadFromVault(recordingId, btn) {
      if (btn) btn.disabled = true;
      try {
        const dlUrl = `${apiBase()}/${encodeURIComponent(recordingId)}/download?role=${encodeURIComponent(config.role)}`;
        const headers = {};
        if (!config.useSessionCookie && config.role !== "driver" && config.cancelToken) {
          headers["x-openride-booking-token"] = config.cancelToken;
        }
        const res = await fetch(dlUrl, {
          method: "GET",
          credentials: "same-origin",
          headers,
        });
        if (!res.ok) {
          const errData = await res.json().catch(() => ({}));
          setMsg(esc(errData.error || "Não foi possível baixar a gravação do cofre."), true);
          return;
        }
        const blob = await res.blob();
        const mime = res.headers.get("content-type") || blob.type || "application/octet-stream";
        const ext = mime.includes("mp4")
          ? mime.startsWith("video/")
            ? "mp4"
            : "m4a"
          : mime.includes("ogg")
            ? "ogg"
            : "webm";
        const objUrl = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = objUrl;
        a.download = `openride-${config.bookingId}-${recordingId}.${ext}`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(objUrl), 2500);
      } catch {
        setMsg("Erro de rede ao baixar gravação do cofre.", true);
      } finally {
        if (btn) btn.disabled = false;
      }
    }

    function downloadLocal(recordingId) {
      const local = state.localBlobs.get(recordingId);
      if (!local?.blob) return;
      const url = URL.createObjectURL(local.blob);
      const ext = local.mimeType.includes("mp4")
        ? local.mimeType.startsWith("video/")
          ? "mp4"
          : "m4a"
        : local.mimeType.includes("ogg")
          ? "ogg"
          : "webm";
      const a = document.createElement("a");
      a.href = url;
      a.download = `openride-${config.bookingId}-${recordingId}.${ext}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 2000);
    }

    async function deleteRecording(recordingId, btn) {
      if (btn) btn.disabled = true;
      try {
        const res = await fetch(`${apiBase()}/${encodeURIComponent(recordingId)}?role=${encodeURIComponent(config.role)}`, {
          method: "DELETE",
          credentials: "same-origin",
          headers: config.cancelToken ? { "x-openride-booking-token": config.cancelToken } : {},
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          setMsg(esc(data.error || "Não foi possível excluir gravação."), true);
          return;
        }
        state.localBlobs.delete(recordingId);
        await clearChunksFromIdb(recordingId);
        setMsg(`<span class="ok">Gravação removida e arquivo do cofre expurgado (LGPD).</span>`);
        await refreshFromServer();
      } finally {
        if (btn) btn.disabled = false;
      }
    }

    function renderBody() {
      const driveRole = config.role === "passenger" ? "passenger_drive" : "driver_drive";
      const nextParam = encodeURIComponent(config.nextUrl || location.pathname);
      const otherActive =
        config.role === "passenger"
          ? Boolean(state.recordingStatus?.driverActive)
          : Boolean(state.recordingStatus?.passengerActive);
      const otherBanner = otherActive
        ? `<div class="notice-box" style="margin-bottom:8px;font-size:0.8rem;">🎙️ <strong>Transparência:</strong> A outra parte ativou uma gravação de segurança nesta viagem (cada parte acessa exclusivamente suas próprias gravações).</div>`
        : "";

      const driveBar = state.googleOAuthEnabled
        ? state.googleDriveConnected
          ? `<span class="pill" style="font-size:0.72rem;">☁️ Google Drive Conectado (Pasta OpenRide Segurança)</span>`
          : `<a class="btn secondary small" style="width:auto;margin:0;font-size:0.78rem;" href="/api/auth/google/start?role=${driveRole}&amp;next=${nextParam}">☁️ Conectar Meu Google Drive (Opcional)</a>`
        : "";

      const listHtml =
        state.serverRecordings.length === 0
          ? `<div class="muted" style="font-size:0.8rem;">Nenhuma gravação registrada por você nesta corrida.</div>`
          : state.serverRecordings
              .map((r) => {
                const local = state.localBlobs.get(r.recordingId);
                const shaShort = r.manifestSha256 ? `${r.manifestSha256.slice(0, 12)}…` : "pendente";
                const kindLabel =
                  r.mediaKind === "video"
                    ? "🎥 Vídeo + Áudio"
                    : r.mediaKind === "external"
                      ? "📼 Arquivo/Dashcam Selado"
                      : "🎙️ Áudio";
                const statusBadge =
                  r.status === "UPLOADED_DRIVE"
                    ? "☁️ No Google Drive"
                    : r.status === "UPLOADED_VAULT"
                      ? "🔒 No Cofre 7d"
                      : r.status === "SEALED"
                        ? "✓ Selado SHA-256"
                        : r.status === "PURGED"
                          ? "Excluído"
                          : "● Gravando";
                const holdBadge = r.legalHold ? ` · <strong style="color:var(--red,#ef4444);">Retenção SOS</strong>` : "";
                const isOrphanRecording =
                  r.status === "RECORDING" && (!state.recording || state.recordingId !== r.recordingId);
                const orphanChunks = state.orphanChunkCounts.get(r.recordingId) || 0;
                const btns = [];
                if (isOrphanRecording && orphanChunks > 0) {
                  btns.push(`<button type="button" class="green small" style="width:auto;margin:0;" data-srec-op="recover-orphan" data-rec-id="${esc(r.recordingId)}">♻️ Recuperar &amp; Selar (${orphanChunks} blocos)</button>`);
                }
                if (local?.blob) {
                  btns.push(`<button type="button" class="secondary small" style="width:auto;margin:0;" data-srec-op="download-local" data-rec-id="${esc(r.recordingId)}">⬇️ Baixar</button>`);
                  if (!r.hasVaultCopy && r.status !== "PURGED") {
                    btns.push(`<button type="button" class="secondary small" style="width:auto;margin:0;" data-srec-op="upload-vault" data-rec-id="${esc(r.recordingId)}">🔒 Cofre 7d</button>`);
                  }
                }
                if (r.hasVaultCopy && r.status !== "PURGED") {
                  btns.push(`<button type="button" class="secondary small" style="width:auto;margin:0;" data-srec-op="download-vault" data-rec-id="${esc(r.recordingId)}">⬇️ Baixar do Cofre</button>`);
                }
                if (state.googleOAuthEnabled && !r.driveFileId && r.status !== "PURGED" && (local?.blob || r.hasVaultCopy)) {
                  btns.push(`<button type="button" class="green small" style="width:auto;margin:0;" data-srec-op="upload-drive" data-rec-id="${esc(r.recordingId)}">☁️ Enviar p/ Drive</button>`);
                }
                if (r.driveWebUrl) {
                  btns.push(`<a class="btn secondary small" style="width:auto;margin:0;" href="${esc(r.driveWebUrl)}" target="_blank" rel="noopener">Abrir no Drive ↗</a>`);
                }
                if (r.status !== "PURGED" && !r.legalHold && (r.status !== "RECORDING" || isOrphanRecording)) {
                  btns.push(`<button type="button" class="danger small" style="width:auto;margin:0;" data-srec-op="delete" data-rec-id="${esc(r.recordingId)}">${isOrphanRecording ? "Descartar" : "Excluir"}</button>`);
                }
                return `<div style="padding:8px 10px;border:1px solid var(--border);border-radius:10px;background:var(--bg);display:grid;gap:6px;">
                  <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;flex-wrap:wrap;font-size:0.82rem;">
                    <strong>${kindLabel} · ${esc(statusBadge)}${holdBadge}</strong>
                    <span class="muted">${r.durationSec ? formatDuration(r.durationSec) + " · " : ""}${r.byteSize ? formatBytes(r.byteSize) + " · " : ""}SHA-256: <code>${esc(shaShort)}</code></span>
                  </div>
                  ${btns.length > 0 ? `<div style="display:flex;gap:6px;flex-wrap:wrap;">${btns.join("")}</div>` : ""}
                </div>`;
              })
              .join("");

      el.innerHTML = `
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:8px;">
          <strong style="font-size:0.94rem;">🎙️ Gravação de Segurança (Áudio, Vídeo ou Dashcam)</strong>
          ${driveBar}
        </div>
        ${otherBanner}
        <div class="muted" style="font-size:0.8rem;margin-bottom:8px;">
          Privacidade Local-First: grava no seu aparelho com selo criptográfico <strong>SHA-256</strong>. Opcionalmente, envie cópia criptografada para o <strong>Cofre 7 dias</strong> ou direto para sua pasta pessoal no <strong>Google Drive</strong>. A outra parte nunca acessa seus arquivos.
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
          ${
            state.recording
              ? `<button type="button" class="danger small" style="width:auto;margin:0;" data-srec-op="stop">⏹ Parar &amp; Selar SHA-256</button>`
              : `<button type="button" class="green small" style="width:auto;margin:0;" data-srec-op="start-audio">🎙️ Gravar Áudio</button>
                 <button type="button" class="secondary small" style="width:auto;margin:0;" data-srec-op="start-video">🎥 Gravar Vídeo + Áudio</button>
                 <label class="btn secondary small" style="width:auto;margin:0;cursor:pointer;display:inline-flex;align-items:center;gap:4px;">
                   📼 Selar Dashcam/Arquivo
                   <input type="file" accept="audio/*,video/*" data-srec-external-file style="display:none;" />
                 </label>`
          }
        </div>
        <div data-srec-timer style="font-size:0.82rem;font-weight:700;color:var(--red,#ef4444);margin-top:6px;"></div>
        <div data-srec-msg class="muted" style="font-size:0.8rem;margin-top:6px;"></div>
        <div style="display:grid;gap:6px;margin-top:8px;">${listHtml}</div>
      `;
    }

    el.addEventListener(
      "click",
      (ev) => {
        const btn = ev.target instanceof Element ? ev.target.closest("[data-srec-op]") : null;
        if (!btn) return;
        const op = btn.getAttribute("data-srec-op");
        const recId = btn.getAttribute("data-rec-id");
        if (op === "start-audio") void startRecording("audio");
        else if (op === "start-video") void startRecording("video");
        else if (op === "stop") stopRecording();
        else if (op === "recover-orphan" && recId) void recoverOrphanRecording(recId, btn);
        else if (op === "download-local" && recId) downloadLocal(recId);
        else if (op === "download-vault" && recId) void downloadFromVault(recId, btn);
        else if (op === "upload-vault" && recId) void uploadToVault(recId, btn);
        else if (op === "upload-drive" && recId) void uploadToDrive(recId, btn);
        else if (op === "delete" && recId) void deleteRecording(recId, btn);
      },
      { signal: listenerAbort.signal },
    );

    el.addEventListener(
      "change",
      (ev) => {
        const input = ev.target instanceof HTMLInputElement ? ev.target : null;
        if (!input || !input.hasAttribute("data-srec-external-file")) return;
        const file = input.files?.[0];
        if (file) void sealExternalFile(file);
        input.value = "";
      },
      { signal: listenerAbort.signal },
    );

    renderBody();
    void refreshFromServer();

    const controller = {
      refresh: refreshFromServer,
      wipeMemory: () => {
        if (state.recording) stopRecording();
        state.localBlobs.clear();
        state.orphanChunkCounts.clear();
        state.serverRecordings = [];
      },
      destroy: () => {
        activeControllers.delete(controller);
        listenerAbort.abort();
        if (state.recording) stopRecording();
        state.localBlobs.clear();
      },
    };
    activeControllers.add(controller);
    return controller;
  }

  window.openrideWipeSafetyLocalCache = wipeAllSafetyLocalCache;
  window.OpenRideSafetyRecorder = {
    mount: createSessionController,
    sha256Hex,
    wipeLocalCache: wipeAllSafetyLocalCache,
  };
})();
