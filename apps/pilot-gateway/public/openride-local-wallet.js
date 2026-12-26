import {
  computeWalletSummaryFromData,
  createDefaultFinanceGoals,
  createDefaultVehicleProfile,
  exportFinanceCsv,
  parseFinanceCsvImport,
  toLocalYmd,
} from "/vendor/finance-engine/browser.js";

const DB_NAME = "openride_local_wallet_v1";
const DB_VERSION = 1;
const GPS_SESSION_IDLE_MS = 15 * 60_000;

let dbPromise = null;

function openDb() {
  if (dbPromise) return dbPromise;
  dbPromise = new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains("entries")) {
        const s = db.createObjectStore("entries", { keyPath: "entryId" });
        s.createIndex("by_driver", "driverId", { unique: false });
      }
      if (!db.objectStoreNames.contains("sessions")) {
        const s = db.createObjectStore("sessions", { keyPath: "sessionId" });
        s.createIndex("by_driver", "driverId", { unique: false });
      }
      if (!db.objectStoreNames.contains("goals")) {
        db.createObjectStore("goals", { keyPath: "driverId" });
      }
      if (!db.objectStoreNames.contains("vehicles")) {
        db.createObjectStore("vehicles", { keyPath: "driverId" });
      }
      if (!db.objectStoreNames.contains("meta")) {
        db.createObjectStore("meta", { keyPath: "driverId" });
      }
    };
    req.onsuccess = () => {
      const db = req.result;
      db.onversionchange = () => {
        db.close();
        dbPromise = null;
      };
      db.onclose = () => {
        dbPromise = null;
      };
      resolve(db);
    };
    req.onerror = () => {
      dbPromise = null;
      reject(req.error || new Error("Falha ao abrir IndexedDB local."));
    };
    req.onblocked = () => {
      dbPromise = null;
    };
  });
  return dbPromise;
}

function idbReq(req) {
  return new Promise((resolve, reject) => {
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error || new Error("Erro IndexedDB."));
  });
}

function waitTx(tx) {
  return new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error || new Error("Falha na transação IndexedDB."));
    tx.onabort = () => reject(tx.error || new Error("Transação IndexedDB abortada."));
  });
}

function makeLocalId(prefix) {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return `${prefix}_${crypto.randomUUID().replace(/-/g, "").slice(0, 14)}`;
  }
  return `${prefix}_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`;
}

async function listByDriver(storeName, driverId) {
  const db = await openDb();
  const tx = db.transaction(storeName, "readonly");
  const idx = tx.objectStore(storeName).index("by_driver");
  return (await idbReq(idx.getAll(driverId))) || [];
}

async function getOne(storeName, key) {
  const db = await openDb();
  const tx = db.transaction(storeName, "readonly");
  return (await idbReq(tx.objectStore(storeName).get(key))) || null;
}

async function putOne(storeName, record) {
  const db = await openDb();
  const tx = db.transaction(storeName, "readwrite");
  const done = waitTx(tx);
  tx.objectStore(storeName).put(record);
  await done;
  return record;
}

async function deleteOne(storeName, key) {
  const db = await openDb();
  const tx = db.transaction(storeName, "readwrite");
  const done = waitTx(tx);
  tx.objectStore(storeName).delete(key);
  await done;
}

async function getGoals(driverId) {
  const existing = await getOne("goals", driverId);
  return existing || createDefaultFinanceGoals(driverId);
}

async function saveGoals(driverId, patch) {
  const cur = await getGoals(driverId);
  const next = {
    ...cur,
    ...patch,
    driverId,
    updatedAtIso: new Date().toISOString(),
  };
  await putOne("goals", next);
  return next;
}

async function getVehicle(driverId) {
  const existing = await getOne("vehicles", driverId);
  return existing || createDefaultVehicleProfile(driverId);
}

async function saveVehicle(driverId, patch) {
  const cur = await getVehicle(driverId);
  const next = {
    ...cur,
    ...patch,
    driverId,
    updatedAtIso: new Date().toISOString(),
  };
  await putOne("vehicles", next);
  return next;
}

async function getMeta(driverId) {
  return (await getOne("meta", driverId)) || { driverId, lastBackupAtIso: null, lastRideFeedSyncIso: null };
}

async function patchMeta(driverId, patch) {
  const cur = await getMeta(driverId);
  return putOne("meta", { ...cur, ...patch, driverId });
}

async function upsertEntry(driverId, input, nowIso = new Date().toISOString()) {
  const db = await openDb();
  const tx = db.transaction("entries", "readwrite");
  const done = waitTx(tx);
  const store = tx.objectStore("entries");
  const idx = store.index("by_driver");
  const entries = (await idbReq(idx.getAll(driverId))) || [];
  let existing = null;
  if (input.sourceRef) {
    existing =
      entries.find((e) => e.sourceRef === input.sourceRef || e.entryId === input.sourceRef) || null;
  }
  if (!existing && input.entryId) {
    existing = entries.find((e) => e.entryId === input.entryId) || null;
  }
  const entry = {
    entryId: existing ? existing.entryId : (input.entryId || makeLocalId("lfin")),
    driverId,
    entryType: input.entryType,
    category: String(input.category || "Geral").trim().slice(0, 80),
    amountCents: Math.max(0, Math.round(Number(input.amountCents || 0))),
    date: String(input.date || toLocalYmd(Date.now())).slice(0, 10),
    occurredAtIso: input.occurredAtIso || undefined,
    description: input.description ? String(input.description).trim().slice(0, 240) : undefined,
    tripKm: typeof input.tripKm === "number" && Number.isFinite(input.tripKm) ? input.tripKm : undefined,
    deadheadKm:
      typeof input.deadheadKm === "number" && Number.isFinite(input.deadheadKm) ? input.deadheadKm : undefined,
    durationMin:
      typeof input.durationMin === "number" && Number.isFinite(input.durationMin)
        ? input.durationMin
        : undefined,
    estimatedCostCents:
      typeof input.estimatedCostCents === "number" && Number.isFinite(input.estimatedCostCents)
        ? Math.round(input.estimatedCostCents)
        : undefined,
    odometerKm:
      typeof input.odometerKm === "number" && Number.isFinite(input.odometerKm) ? input.odometerKm : undefined,
    liters: typeof input.liters === "number" && Number.isFinite(input.liters) ? input.liters : undefined,
    periodStart: input.periodStart || undefined,
    periodEnd: input.periodEnd || undefined,
    source: input.source || "manual",
    sourceRef: input.sourceRef || existing?.sourceRef || undefined,
    createdAtIso: existing ? existing.createdAtIso : nowIso,
    updatedAtIso: nowIso,
  };
  store.put(entry);
  await done;
  return entry;
}

async function deleteEntry(driverId, entryId) {
  const existing = await getOne("entries", entryId);
  if (!existing || existing.driverId !== driverId) return false;
  await deleteOne("entries", entryId);
  return true;
}

async function syncRideFeed(driverId, rides) {
  const goals = await getGoals(driverId);
  const nowIso = new Date().toISOString();
  let synced = 0;
  for (const r of rides || []) {
    if (!r || !r.bookingId) continue;
    const occurredAtIso = r.completedAtIso || nowIso;
    const dateYmd = toLocalYmd(Date.parse(occurredAtIso) || Date.now(), goals.timezone);
    await upsertEntry(
      driverId,
      {
        entryType: "revenue",
        category: "Corrida OpenRide",
        amountCents: Math.max(0, Math.round(Number(r.fareCents || 0))),
        date: dateYmd,
        occurredAtIso,
        description: `Reserva ${r.bookingId} (${r.paymentMode || "pix_on_pickup"})`,
        tripKm: typeof r.tripKm === "number" ? r.tripKm : undefined,
        deadheadKm: typeof r.deadheadKm === "number" ? r.deadheadKm : undefined,
        durationMin: typeof r.durationMin === "number" ? r.durationMin : undefined,
        estimatedCostCents: typeof r.estimatedCostCents === "number" ? r.estimatedCostCents : undefined,
        source: "openride_booking",
        sourceRef: `booking:${r.bookingId}`,
      },
      nowIso,
    );
    synced += 1;

    if (typeof r.referralCreditCents === "number" && r.referralCreditCents > 0 && r.viaHandoffFromDriverId) {
      await upsertEntry(
        driverId,
        {
          entryType: "partner_out",
          category: "Crédito Handoff Pago",
          amountCents: Math.round(r.referralCreditCents),
          date: dateYmd,
          occurredAtIso,
          description: `Repasse de indicação para ${r.viaHandoffFromDriverId} (${r.bookingId})`,
          source: "openride_handoff",
          sourceRef: `handoff_out:${r.bookingId}`,
        },
        nowIso,
      );
    }
  }
  await patchMeta(driverId, { lastRideFeedSyncIso: nowIso });
  return { synced };
}

async function recordManualSession(driverId, input) {
  const startMs = Date.parse(input.startedAtIso);
  const endMs = Date.parse(input.endedAtIso);
  if (!Number.isFinite(startMs) || !Number.isFinite(endMs) || endMs <= startMs) {
    throw new Error("Fim do turno deve ser posterior ao início.");
  }
  const durationMinutes = Math.max(1, Math.round((endMs - startMs) / 60_000));
  const rec = {
    sessionId: makeLocalId("lws"),
    driverId,
    startedAtIso: new Date(startMs).toISOString(),
    endedAtIso: new Date(endMs).toISOString(),
    lastHeartbeatAtIso: new Date(endMs).toISOString(),
    durationMinutes,
    source: "manual",
    notes: input.notes ? String(input.notes).trim().slice(0, 240) : undefined,
  };
  await putOne("sessions", rec);
  return rec;
}

async function touchLocalGpsSession(driverId, nowIso = new Date().toISOString()) {
  const nowMs = Date.parse(nowIso) || Date.now();
  const sessions = await listByDriver("sessions", driverId);
  const open = sessions
    .filter((s) => s.source === "gps_auto" && !s.endedAtIso)
    .sort((a, b) => Date.parse(b.startedAtIso) - Date.parse(a.startedAtIso))[0];

  if (open) {
    const lastMs = Date.parse(open.lastHeartbeatAtIso || open.startedAtIso);
    if (nowMs - lastMs <= GPS_SESSION_IDLE_MS) {
      open.lastHeartbeatAtIso = new Date(nowMs).toISOString();
      open.durationMinutes = Math.max(1, Math.round((nowMs - Date.parse(open.startedAtIso)) / 60_000));
      await putOne("sessions", open);
      return open;
    }
    // Close stale previous shift at its last heartbeat
    open.endedAtIso = open.lastHeartbeatAtIso;
    open.durationMinutes = Math.max(1, Math.round((lastMs - Date.parse(open.startedAtIso)) / 60_000));
    await putOne("sessions", open);
  }

  const created = {
    sessionId: makeLocalId("lws"),
    driverId,
    startedAtIso: new Date(nowMs).toISOString(),
    endedAtIso: undefined,
    lastHeartbeatAtIso: new Date(nowMs).toISOString(),
    durationMinutes: 1,
    source: "gps_auto",
    notes: "Turno GPS local-first",
  };
  await putOne("sessions", created);
  return created;
}

async function closeLocalGpsSession(driverId, nowIso = new Date().toISOString()) {
  const nowMs = Date.parse(nowIso) || Date.now();
  const sessions = await listByDriver("sessions", driverId);
  const open = sessions.filter((s) => s.source === "gps_auto" && !s.endedAtIso);
  for (const s of open) {
    const startMs = Date.parse(s.startedAtIso) || nowMs;
    const lastHbMs = Date.parse(s.lastHeartbeatAtIso || s.startedAtIso) || startMs;
    // Cap runaway idle shifts at last heartbeat + idle window so closing hours later never inflates R$/hora denominator
    const cappedNowMs = Math.min(nowMs, lastHbMs + GPS_SESSION_IDLE_MS);
    const endMs = Math.max(cappedNowMs, startMs + 60_000);
    s.endedAtIso = new Date(endMs).toISOString();
    s.lastHeartbeatAtIso = s.endedAtIso;
    s.durationMinutes = Math.max(1, Math.round((endMs - startMs) / 60_000));
    await putOne("sessions", s);
  }
}

async function computeSummary(driverId, opts = {}) {
  const [entries, sessions, goals, vehicle] = await Promise.all([
    listByDriver("entries", driverId),
    listByDriver("sessions", driverId),
    getGoals(driverId),
    getVehicle(driverId),
  ]);
  entries.sort((a, b) => {
    if (a.date !== b.date) return b.date.localeCompare(a.date);
    return (b.createdAtIso || "").localeCompare(a.createdAtIso || "");
  });
  return computeWalletSummaryFromData({
    driverId,
    entries,
    sessions,
    goals,
    vehicle,
    period: opts.period || "month",
    anchorDate: opts.anchorDate || undefined,
    from: opts.from || undefined,
    to: opts.to || undefined,
    policyOperatingCostPerKmCents: opts.policyOperatingCostPerKmCents,
    nowMs: Date.now(),
  });
}

async function exportCsv(driverId, format = "moeda_v3") {
  const [entries, goals, vehicle] = await Promise.all([
    listByDriver("entries", driverId),
    getGoals(driverId),
    getVehicle(driverId),
  ]);
  const nowIso = new Date().toISOString();
  const exported = exportFinanceCsv({
    format,
    driverId,
    entries,
    goals,
    vehicle,
    exportedAtIso: nowIso,
  });
  await patchMeta(driverId, { lastBackupAtIso: nowIso });
  return exported;
}

async function importCsv(driverId, csvText) {
  const decoded = parseFinanceCsvImport(csvText);
  const nowIso = new Date().toISOString();
  let importedCount = 0;
  for (const item of decoded.entries) {
    await upsertEntry(driverId, item, nowIso);
    importedCount += 1;
  }
  if (decoded.goals) {
    await saveGoals(driverId, decoded.goals);
  }
  return {
    ok: true,
    detectedFormat: decoded.detectedFormat,
    importedCount,
    skippedRows: decoded.skippedRows,
    importedGoals: Boolean(decoded.goals),
  };
}

async function exportSnapshot(driverId) {
  const [entries, sessions, goals, vehicle] = await Promise.all([
    listByDriver("entries", driverId),
    listByDriver("sessions", driverId),
    getGoals(driverId),
    getVehicle(driverId),
  ]);
  return {
    entries: entries.map((e) => ({
      entryId: e.entryId,
      entryType: e.entryType,
      category: e.category,
      amountCents: e.amountCents,
      date: e.date,
      occurredAtIso: e.occurredAtIso,
      description: e.description,
      tripKm: e.tripKm,
      deadheadKm: e.deadheadKm,
      durationMin: e.durationMin,
      estimatedCostCents: e.estimatedCostCents,
      odometerKm: e.odometerKm,
      liters: e.liters,
      periodStart: e.periodStart,
      periodEnd: e.periodEnd,
      source: e.source,
      sourceRef: e.sourceRef || e.entryId,
    })),
    sessions: sessions
      .filter((s) => s.endedAtIso && Date.parse(s.endedAtIso) > Date.parse(s.startedAtIso))
      .map((s) => ({
        startedAtIso: s.startedAtIso,
        endedAtIso: s.endedAtIso,
        notes: s.notes,
      })),
    goals: {
      timezone: goals.timezone,
      monthlyRevenueTargetCents: goals.monthlyRevenueTargetCents,
      monthlySurvivalExpenseCents: goals.monthlySurvivalExpenseCents,
      dailyTargetCents: goals.dailyTargetCents,
      weeklyTargetCents: goals.weeklyTargetCents,
      weeklyGoalOverrides: goals.weeklyGoalOverrides || {},
      hourlyTargetCents: goals.hourlyTargetCents,
      reserveTargetCents: goals.reserveTargetCents,
      workingDaysPerMonth: goals.workingDaysPerMonth,
    },
    vehicle: {
      label: vehicle.label,
      purchasePriceCents: vehicle.purchasePriceCents,
      vehicleAgeYears: vehicle.vehicleAgeYears,
      odometerKm: vehicle.odometerKm,
      monthlyKm: vehicle.monthlyKm,
      fuelEfficiencyKmPerLiter: vehicle.fuelEfficiencyKmPerLiter,
      fuelPriceCentsPerLiter: vehicle.fuelPriceCentsPerLiter,
      annualInsuranceCents: vehicle.annualInsuranceCents,
      annualIpvaLicensingCents: vehicle.annualIpvaLicensingCents,
      maintenanceBaseCentsPerKm: vehicle.maintenanceBaseCentsPerKm,
      tiresAndWashCentsPerKm: vehicle.tiresAndWashCentsPerKm,
      annualDepreciationPct: vehicle.annualDepreciationPct,
    },
  };
}

async function importSnapshot(driverId, snapshot) {
  const nowIso = new Date().toISOString();
  if (snapshot.goals) await saveGoals(driverId, snapshot.goals);
  if (snapshot.vehicle) await saveVehicle(driverId, snapshot.vehicle);
  for (const e of snapshot.entries || []) {
    await upsertEntry(driverId, e, nowIso);
  }
  const existingSessions = await listByDriver("sessions", driverId);
  const existingKeys = new Set(existingSessions.map((s) => `${s.startedAtIso}|${s.endedAtIso || ""}`));
  for (const s of snapshot.sessions || []) {
    if (!s.startedAtIso || !s.endedAtIso) continue;
    const key = `${s.startedAtIso}|${s.endedAtIso}`;
    if (existingKeys.has(key)) continue;
    try {
      await recordManualSession(driverId, s);
      existingKeys.add(key);
    } catch {
      // skip invalid
    }
  }
}

async function getStats(driverId) {
  const [entries, sessions, meta] = await Promise.all([
    listByDriver("entries", driverId),
    listByDriver("sessions", driverId),
    getMeta(driverId),
  ]);
  return {
    entryCount: entries.length,
    sessionCount: sessions.length,
    lastBackupAtIso: meta.lastBackupAtIso || null,
    lastRideFeedSyncIso: meta.lastRideFeedSyncIso || null,
  };
}

async function wipeDriverData(driverId) {
  if (!driverId) return;
  const db = await openDb();
  const tx = db.transaction(["entries", "sessions", "goals", "vehicles", "meta"], "readwrite");
  const done = waitTx(tx);
  const entryStore = tx.objectStore("entries");
  const sessionStore = tx.objectStore("sessions");
  const [entries, sessions] = await Promise.all([
    idbReq(entryStore.index("by_driver").getAll(driverId)),
    idbReq(sessionStore.index("by_driver").getAll(driverId)),
  ]);
  for (const e of entries || []) {
    entryStore.delete(e.entryId);
  }
  for (const s of sessions || []) {
    sessionStore.delete(s.sessionId);
  }
  tx.objectStore("goals").delete(driverId);
  tx.objectStore("vehicles").delete(driverId);
  tx.objectStore("meta").delete(driverId);
  await done;
}

window.OpenRideLocalWallet = {
  syncRideFeed,
  computeSummary,
  upsertEntry,
  deleteEntry,
  recordManualSession,
  touchLocalGpsSession,
  closeLocalGpsSession,
  getGoals,
  saveGoals,
  getVehicle,
  saveVehicle,
  exportCsv,
  importCsv,
  exportSnapshot,
  importSnapshot,
  getStats,
  wipeDriverData,
};

window.dispatchEvent(new CustomEvent("openride:local-wallet-ready"));
