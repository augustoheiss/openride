import type { SqliteScheduleLedger } from "@openride/mcp-driver-tools";
import type { LiveNotificationService } from "./live-notifications.js";

export interface RideMonitorTickReport {
  remindersSent: Array<{ bookingId: string; driverId: string; window: "t30" | "t10" }>;
  staleGpsBookings: Array<{ bookingId: string; driverId: string; staleSeconds: number }>;
}

export interface RideLifecycleMonitorHandle {
  runTick: (nowMs?: number) => Promise<RideMonitorTickReport>;
  isGpsStale: (driverId: string, bookingId: string, nowMs?: number) => boolean;
  stop: () => void;
}

const STALE_GPS_THRESHOLD_MS = 180_000; // 3 minutes without GPS update during IN_PROGRESS

/**
 * Wave 21 — Background Monitor for Scheduled & Active Rides.
 * - Sends deduplicated T-30min and T-10min Web Push & SSE reminders for upcoming CONFIRMED bookings.
 * - Detects stale GPS (>3 min without position update) during IN_PROGRESS rides and publishes a live alert.
 */
export function startRideLifecycleMonitor(input: {
  sharedLedger: SqliteScheduleLedger;
  liveNotifications: LiveNotificationService;
  onTrackingChanged: (driverId: string, bookingId: string) => void;
  onSweepExpiredShareStreams?: (nowMs: number) => void;
  nowFn?: () => Date;
  intervalMs?: number;
}): RideLifecycleMonitorHandle {
  const sentReminders = new Set<string>();
  const alertedStaleGps = new Set<string>();
  const nowFn = input.nowFn ?? (() => new Date());

  const runTick = async (nowMs: number = nowFn().getTime()): Promise<RideMonitorTickReport> => {
    const report: RideMonitorTickReport = {
      remindersSent: [],
      staleGpsBookings: [],
    };
    const active = input.sharedLedger.listActiveConfirmedOrRunningBookings();

    for (const item of active) {
      const bookingId = item.slot.bookingId;
      if (!bookingId) continue;
      const driverId = item.slot.driverId;
      const liveStatus = item.tracking?.liveStatus ?? "CONFIRMED";
      const startMs = Date.parse(item.slot.startAtIso);

      // 1. Scheduled ride reminders (T-30 min and T-10 min) while still CONFIRMED
      if (liveStatus === "CONFIRMED" && Number.isFinite(startMs)) {
        const minsUntilStart = (startMs - nowMs) / 60_000;
        let windowTag: "t30" | "t10" | null = null;
        if (minsUntilStart > 0 && minsUntilStart <= 12) {
          windowTag = "t10";
        } else if (minsUntilStart > 12 && minsUntilStart <= 32) {
          windowTag = "t30";
        }

        if (windowTag) {
          const dedupeKey = `${driverId}:${bookingId}:${windowTag}`;
          if (!sentReminders.has(dedupeKey)) {
            sentReminders.add(dedupeKey);
            const minsLabel = windowTag === "t10" ? "em ~10 minutos" : "em ~30 minutos";
            const pickupLabel = item.tracking?.pickupLabel || "local combinado";
            await Promise.all([
              input.liveNotifications
                .publish({
                  ownerType: "driver",
                  ownerId: driverId,
                  category: "ride_reminder",
                  title: `Lembrete de corrida agendada (${minsLabel})`,
                  body: `Sua corrida agendada (embarque: ${pickupLabel}) começa ${minsLabel}. Toque em "A caminho" ao sair.`,
                  url: "/meu-painel",
                  badge: "AGENDA",
                  pushTag: `openride-rem-${bookingId}-${windowTag}`,
                  metadata: { bookingId, driverId, window: windowTag },
                })
                .catch(() => undefined),
              input.liveNotifications
                .publish({
                  ownerType: "passenger_booking",
                  ownerId: `${driverId}:${bookingId}`,
                  category: "ride_reminder",
                  title: `Sua corrida começa ${minsLabel}`,
                  body: `Prepare-se no embarque (${pickupLabel}) com seu PIN de embarque de 4 dígitos em mãos.`,
                  url: "/book",
                  badge: "AGENDA",
                  pushTag: `openride-pax-rem-${bookingId}-${windowTag}`,
                  metadata: { bookingId, driverId, window: windowTag },
                })
                .catch(() => undefined),
            ]);
            report.remindersSent.push({ bookingId, driverId, window: windowTag });
          }
        }
      }

      // 2. Stale GPS watchdog during IN_PROGRESS rides
      const staleKey = `${driverId}:${bookingId}`;
      if (liveStatus === "IN_PROGRESS" && item.tracking) {
        const lastUpdateMs = Date.parse(item.tracking.updatedAtIso);
        if (Number.isFinite(lastUpdateMs) && nowMs - lastUpdateMs > STALE_GPS_THRESHOLD_MS) {
          const staleSeconds = Math.round((nowMs - lastUpdateMs) / 1000);
          report.staleGpsBookings.push({ bookingId, driverId, staleSeconds });
          if (!alertedStaleGps.has(staleKey)) {
            alertedStaleGps.add(staleKey);
            await input.liveNotifications
              .publish({
                ownerType: "passenger_booking",
                ownerId: `${driverId}:${bookingId}`,
                category: "ride_gps_stale",
                title: "Sinal de GPS sem atualização",
                body: `O GPS do motorista não atualiza há ${Math.round(staleSeconds / 60)} min. Você pode verificar o chat ou usar o botão SOS se precisar.`,
                url: "/book",
                badge: "GPS",
                pushTag: `openride-gps-stale-${bookingId}`,
                metadata: { bookingId, driverId, staleSeconds },
              })
              .catch(() => undefined);
            input.onTrackingChanged(driverId, bookingId);
          }
        } else if (alertedStaleGps.has(staleKey)) {
          alertedStaleGps.delete(staleKey);
        }
      } else if (alertedStaleGps.has(staleKey)) {
        alertedStaleGps.delete(staleKey);
      }
    }

    // Bound memory of dedupe sets
    if (sentReminders.size > 5000) sentReminders.clear();
    if (alertedStaleGps.size > 2000) alertedStaleGps.clear();

    // RT-P2-3: Actively close expired `/track/:shareToken/stream` SSE connections (>30m post-terminal without SOS)
    try {
      input.onSweepExpiredShareStreams?.(nowMs);
    } catch {
      // Best-effort SSE housekeeping
    }

    return report;
  };

  const isGpsStale = (
    driverId: string,
    bookingId: string,
    nowMs: number = nowFn().getTime(),
  ): boolean => {
    const tracking = input.sharedLedger.getBookingTracking(driverId, bookingId);
    if (!tracking || tracking.liveStatus !== "IN_PROGRESS") return false;
    const lastMs = Date.parse(tracking.updatedAtIso);
    if (!Number.isFinite(lastMs)) return false;
    return nowMs - lastMs > STALE_GPS_THRESHOLD_MS;
  };

  const intervalMs = Math.max(10_000, input.intervalMs ?? 60_000);
  const timer = setInterval(() => {
    void runTick().catch(() => undefined);
  }, intervalMs);
  timer.unref();

  return {
    runTick,
    isGpsStale,
    stop: () => {
      clearInterval(timer);
    },
  };
}
