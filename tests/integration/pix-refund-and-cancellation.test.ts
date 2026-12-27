import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { OsmBrazilGeocoder } from "@openride/mcp-driver-tools";
import {
  startPilotGateway,
  type RunningPilotGateway,
} from "../../apps/pilot-gateway/src/server.js";

const gateways: RunningPilotGateway[] = [];
const tempDirs: string[] = [];

afterEach(async () => {
  while (gateways.length > 0) {
    await gateways.pop()?.close();
  }
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

function createTmpDataDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "openride-o4-refund-"));
  tempDirs.push(dir);
  return dir;
}

function cookiePair(setCookie: string | null): string {
  if (!setCookie) throw new Error("Missing Set-Cookie");
  return setCookie.split(";")[0]!.trim();
}

async function registerDriverAndBook(
  gw: RunningPilotGateway,
  email: string,
  scheduledAtIso: string,
  paymentMethod: "pix_on_pickup" | "pix_api_prepaid",
) {
  const reg = await fetch(`${gw.url}/api/auth/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      displayName: "Driver Alpha SP",
      email,
      password: "SyntheticPassword#2026",
      city: "São Paulo",
      state: "SP",
      vehicleClass: "sedan",
      baseLocation: { lat: -23.5614, lng: -46.6559 },
      pixKey: "pix-synthetic-sp@example.com",
      termsAccepted: true,
      vehicleModel: "Toyota Corolla",
      vehicleColor: "Prata",
      vehiclePlate: "ABC1D23",
    }),
  });
  expect(reg.status).toBe(201);
  const cookie = cookiePair(reg.headers.get("set-cookie"));
  const { driver } = (await reg.json()) as { driver: { driverId: string } };

  const quoteRes = await fetch(`${gw.url}/api/public/quote`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      driverId: driver.driverId,
      passengerId: "pax-sp-01",
      pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Avenida Paulista, São Paulo" },
      dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Aeroporto de Congonhas (CGH)" },
      scheduledAtIso,
      allowHandoff: false,
    }),
  });
  expect(quoteRes.status).toBe(200);
  const quoteJson = (await quoteRes.json()) as {
    guestPassengerId?: string;
    response: { kind: string; quoteId: string; fareCents: number };
  };
  expect(quoteJson.response.kind).toBe("openride.quote_offer");

  const confirmRes = await fetch(`${gw.url}/api/public/confirm`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      quoteId: quoteJson.response.quoteId,
      passengerId: quoteJson.guestPassengerId,
      paymentMethod,
    }),
  });
  expect(confirmRes.status).toBe(200);
  const confirmJson = (await confirmRes.json()) as {
    response: { kind: string; bookingId: string; fareCents: number; estimatedEndAtIso: string };
    passengerCancelToken: string;
  };
  expect(confirmJson.response.kind).toBe("openride.booking_receipt");
  expect(confirmJson.passengerCancelToken).toBeTruthy();

  return {
    driverId: driver.driverId,
    cookie,
    bookingId: confirmJson.response.bookingId,
    fareCents: confirmJson.response.fareCents,
    estimatedEndAtIso: confirmJson.response.estimatedEndAtIso,
    cancelToken: confirmJson.passengerCancelToken,
  };
}

describe("Onda 4 — Cancelamento Seguro, Estorno Pix BCB e2eid e Bloqueio Pós-Corrida", () => {
  it("handles prepaid Pix e2eid webhook, blocks wrong token (403), refunds automatically once, and handles insufficient funds retry", async () => {
    let fakeNow = new Date("2026-12-24T11:00:00Z");
    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: false,
      allowPixSimulatorFallback: true,
      now: () => fakeNow,
      port: 0,
      dataDir: createTmpDataDir(),
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
      pixWebhookSecret: "test-pix-webhook-secret-32-chars-minimum",
    });
    gateways.push(gw);

    const b1 = await registerDriverAndBook(
      gw,
      "driver-refund1@example.com",
      "2026-12-24T15:00:00Z",
      "pix_api_prepaid",
    );

    // 1. Spoofed Pix webhook without valid secret -> 401
    const badWh = await fetch(`${gw.url}/webhooks/pix`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-openride-pix-secret": "wrong-secret",
      },
      body: JSON.stringify({
        driverId: b1.driverId,
        bookingId: b1.bookingId,
        endToEndId: "E0000000020261224120000000000001",
        paidAmountCents: b1.fareCents,
      }),
    });
    expect(badWh.status).toBe(401);

    // 2. Valid Pix webhook records official e2eid -> paid_pix_api
    const okWh = await fetch(`${gw.url}/webhooks/pix`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-openride-pix-secret": gw.pixWebhookSecret,
      },
      body: JSON.stringify({
        driverId: b1.driverId,
        bookingId: b1.bookingId,
        endToEndId: "E0000000020261224120000000000001",
        paidAmountCents: b1.fareCents,
      }),
    });
    expect(okWh.status).toBe(200);

    // 3. Unauthorized cancellation attempt (wrong cancelToken) -> 403 Forbidden, 0 refunds
    const badCancel = await fetch(`${gw.url}/api/public/cancel`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        bookingId: b1.bookingId,
        driverId: b1.driverId,
        cancelToken: "forged-token-attempt",
      }),
    });
    expect(badCancel.status).toBe(403);
    expect(gw.paymentAdapter.simulator.refundCallsCount).toBe(0);

    // 4. Legitimate passenger cancellation in advance -> automatic 100% BCB Pix refund + slot freed!
    fakeNow = new Date("2026-12-24T11:00:00Z");
    const okCancel = await fetch(`${gw.url}/api/public/cancel`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        bookingId: b1.bookingId,
        driverId: b1.driverId,
        cancelToken: b1.cancelToken,
      }),
    });
    expect(okCancel.status).toBe(200);
    const cancelJson = (await okCancel.json()) as {
      response: {
        paymentStatus: string;
        refundRequired: boolean;
        refundAmountCents: number;
        refundId?: string;
        endToEndId?: string;
      };
    };
    expect(cancelJson.response.paymentStatus).toBe("refunded");
    expect(cancelJson.response.refundRequired).toBe(true);
    expect(cancelJson.response.refundAmountCents).toBe(b1.fareCents);
    expect(cancelJson.response.refundId).toMatch(/^RF[A-F0-9]{20}$/);
    expect(cancelJson.response.endToEndId).toBe("E0000000020261224120000000000001");
    expect(gw.paymentAdapter.simulator.refundCallsCount).toBe(1);

    // Driver slot must now be free again!
    const srv1 = gw.drivers.get(b1.driverId)!;
    expect(srv1.ledger.listActiveSlots(b1.driverId)).toHaveLength(0);

    // 5. Duplicate cancel attempt -> 409 Conflict, NEVER double refunds!
    fakeNow = new Date("2026-12-24T11:01:00Z");
    const dupCancel = await fetch(`${gw.url}/api/public/cancel`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        bookingId: b1.bookingId,
        driverId: b1.driverId,
        cancelToken: b1.cancelToken,
      }),
    });
    expect(dupCancel.status).toBe(409);
    expect(gw.paymentAdapter.simulator.refundCallsCount).toBe(1);

    // 6. Insufficient funds on driver Pix account -> marks refund_pending honestly, then retries cleanly!
    const b2 = await registerDriverAndBook(
      gw,
      "driver-refund2@example.com",
      "2026-12-25T15:00:00Z",
      "pix_api_prepaid",
    );
    await fetch(`${gw.url}/webhooks/pix`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-openride-pix-secret": gw.pixWebhookSecret,
      },
      body: JSON.stringify({
        driverId: b2.driverId,
        bookingId: b2.bookingId,
        endToEndId: "E0000000020261225120000000000002",
        paidAmountCents: b2.fareCents,
      }),
    });

    gw.paymentAdapter.simulator.setDriverInsufficientFunds(b2.driverId, true);
    const pendingCancel = await fetch(`${gw.url}/api/me/bookings/${b2.bookingId}/cancel`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: b2.cookie },
      body: JSON.stringify({ reason: "vehicle_maintenance" }),
    });
    expect(pendingCancel.status).toBe(200);
    const pendingJson = (await pendingCancel.json()) as {
      response: { paymentStatus: string };
    };
    expect(pendingJson.response.paymentStatus).toBe("refund_pending");

    // Once driver tops up balance, idempotent retry succeeds!
    gw.paymentAdapter.simulator.setDriverInsufficientFunds(b2.driverId, false);
    const retryRes = await fetch(`${gw.url}/api/me/bookings/${b2.bookingId}/retry-refund`, {
      method: "POST",
      headers: { Cookie: b2.cookie },
    });
    expect(retryRes.status).toBe(200);
    const retryJson = (await retryRes.json()) as { settlement: { paymentStatus: string } };
    expect(retryJson.settlement.paymentStatus).toBe("refunded");
  });

  it("SECURITY INVARIANT: strictly blocks cancellation and Pix refund AFTER ride completion or after ride start/end time", async () => {
    let fakeNow = new Date("2026-12-26T14:00:00Z");
    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: false,
      allowPixSimulatorFallback: true,
      now: () => fakeNow,
      port: 0,
      dataDir: createTmpDataDir(),
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
      pixWebhookSecret: "test-pix-webhook-secret-32-chars-minimum",
    });
    gateways.push(gw);

    // Scenario A: Driver marks ride COMPLETED -> BOTH passenger and driver are blocked (409) with 0 refunds!
    const completedRide = await registerDriverAndBook(
      gw,
      "driver-completed@example.com",
      "2026-12-26T15:00:00Z",
      "pix_api_prepaid",
    );
    await fetch(`${gw.url}/webhooks/pix`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-openride-pix-secret": gw.pixWebhookSecret,
      },
      body: JSON.stringify({
        driverId: completedRide.driverId,
        bookingId: completedRide.bookingId,
        endToEndId: "E0000000020261226120000000000003",
        paidAmountCents: completedRide.fareCents,
      }),
    });

    const completeRes = await fetch(
      `${gw.url}/api/me/bookings/${completedRide.bookingId}/complete`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: completedRide.cookie },
        body: JSON.stringify({}),
      },
    );
    expect(completeRes.status).toBe(200);

    // Passenger attempts post-completion cancellation -> 409 BOOKING_ALREADY_COMPLETED, 0 refund calls!
    fakeNow = new Date("2026-12-26T14:00:00Z");
    const paxAfterComplete = await fetch(`${gw.url}/api/public/cancel`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        bookingId: completedRide.bookingId,
        driverId: completedRide.driverId,
        cancelToken: completedRide.cancelToken,
      }),
    });
    expect(paxAfterComplete.status).toBe(409);
    const paxErr = (await paxAfterComplete.json()) as { code: string };
    expect(paxErr.code).toBe("BOOKING_ALREADY_COMPLETED");
    expect(gw.paymentAdapter.simulator.refundCallsCount).toBe(0);

    // Driver attempts post-completion cancellation -> 409 BOOKING_ALREADY_COMPLETED, 0 refund calls!
    const drvAfterComplete = await fetch(
      `${gw.url}/api/me/bookings/${completedRide.bookingId}/cancel`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: completedRide.cookie },
        body: JSON.stringify({ reason: "post_completion_attempt" }),
      },
    );
    expect(drvAfterComplete.status).toBe(409);
    expect(gw.paymentAdapter.simulator.refundCallsCount).toBe(0);

    // Scenario B: Driver forgot to click Complete, but ride end time already passed -> passenger STILL blocked!
    const endedRide = await registerDriverAndBook(
      gw,
      "driver-ended@example.com",
      "2026-12-27T15:00:00Z",
      "pix_api_prepaid",
    );
    await fetch(`${gw.url}/webhooks/pix`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-openride-pix-secret": gw.pixWebhookSecret,
      },
      body: JSON.stringify({
        driverId: endedRide.driverId,
        bookingId: endedRide.bookingId,
        endToEndId: "E0000000020261227120000000000004",
        paidAmountCents: endedRide.fareCents,
      }),
    });

    // Attempt cancel at ride start time -> 409 RIDE_ALREADY_STARTED
    fakeNow = new Date("2026-12-27T15:05:00Z");
    const paxAtStart = await fetch(`${gw.url}/api/public/cancel`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        bookingId: endedRide.bookingId,
        driverId: endedRide.driverId,
        cancelToken: endedRide.cancelToken,
      }),
    });
    expect(paxAtStart.status).toBe(409);
    expect(((await paxAtStart.json()) as { code: string }).code).toBe("RIDE_ALREADY_STARTED");
    expect(gw.paymentAdapter.simulator.refundCallsCount).toBe(0);

    // Attempt cancel after ride estimated end time -> 409 RIDE_ALREADY_ENDED
    fakeNow = new Date("2026-12-27T18:00:00Z");
    const paxAfterEnd = await fetch(`${gw.url}/api/public/cancel`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        bookingId: endedRide.bookingId,
        driverId: endedRide.driverId,
        cancelToken: endedRide.cancelToken,
      }),
    });
    expect(paxAfterEnd.status).toBe(409);
    expect(((await paxAfterEnd.json()) as { code: string }).code).toBe("RIDE_ALREADY_ENDED");
    expect(gw.paymentAdapter.simulator.refundCallsCount).toBe(0);

    // Scenario C: Live tracking status EN_ROUTE_PICKUP -> IN_PROGRESS + GPS update + passenger lock
    const badTrack = await fetch(
      `${gw.url}/api/public/booking-status/${endedRide.driverId}/${endedRide.bookingId}?token=wrong`,
    );
    expect(badTrack.status).toBe(403);

    const enRoute = await fetch(`${gw.url}/api/me/bookings/${endedRide.bookingId}/status`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: endedRide.cookie },
      body: JSON.stringify({ status: "EN_ROUTE_PICKUP" }),
    });
    expect(enRoute.status).toBe(200);

    const started = await fetch(`${gw.url}/api/me/bookings/${endedRide.bookingId}/status`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: endedRide.cookie },
      body: JSON.stringify({ status: "IN_PROGRESS", lat: -23.58, lng: -46.656, speedKmh: 44 }),
    });
    expect(started.status).toBe(200);

    const locUpdate = await fetch(`${gw.url}/api/me/bookings/${endedRide.bookingId}/location`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: endedRide.cookie },
      body: JSON.stringify({ lat: -23.601, lng: -46.6562, speedKmh: 48 }),
    });
    expect(locUpdate.status).toBe(200);

    const trackSnapRes = await fetch(
      `${gw.url}/api/public/booking-status/${endedRide.driverId}/${endedRide.bookingId}?token=${endedRide.cancelToken}`,
    );
    expect(trackSnapRes.status).toBe(200);
    const trackSnap = (await trackSnapRes.json()) as {
      liveStatus: string;
      driverPosition: { lat: number; lng: number; speedKmh: number };
    };
    expect(trackSnap.liveStatus).toBe("IN_PROGRESS");
    expect(trackSnap.driverPosition.lat).toBeCloseTo(-23.601, 3);
    expect(trackSnap.driverPosition.speedKmh).toBe(48);

    // Even with an early clock AND forged client timestamp, passenger cannot cancel once driver started IN_PROGRESS!
    fakeNow = new Date("2026-12-27T10:00:00Z");
    const paxWhileInProgress = await fetch(`${gw.url}/api/public/cancel`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        bookingId: endedRide.bookingId,
        driverId: endedRide.driverId,
        cancelToken: endedRide.cancelToken,
        cancelledAtIso: "2026-12-27T09:00:00Z",
      }),
    });
    expect(paxWhileInProgress.status).toBe(409);
    expect(((await paxWhileInProgress.json()) as { code: string }).code).toBe("RIDE_ALREADY_STARTED");
    expect(gw.paymentAdapter.simulator.refundCallsCount).toBe(0);
  });
});
