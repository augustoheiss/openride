import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { afterEach, describe, expect, it } from "vitest";
import {
  startPilotGateway,
  type RunningPilotGateway,
} from "../../apps/pilot-gateway/src/server.js";
import { backupSqliteDatabases } from "../../scripts/backup-sqlite.js";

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
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "openride-w7-"));
  tempDirs.push(dir);
  return dir;
}

function extractCookie(setCookie: string | null, name = "openride_session"): string {
  if (!setCookie) throw new Error(`Missing Set-Cookie for ${name}`);
  return setCookie.split(";")[0]!.trim();
}

const MINIMAL_PDF_BASE64 = Buffer.from("%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF", "utf-8").toString(
  "base64",
);

async function registerAndOptionallyApproveDriver(
  gw: RunningPilotGateway,
  reviewerCookie: string,
  input: {
    email: string;
    displayName: string;
    baseLat: number;
    baseLng: number;
    minFareCents: number;
    approve: boolean;
  },
) {
  const regRes = await fetch(`${gw.url}/api/auth/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      email: input.email,
      password: "DriverStrongPassword!2026",
      displayName: input.displayName,
      city: "São Paulo",
      state: "SP",
      vehicleClass: "sedan",
      baseLocation: { lat: input.baseLat, lng: input.baseLng },
      pricePerKmCents: 350,
      minFareCents: input.minFareCents,
      operatingCostPerKmCents: 120,
      minNetPerKmCents: 200,
      pixKey: input.email,
      hasEarDeclaration: true,
      hasAppInsuranceDeclaration: true,
      termsAccepted: true,
      vehicleModel: "Toyota Corolla",
      vehicleColor: "Prata",
      vehiclePlate: "ABC1D23",
    }),
  });
  expect(regRes.status).toBe(201);
  const cookie = extractCookie(regRes.headers.get("set-cookie"));
  const regData = (await regRes.json()) as { driver: { driverId: string } };
  const driverId = regData.driver.driverId;

  for (const kind of ["cnh_ear", "vehicle_crlv"] as const) {
    const uploadRes = await fetch(`${gw.url}/api/me/verification/documents`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({
        kind,
        dataBase64: MINIMAL_PDF_BASE64,
      }),
    });
    expect(uploadRes.status).toBe(201);
  }

  if (input.approve) {
    const approveRes = await fetch(`${gw.url}/api/admin/verifications/${driverId}/decision`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: reviewerCookie },
      body: JSON.stringify({
        decision: "APPROVED",
        cnhCategory: "B",
        cnhExpiresAtIso: "2029-12-31T23:59:59Z",
        earConfirmed: true,
        crlvConfirmed: true,
        appInsuranceConfirmed: true,
        verificationMethod: "cdt_vio_manual",
      }),
    });
    expect(approveRes.status).toBe(200);
  }

  return { driverId, cookie };
}

describe("Onda 7 — Pedido Aberto (Corrida Avulsa com Faixa de Preço [mín, máx])", () => {
  it("handles 0-driver creation, KYC 403 gate, encrypted contact privacy, floor warning, conflict revert, atomic first-accept and backup", async () => {
    const dataDir = createTmpDataDir();
    const fakeNow = new Date("2026-12-15T12:00:00.000Z");
    const reviewerPassword = "StrongReviewerW7!2026";
    const strongSecret = "w7-secret-minimum-32-chars-0123456789abcdef";

    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: true,
      port: 0,
      dataDir,
      networkSecret: strongSecret,
      pixWebhookSecret: strongSecret,
      reviewerPassword,
      kycVaultKey: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      strictProductionSecrets: true,
      startFleetSimulator: false,
      now: () => fakeNow,
    });
    gateways.push(gw);

    // 1. With ZERO drivers registered, passenger creates an Open Ride Request
    const secretContact = "+55 11 55501-0199";
    const createRes = await fetch(`${gw.url}/api/public/open-requests`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        passengerId: "pax_open_w7_01",
        passengerName: "Participant A",
        passengerContact: secretContact,
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Av Paulista" },
        dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Congonhas" },
        scheduledAtIso: "2026-12-15T15:00:00.000Z",
        minPriceCents: 1500,
        maxPriceCents: 2200,
        notes: "1 mala media",
      }),
    });
    expect(createRes.status).toBe(201);
    const created = (await createRes.json()) as {
      ok: boolean;
      passengerToken: string;
      request: {
        requestId: string;
        status: string;
        hasContact: boolean;
        minPriceCents: number;
        maxPriceCents: number;
        passengerContact?: string;
      };
    };
    expect(created.ok).toBe(true);
    expect(created.request.status).toBe("OPEN");
    expect(created.request.hasContact).toBe(true);
    expect(created.request.passengerContact).toBeUndefined();
    expect(created.passengerToken).toMatch(/^[a-f0-9]{64}$/);

    // Verify contact is encrypted at rest inside open-requests.sqlite
    const rawDb = new DatabaseSync(path.join(dataDir, "db", "open-requests.sqlite"), {
      readOnly: true,
    });
    try {
      const storedRow = rawDb
        .prepare(`SELECT passenger_contact_enc FROM open_ride_requests WHERE request_id = ?`)
        .get(created.request.requestId) as { passenger_contact_enc: string };
      expect(storedRow.passenger_contact_enc.startsWith("enc:v1:")).toBe(true);
      expect(storedRow.passenger_contact_enc).not.toContain(secretContact);
    } finally {
      rawDb.close();
    }

    // 2. Reviewer logs in; register 1 unverified driver + 2 verified drivers
    const revLogin = await fetch(`${gw.url}/api/admin/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: reviewerPassword }),
    });
    expect(revLogin.status).toBe(200);
    const revCookie = extractCookie(revLogin.headers.get("set-cookie"), "openride_reviewer_session");

    const pendingDriver = await registerAndOptionallyApproveDriver(gw, revCookie, {
      email: "pending-w7@example.com",
      displayName: "Driver Pending",
      baseLat: -23.561,
      baseLng: -46.655,
      minFareCents: 3000,
      approve: false,
    });
    const driverA = await registerAndOptionallyApproveDriver(gw, revCookie, {
      email: "driver-a-w7@example.com",
      displayName: "Driver Alpha",
      baseLat: -23.5614,
      baseLng: -46.6559,
      minFareCents: 4000, // deliberately higher than maxPriceCents=2200 to test belowFloor warning + free acceptance!
      approve: true,
    });
    const driverB = await registerAndOptionallyApproveDriver(gw, revCookie, {
      email: "driver-b-w7@example.com",
      displayName: "Driver Beta",
      baseLat: -23.565,
      baseLng: -46.658,
      minFareCents: 4000,
      approve: true,
    });

    // Unverified driver gets 403 on listing and accepting
    expect(
      (
        await fetch(`${gw.url}/api/me/open-requests`, {
          headers: { Cookie: pendingDriver.cookie },
        })
      ).status,
    ).toBe(403);
    expect(
      (
        await fetch(`${gw.url}/api/me/open-requests/${created.request.requestId}/accept`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Cookie: pendingDriver.cookie },
          body: JSON.stringify({ acceptedFareCents: 2000 }),
        })
      ).status,
    ).toBe(403);

    // 3. Verified Driver A sees open request with belowFloor=true AND NO passengerContact exposed
    const listRes = await fetch(`${gw.url}/api/me/open-requests`, {
      headers: { Cookie: driverA.cookie },
    });
    expect(listRes.status).toBe(200);
    const listData = (await listRes.json()) as {
      openRequests: Array<{
        requestId: string;
        belowFloor: boolean;
        floorWarning?: string;
        passengerContact?: string;
      }>;
    };
    expect(listData.openRequests).toHaveLength(1);
    expect(listData.openRequests[0]!.requestId).toBe(created.request.requestId);
    expect(listData.openRequests[0]!.belowFloor).toBe(true);
    expect(listData.openRequests[0]!.floorWarning).toBeTruthy();
    expect(listData.openRequests[0]!.passengerContact).toBeUndefined();

    // 4. Out-of-range fare returns 400 and leaves request OPEN
    const badFareRes = await fetch(
      `${gw.url}/api/me/open-requests/${created.request.requestId}/accept`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: driverA.cookie },
        body: JSON.stringify({ acceptedFareCents: 2500 }),
      },
    );
    expect(badFareRes.status).toBe(400);

    // 5. Block Driver A overlapping the ride slot -> accept returns 409 AND reverts claim back to OPEN!
    const blockRes = await fetch(`${gw.url}/api/me/block`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: driverA.cookie },
      body: JSON.stringify({
        startAtIso: "2026-12-15T14:50:00.000Z",
        endAtIso: "2026-12-15T16:00:00.000Z",
        reason: "busy_test",
      }),
    });
    expect(blockRes.status).toBe(200);

    const conflictAccept = await fetch(
      `${gw.url}/api/me/open-requests/${created.request.requestId}/accept`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: driverA.cookie },
        body: JSON.stringify({ acceptedFareCents: 2000 }),
      },
    );
    expect(conflictAccept.status).toBe(409);

    // 6. Driver B accepts EVEN THOUGH belowFloor=true (decision A3) -> wins and gets decrypted contact!
    const acceptB = await fetch(
      `${gw.url}/api/me/open-requests/${created.request.requestId}/accept`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: driverB.cookie },
        body: JSON.stringify({ acceptedFareCents: 2000 }),
      },
    );
    expect(acceptB.status).toBe(200);
    const acceptBData = (await acceptB.json()) as {
      ok: boolean;
      bookingId: string;
      boardingCode: string;
      acceptedFareCents: number;
      passengerContact?: string;
    };
    expect(acceptBData.ok).toBe(true);
    expect(acceptBData.acceptedFareCents).toBe(2000);
    expect(acceptBData.boardingCode).toMatch(/^#[A-Z0-9]{4}$/);
    expect(acceptBData.passengerContact).toBe(secretContact);

    // Winning driver's dashboard shows contact; Driver A's dashboard does NOT
    const dashB = (await (
      await fetch(`${gw.url}/api/me/dashboard`, { headers: { Cookie: driverB.cookie } })
    ).json()) as { passengerContactsByBooking: Record<string, string> };
    expect(dashB.passengerContactsByBooking[acceptBData.bookingId]).toBe(secretContact);

    const dashA = (await (
      await fetch(`${gw.url}/api/me/dashboard`, { headers: { Cookie: driverA.cookie } })
    ).json()) as { passengerContactsByBooking: Record<string, string> };
    expect(Object.keys(dashA.passengerContactsByBooking)).toHaveLength(0);

    // Second attempt by Driver A after claim returns 409 WITHOUT exposing contact
    const lateAccept = await fetch(
      `${gw.url}/api/me/open-requests/${created.request.requestId}/accept`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: driverA.cookie },
        body: JSON.stringify({ acceptedFareCents: 2000 }),
      },
    );
    expect(lateAccept.status).toBe(409);
    const lateBody = (await lateAccept.json()) as { passengerContact?: string };
    expect(lateBody.passengerContact).toBeUndefined();

    // 7. Passenger polling: wrong token 403, right token returns CLAIMED + full confirmedBooking
    expect(
      (
        await fetch(
          `${gw.url}/api/public/open-requests/${created.request.requestId}?token=wrong`,
        )
      ).status,
    ).toBe(403);
    const paxPoll = (await (
      await fetch(
        `${gw.url}/api/public/open-requests/${created.request.requestId}?token=${encodeURIComponent(created.passengerToken)}`,
      )
    ).json()) as {
      request: { status: string; bookingId: string };
      confirmedBooking: {
        response: { bookingId: string; fareCents: number };
        passengerCancelToken: string;
      };
    };
    expect(paxPoll.request.status).toBe("CLAIMED");
    expect(paxPoll.confirmedBooking.response.bookingId).toBe(acceptBData.bookingId);
    expect(paxPoll.confirmedBooking.response.fareCents).toBe(2000);
    expect(paxPoll.confirmedBooking.passengerCancelToken).toMatch(/^[a-f0-9]{64}$/);

    // Post-claim open-request cancel returns 409
    expect(
      (
        await fetch(`${gw.url}/api/public/open-requests/${created.request.requestId}/cancel`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ token: created.passengerToken }),
        })
      ).status,
    ).toBe(409);

    // 8. Second open request cancelled by passenger while OPEN -> blocks subsequent driver acceptance (409)
    const create2 = (await (
      await fetch(`${gw.url}/api/public/open-requests`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          passengerId: "pax_open_w7_02",
          passengerName: "Participant B",
          pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Paulista" },
          dropoff: { lat: -23.5874, lng: -46.6576, zoneLabel: "Ibirapuera" },
          scheduledAtIso: "2026-12-15T18:00:00.000Z",
          minPriceCents: 1800,
          maxPriceCents: 2600,
        }),
      })
    ).json()) as { request: { requestId: string }; passengerToken: string };

    expect(
      (
        await fetch(`${gw.url}/api/public/open-requests/${create2.request.requestId}/cancel`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ token: create2.passengerToken }),
        })
      ).status,
    ).toBe(200);

    expect(
      (
        await fetch(`${gw.url}/api/me/open-requests/${create2.request.requestId}/accept`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Cookie: driverB.cookie },
          body: JSON.stringify({ acceptedFareCents: 2200 }),
        })
      ).status,
    ).toBe(409);

    // 9. Backup includes open-requests.sqlite with PRAGMA integrity_check=ok
    const backupRes = backupSqliteDatabases({ dataDir, now: fakeNow });
    expect(backupRes.backedUpFiles.some((f) => f.target.endsWith("open-requests.sqlite"))).toBe(true);
    expect(backupRes.backedUpFiles.every((f) => f.integrityOk)).toBe(true);
  });
});
