import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { startPilotGateway, type RunningPilotGateway } from "../../apps/pilot-gateway/src/server.js";
import {
  GOOGLE_SIGNUP_COOKIE_NAME,
  signGoogleSignupToken,
  verifyGoogleSignupToken,
} from "../../apps/pilot-gateway/src/driver-auth.js";

function extractCookie(res: Response, cookieName: string): string {
  const setCookies =
    typeof res.headers.getSetCookie === "function"
      ? res.headers.getSetCookie()
      : [res.headers.get("set-cookie") ?? ""];
  for (const raw of setCookies) {
    const first = raw.split(";")[0]?.trim() ?? "";
    if (first.startsWith(`${cookieName}=`)) return first;
  }
  return "";
}

function getAllSetCookies(res: Response): string[] {
  return typeof res.headers.getSetCookie === "function"
    ? res.headers.getSetCookie()
    : [res.headers.get("set-cookie") ?? ""].filter(Boolean);
}

describe("Wave 19 — Hexagon Brand Icon, Simplified Public Copy & Auto-Linked Google Signup", () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()!();
    }
  });

  it("signs/verifies openride_google_signup token and rejects tampering, wrong secret, and expiry", () => {
    const secret = "wave19-unit-network-secret-32-chars-min";
    const now = Date.parse("2026-12-19T18:00:00.000Z");

    const token = signGoogleSignupToken(
      { sub: "google-sub-1234567890", email: "Motorista.Novo@Example.COM ", name: "Carlos Motorista" },
      secret,
      now,
      900,
    );

    const verified = verifyGoogleSignupToken(token, secret, now + 60_000);
    expect(verified).not.toBeNull();
    expect(verified?.sub).toBe("google-sub-1234567890");
    expect(verified?.email).toBe("motorista.novo@example.com");
    expect(verified?.name).toBe("Carlos Motorista");

    // Reject expired
    expect(verifyGoogleSignupToken(token, secret, now + 901_000)).toBeNull();
    // Reject wrong secret
    expect(verifyGoogleSignupToken(token, "wrong-secret-32-chars-minimum-xxxx", now + 1000)).toBeNull();
    // Reject tampered payload
    const [b64, sig] = token.split(".");
    const tamperedPayload = Buffer.from(
      JSON.stringify({ v: 1, sub: "attacker-sub", email: "victim@example.com", name: "X", exp: now + 900_000 }),
      "utf-8",
    ).toString("base64url");
    expect(verifyGoogleSignupToken(`${tamperedPayload}.${sig}`, secret, now + 1000)).toBeNull();
    expect(verifyGoogleSignupToken(`${b64}.tamperedSig`, secret, now + 1000)).toBeNull();
  });

  it("serves Hexagon H3 icons across SVG/PNG/HTML, keeps public consumer pages jargon-free, and auto-links Google signup cookie safely", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "openride-w19-"));
    const networkSecret = "wave19-e2e-network-secret-32-chars-min";
    const gw: RunningPilotGateway = await startPilotGateway({
      mode: "real",
      requireKyc: false,
      port: 0,
      dataDir: tmpDir,
      networkSecret,
      pixWebhookSecret: "wave19-e2e-pix-webhook-secret-32-chars",
      reviewerPassword: "wave19-reviewer-strong-password-123",
      kycVaultKey: "wave19-e2e-kyc-vault-key-32-chars-min",
    });
    cleanups.push(async () => {
      await gw.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    });

    // 1. /favicon.ico serves the new Hexagon H3 SVG (not the legacy shield path)
    const favRes = await fetch(`${gw.url}/favicon.ico`);
    expect(favRes.status).toBe(200);
    expect(favRes.headers.get("content-type")).toContain("image/svg+xml");
    const favSvg = await favRes.text();
    expect(favSvg).toContain("<polygon");
    expect(favSvg).not.toContain("M32 10L50 17");

    // 2. All PWA / desktop / mobile PNG icons are valid PNG binaries
    for (const iconPath of [
      "/assets/icons/favicon-32.png",
      "/assets/icons/icon-180.png",
      "/assets/icons/icon-192.png",
      "/assets/icons/icon-512.png",
      "/assets/icons/badge-96.png",
    ]) {
      const iconRes = await fetch(`${gw.url}${iconPath}`);
      expect(iconRes.status, iconPath).toBe(200);
      const buf = Buffer.from(await iconRes.arrayBuffer());
      expect(buf.subarray(0, 8).toString("hex")).toBe("89504e470d0a1a0a");
      expect(buf.length).toBeGreaterThan(200);
    }

    // 3. Public consumer pages have zero legacy shield SVG and zero heavy internal jargon
    const [homeRes, bookRes, cadRes, protoRes] = await Promise.all([
      fetch(`${gw.url}/`),
      fetch(`${gw.url}/book`),
      fetch(`${gw.url}/cadastro`),
      fetch(`${gw.url}/protocolo`),
    ]);
    const [homeHtml, bookHtml, cadHtml, protoHtml] = await Promise.all([
      homeRes.text(),
      bookRes.text(),
      cadRes.text(),
      protoRes.text(),
    ]);
    for (const html of [homeHtml, bookHtml, cadHtml, protoHtml]) {
      expect(html).not.toContain("M32 10L50 17");
      expect(html).toContain("<polygon");
    }
    expect(homeHtml).not.toContain("RFC-0001");
    expect(homeHtml).not.toContain("RFC-0002");
    expect(homeHtml).not.toContain("PolicyGuard");
    expect(bookHtml).not.toContain("RFC-0002");
    expect(bookHtml).not.toContain("PolicyGuard");
    expect(bookHtml).not.toContain("corredor H3");
    expect(cadHtml).not.toContain("RFC-0002");
    expect(cadHtml).toContain("Continuar com Google");
    // Technical showcase on /protocolo remains intact for developers
    expect(protoHtml).toContain("Ed25519");

    // 4. Registration with valid signed openride_google_signup cookie matching email auto-links Google sub
    const matchingToken = signGoogleSignupToken(
      { sub: "google-sub-matching-999", email: "auto.google@example.com", name: "Auto Google" },
      networkSecret,
    );
    const regOkRes = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: `${GOOGLE_SIGNUP_COOKIE_NAME}=${encodeURIComponent(matchingToken)}`,
      },
      body: JSON.stringify({
        email: "auto.google@example.com",
        password: "StrongPassword123!",
        displayName: "Auto Google",
        city: "São Paulo",
        state: "SP",
        baseLocation: { lat: -23.5505, lng: -46.6333 },
        hasEarDeclaration: true,
        hasAppInsuranceDeclaration: true,
        termsAccepted: true,
      }),
    });
    expect(regOkRes.status).toBe(201);
    const regOkBody = (await regOkRes.json()) as { ok: boolean; googleLinked: boolean };
    expect(regOkBody.ok).toBe(true);
    expect(regOkBody.googleLinked).toBe(true);

    // Cookie must be cleared after successful registration
    const okSetCookies = getAllSetCookies(regOkRes);
    expect(okSetCookies.some((c) => c.startsWith(`${GOOGLE_SIGNUP_COOKIE_NAME}=;`) && c.includes("Max-Age=0"))).toBe(
      true,
    );

    // Confirm dashboard reports hasGoogleLinked: true
    const sessionCookie = extractCookie(regOkRes, "openride_session");
    expect(sessionCookie).not.toBe("");
    const dashRes = await fetch(`${gw.url}/api/me/dashboard`, {
      headers: { Cookie: sessionCookie },
    });
    expect(dashRes.status).toBe(200);
    const dashBody = (await dashRes.json()) as { hasGoogleLinked: boolean };
    expect(dashBody.hasGoogleLinked).toBe(true);

    // 5. Registration with mismatched-email Google cookie MUST NOT link Google sub (anti-takeover)
    const mismatchToken = signGoogleSignupToken(
      { sub: "google-sub-other-888", email: "other.person@example.com", name: "Other" },
      networkSecret,
    );
    const regMismatchRes = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: `${GOOGLE_SIGNUP_COOKIE_NAME}=${encodeURIComponent(mismatchToken)}`,
      },
      body: JSON.stringify({
        email: "different.driver@example.com",
        password: "StrongPassword123!",
        displayName: "Different Driver",
        city: "São Paulo",
        state: "SP",
        baseLocation: { lat: -23.5505, lng: -46.6333 },
        hasEarDeclaration: true,
        hasAppInsuranceDeclaration: true,
        termsAccepted: true,
      }),
    });
    expect(regMismatchRes.status).toBe(201);
    const regMismatchBody = (await regMismatchRes.json()) as { ok: boolean; googleLinked: boolean };
    expect(regMismatchBody.ok).toBe(true);
    expect(regMismatchBody.googleLinked).toBe(false);
    const mismatchSession = extractCookie(regMismatchRes, "openride_session");
    const mismatchDash = (await (
      await fetch(`${gw.url}/api/me/dashboard`, { headers: { Cookie: mismatchSession } })
    ).json()) as { hasGoogleLinked: boolean };
    expect(mismatchDash.hasGoogleLinked).toBe(false);
  });
});
