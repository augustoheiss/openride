import http from "node:http";
import net from "node:net";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import {
  BrevoEmailNotifier,
  ResendEmailNotifier,
  SmtpEmailNotifier,
  createEmailAlertNotifierFromEnv,
  formatBookingConfirmedDriverEmail,
  formatOpenRideAlertEmail,
  formatOpenRidesDigestEmail,
  formatTestAlertEmail,
  maskEmailAddress,
  normalizeEmailAddress,
} from "../../apps/pilot-gateway/src/email-alerts.js";

const serversToClose: Array<{ close: (cb?: () => void) => void }> = [];

afterEach(async () => {
  while (serversToClose.length > 0) {
    const srv = serversToClose.pop()!;
    await new Promise<void>((resolve) => srv.close(() => resolve()));
  }
});

describe("Onda 8.1 — E-mail Alerts (unit & protocol)", () => {
  it("normalizes, validates, masks emails, and rejects CRLF header injection", () => {
    expect(normalizeEmailAddress("  Motorista.VIP@Example.COM ")).toBe(
      "motorista.vip@example.com",
    );
    expect(normalizeEmailAddress("bad email@example.com")).toBeNull();
    expect(normalizeEmailAddress("a@b")).toBeNull();
    expect(normalizeEmailAddress("evil@example.com\r\nBcc: spy@example.org")).toBeNull();
    expect(normalizeEmailAddress("evil@example.com\nX-Inject: 1")).toBeNull();

    expect(maskEmailAddress("motorista@example.com")).toBe("mo***@example.com");
    expect(maskEmailAddress("a@example.com")).toBe("a***@example.com");
    expect(maskEmailAddress(undefined)).toBeUndefined();
  });

  it("formats LGPD-safe open ride alerts and escapes XSS payloads", () => {
    const mail = formatOpenRideAlertEmail(
      {
        requestId: "orq_test123",
        passengerId: "pax_1",
        passengerName: "Cliente <script>alert(1)</script>",
        hasContact: true,
        pickup: {
          lat: -23.5614,
          lng: -46.6559,
          zoneLabel: "Av. Paulista <img src=x onerror=alert(1)>",
        },
        dropoff: {
          lat: -23.4356,
          lng: -46.4731,
          zoneLabel: "Aeroporto de Guarulhos",
        },
        estimatedDistanceKm: 24.5,
        estimatedDurationMin: 38,
        scheduledAtIso: "2026-12-20T15:00:00.000Z",
        estimatedEndAtIso: "2026-12-20T15:38:00.000Z",
        minPriceCents: 7000,
        maxPriceCents: 11000,
        status: "OPEN",
        createdAtIso: "2026-12-20T14:00:00.000Z",
        expiresAtIso: "2026-12-20T15:15:00.000Z",
        updatedAtIso: "2026-12-20T14:00:00.000Z",
      },
      {
        driverId: "drv_1",
        displayName: "Driver 1",
        alertEmail: "drv1@example.com",
        emailAlertsEnabled: true,
        whatsappAlertsEnabled: false,
        anchor: {
          lat: -23.56,
          lng: -46.65,
          source: "active_ride_dropoff",
          label: "Terminal 2",
        },
        distanceKm: 1.2,
      },
      "https://openride.network",
    );

    expect(mail.subject).toContain("Nova viagem avulsa");
    expect(mail.text).toContain("https://openride.network/meu-painel?request=orq_test123");
    expect(mail.text).toContain("ponto de entrega atual (Terminal 2)");
    expect(mail.html).not.toContain("<img src=x");
    expect(mail.html).toContain("&lt;img src=x onerror=alert(1)&gt;");
    expect(mail.html).toContain("Ver e Aceitar Corrida");

    const confirmMail = formatBookingConfirmedDriverEmail({
      bookingId: "bk_999",
      passengerName: "Maria <script>x</script>",
      passengerContact: "(11) 98765-4321",
      fareCents: 8500,
      pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Paulista" },
      dropoff: { lat: -23.4356, lng: -46.4731, zoneLabel: "GRU" },
      scheduledAtIso: "2026-12-20T15:00:00.000Z",
      publicBaseUrl: "https://openride.network",
      isPixPaid: true,
    });
    expect(confirmMail.subject).toContain("Pix Confirmado");
    expect(confirmMail.text).toContain("(11) 98765-4321");
    expect(confirmMail.text).toContain("destination=-23.561400,-46.655900");
    expect(confirmMail.text).toContain("origin=-23.561400,-46.655900&destination=-23.435600,-46.473100");
    expect(confirmMail.html).not.toContain("<script>");
    expect(confirmMail.html).toContain("Ir até Embarque / GPS (Maps)");
    expect(confirmMail.html).toContain("Rota Completa A → B (Maps)");

    const testMail = formatTestAlertEmail(15, "https://openride.network");
    expect(testMail.text).toContain("15 km");

    const digest = formatOpenRidesDigestEmail(
      [
        {
          request: {
            requestId: "orq_d1",
            passengerId: "p1",
            passengerName: "P1",
            hasContact: true,
            pickup: { lat: -23.56, lng: -46.65, zoneLabel: "Paulista <script>x</script>" },
            dropoff: { lat: -23.62, lng: -46.65, zoneLabel: "Congonhas" },
            estimatedDistanceKm: 9,
            estimatedDurationMin: 20,
            scheduledAtIso: "2026-12-20T15:00:00.000Z",
            estimatedEndAtIso: "2026-12-20T15:20:00.000Z",
            minPriceCents: 4000,
            maxPriceCents: 6000,
            status: "OPEN",
            createdAtIso: "2026-12-20T14:00:00.000Z",
            expiresAtIso: "2026-12-20T15:15:00.000Z",
            updatedAtIso: "2026-12-20T14:00:00.000Z",
          },
          anchor: { lat: -23.56, lng: -46.65, source: "base_location", label: "São Paulo" },
          distanceKm: 0.4,
          isNew: true,
        },
        {
          request: {
            requestId: "orq_d2",
            passengerId: "p2",
            passengerName: "P2",
            hasContact: false,
            pickup: { lat: -23.55, lng: -46.66, zoneLabel: "Consolação" },
            dropoff: { lat: -23.58, lng: -46.68, zoneLabel: "Pinheiros" },
            estimatedDistanceKm: 5,
            estimatedDurationMin: 15,
            scheduledAtIso: "2026-12-20T16:00:00.000Z",
            estimatedEndAtIso: "2026-12-20T16:15:00.000Z",
            minPriceCents: 2500,
            maxPriceCents: 4500,
            status: "OPEN",
            createdAtIso: "2026-12-20T14:05:00.000Z",
            expiresAtIso: "2026-12-20T16:15:00.000Z",
            updatedAtIso: "2026-12-20T14:05:00.000Z",
          },
          anchor: { lat: -23.56, lng: -46.65, source: "base_location", label: "São Paulo" },
          distanceKm: 1.5,
          isNew: false,
        },
      ],
      "https://openride.dev",
    );
    expect(digest.subject).toContain("2 viagens avulsas");
    expect(digest.html).not.toContain("<script>");
    expect(digest.html).toContain("NOVA");
    expect(digest.text).toContain("orq_d1");
    expect(digest.text).toContain("orq_d2");
  });

  it("sends via ResendEmailNotifier and handles HTTP 422 errors gracefully", async () => {
    let capturedAuth = "";
    let capturedBody: Record<string, unknown> = {};
    let forceStatus = 200;

    const server = http.createServer((req, res) => {
      capturedAuth = String(req.headers.authorization || "");
      let raw = "";
      req.on("data", (c) => (raw += c));
      req.on("end", () => {
        capturedBody = JSON.parse(raw) as Record<string, unknown>;
        res.writeHead(forceStatus, { "Content-Type": "application/json" });
        if (forceStatus === 200) {
          res.end(JSON.stringify({ id: "re_msg_001" }));
        } else {
          res.end(JSON.stringify({ message: "Domain not verified" }));
        }
      });
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    serversToClose.push(server);
    const { port } = server.address() as AddressInfo;

    const notifier = new ResendEmailNotifier({
      apiKey: "re_test_key",
      fromEmail: "alertas@openride.dev",
      fromName: "OpenRide",
      baseUrl: `http://127.0.0.1:${port}`,
    });

    const okRes = await notifier.sendEmailAlert({
      toEmail: "drv@example.com",
      subject: "Teste\r\nInject: bad",
      text: "Corpo texto",
      html: "<p>Corpo html</p>",
    });
    expect(okRes).toEqual({ ok: true, provider: "resend", externalId: "re_msg_001" });
    expect(capturedAuth).toBe("Bearer re_test_key");
    expect(capturedBody.from).toBe('"OpenRide" <alertas@openride.dev>');
    expect(capturedBody.to).toEqual(["drv@example.com"]);
    expect(capturedBody.subject).toBe("Teste Inject: bad");

    forceStatus = 422;
    const errRes = await notifier.sendEmailAlert({
      toEmail: "drv@example.com",
      subject: "Teste",
      text: "Corpo",
    });
    expect(errRes.ok).toBe(false);
    expect(errRes.provider).toBe("resend");
    expect(errRes.error).toContain("Domain not verified");
  });

  it("sends via BrevoEmailNotifier with api-key header", async () => {
    let capturedApiKey = "";
    let capturedBody: Record<string, unknown> = {};

    const server = http.createServer((req, res) => {
      capturedApiKey = String(req.headers["api-key"] || "");
      let raw = "";
      req.on("data", (c) => (raw += c));
      req.on("end", () => {
        capturedBody = JSON.parse(raw) as Record<string, unknown>;
        res.writeHead(201, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ messageId: "<brevo_001@openride>" }));
      });
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    serversToClose.push(server);
    const { port } = server.address() as AddressInfo;

    const notifier = new BrevoEmailNotifier({
      apiKey: "xkeysib_test",
      fromEmail: "alertas@openride.dev",
      fromName: "OpenRide",
      baseUrl: `http://127.0.0.1:${port}`,
    });
    const res = await notifier.sendEmailAlert({
      toEmail: "drv@example.com",
      subject: "Nova corrida",
      text: "Texto",
      html: "<b>HTML</b>",
    });
    expect(res).toEqual({
      ok: true,
      provider: "brevo",
      externalId: "<brevo_001@openride>",
    });
    expect(capturedApiKey).toBe("xkeysib_test");
    expect(capturedBody.sender).toEqual({
      email: "alertas@openride.dev",
      name: "OpenRide",
    });
    expect(capturedBody.htmlContent).toBe("<b>HTML</b>");
  });

  it("speaks SMTP AUTH LOGIN + MIME multipart cleanly, handles 535 error, and blocks unsafe plaintext in production", async () => {
    const receivedCommands: string[] = [];
    let receivedData = "";
    let rejectPassword = false;

    const smtpServer = net.createServer((socket) => {
      let state: "cmd" | "user" | "pass" | "data" = "cmd";
      let buf = "";
      socket.write("220 mock.local ESMTP ready\r\n");

      socket.on("data", (chunk) => {
        buf += chunk.toString("utf-8");
        if (state === "data") {
          const endIdx = buf.indexOf("\r\n.\r\n");
          if (endIdx !== -1) {
            receivedData = buf.slice(0, endIdx);
            buf = buf.slice(endIdx + 5);
            state = "cmd";
            socket.write("250 2.0.0 OK queued\r\n");
          }
          return;
        }
        let idx: number;
        while ((idx = buf.indexOf("\r\n")) !== -1) {
          const line = buf.slice(0, idx);
          buf = buf.slice(idx + 2);
          receivedCommands.push(line);

          if (state === "user") {
            state = "pass";
            socket.write("334 UGFzc3dvcmQ6\r\n");
          } else if (state === "pass") {
            state = "cmd";
            if (rejectPassword) {
              socket.write("535 5.7.8 Authentication failed\r\n");
            } else {
              socket.write("235 2.7.0 Authentication successful\r\n");
            }
          } else if (/^EHLO /i.test(line)) {
            socket.write("250-mock.local\r\n250 AUTH LOGIN PLAIN\r\n");
          } else if (/^AUTH LOGIN$/i.test(line)) {
            state = "user";
            socket.write("334 VXNlcm5hbWU6\r\n");
          } else if (/^MAIL FROM:/i.test(line)) {
            socket.write("250 2.1.0 OK\r\n");
          } else if (/^RCPT TO:/i.test(line)) {
            socket.write("250 2.1.5 OK\r\n");
          } else if (/^DATA$/i.test(line)) {
            state = "data";
            socket.write("354 Start mail input\r\n");
            break;
          } else if (/^QUIT$/i.test(line)) {
            socket.write("221 Bye\r\n");
            socket.end();
          } else {
            socket.write("250 OK\r\n");
          }
        }
      });
    });
    await new Promise<void>((r) => smtpServer.listen(0, "127.0.0.1", r));
    serversToClose.push(smtpServer);
    const { port } = smtpServer.address() as AddressInfo;

    // 1. Safe production mode rejects plaintext server without STARTTLS
    const strictNotifier = new SmtpEmailNotifier({
      host: "127.0.0.1",
      port,
      secure: false,
      user: "smtp@openride.dev",
      pass: "secret-pass",
      fromEmail: "alertas@openride.dev",
    });
    const blocked = await strictNotifier.sendEmailAlert({
      toEmail: "drv@example.com",
      subject: "Teste",
      text: "Oi",
    });
    expect(blocked.ok).toBe(false);
    expect(blocked.error).toContain("STARTTLS");

    // 2. Full SMTP dialogue succeeds in local test mode
    receivedCommands.length = 0;
    const testNotifier = new SmtpEmailNotifier({
      host: "127.0.0.1",
      port,
      secure: false,
      user: "smtp@openride.dev",
      pass: "secret-pass",
      fromEmail: "alertas@openride.dev",
      fromName: "OpenRide",
      allowPlaintextForTest: true,
    });
    const okRes = await testNotifier.sendEmailAlert({
      toEmail: "drv@example.com",
      subject: "🚗 Corrida próxima",
      text: "Detalhes da corrida",
      html: "<p>Detalhes da corrida</p>",
    });
    expect(okRes.ok).toBe(true);
    expect(okRes.provider).toBe("smtp");
    expect(receivedCommands).toContain("EHLO openride.network");
    expect(receivedCommands).toContain("AUTH LOGIN");
    expect(receivedCommands).toContain(Buffer.from("smtp@openride.dev").toString("base64"));
    expect(receivedCommands).toContain(Buffer.from("secret-pass").toString("base64"));
    expect(receivedCommands).toContain("MAIL FROM:<alertas@openride.dev>");
    expect(receivedCommands).toContain("RCPT TO:<drv@example.com>");
    expect(receivedCommands).toContain("DATA");
    expect(receivedCommands).toContain("QUIT");
    expect(receivedData).toContain("Subject: =?UTF-8?B?");
    expect(receivedData).toContain("multipart/alternative");

    // 3. 535 Authentication failure returns clean ok:false
    rejectPassword = true;
    const authErr = await testNotifier.sendEmailAlert({
      toEmail: "drv@example.com",
      subject: "Teste",
      text: "Oi",
    });
    expect(authErr.ok).toBe(false);
    expect(authErr.error).toContain("535");
  });

  it("resolves providers cleanly from environment variables", () => {
    expect(createEmailAlertNotifierFromEnv({}).providerName).toBe("disabled");
    expect(
      createEmailAlertNotifierFromEnv({
        OPENRIDE_EMAIL_PROVIDER: "resend",
        OPENRIDE_EMAIL_RESEND_API_KEY: "re_123",
        OPENRIDE_EMAIL_FROM: "no-reply@openride.dev",
      }).providerName,
    ).toBe("resend");
    expect(
      createEmailAlertNotifierFromEnv({
        OPENRIDE_EMAIL_BREVO_API_KEY: "xkeysib_123",
        OPENRIDE_EMAIL_FROM: "no-reply@openride.dev",
      }).providerName,
    ).toBe("brevo");
    expect(
      createEmailAlertNotifierFromEnv({
        OPENRIDE_EMAIL_SMTP_HOST: "smtp.example.com",
        OPENRIDE_EMAIL_SMTP_USER: "bot@example.com",
        OPENRIDE_EMAIL_SMTP_PASS: "app-password",
      }).providerName,
    ).toBe("smtp");
  });
});
