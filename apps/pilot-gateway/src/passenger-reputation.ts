import crypto from "node:crypto";
import type { SqliteScheduleLedger } from "@openride/mcp-driver-tools";
import type { DriverAuthService } from "./driver-auth.js";
import type { OpenRideBoardService } from "./open-ride-board.js";
import type { SqliteCarpoolStore } from "./carpool-store.js";
import type { RecommendationService } from "./recommendations.js";

export interface PassengerAnonymousRecommendationItem {
  recId: string;
  rating: number;
  comment: string;
  authorLabel: string;
  publishedAtIso: string;
}

export interface PassengerReputationSummary {
  displayName?: string;
  verifiedAccount: boolean;
  authProvider: "google" | "password" | "guest";
  memberSinceIso?: string;
  googleDriveConnected: boolean;
  totalRequestedRides: number;
  openRequestsCount: number;
  directBookingsCount: number;
  carpoolBookingsCount: number;
  completedRidesCount: number;
  cancelledRidesCount: number;
  approvedRecommendationsCount: number;
  approvedRatingAvg: number | null;
  anonymousRecommendations: PassengerAnonymousRecommendationItem[];
}

/**
 * Aggregates real ride counts (open requests + direct bookings deduplicated against claimed
 * open requests + carpool bookings) and anonymous moderated driver recommendations for a passenger.
 * Contains ZERO PII (no email, no phone, no raw internal account ID).
 */
export function buildPassengerReputationSummary(input: {
  passengerId: string;
  auth: DriverAuthService;
  openRideBoard: OpenRideBoardService;
  sharedLedger: SqliteScheduleLedger;
  carpoolStore: SqliteCarpoolStore;
  recommendations: RecommendationService;
  maxRecommendations?: number;
}): PassengerReputationSummary {
  const { passengerId, auth, openRideBoard, sharedLedger, carpoolStore, recommendations } = input;
  const meta = auth.getPassengerPublicReputationMeta(passengerId);
  const openReqs = openRideBoard.listRequestsByPassenger(passengerId, 500);
  const settlements = sharedLedger.listPassengerSettlements(passengerId, 500);
  const carpoolBookings = carpoolStore.listByPassenger(passengerId);

  const claimedBookingIdsFromOpenBoard = new Set<string>();
  for (const req of openReqs) {
    if (req.bookingId) {
      claimedBookingIdsFromOpenBoard.add(req.bookingId);
    }
  }

  let directBookingsCount = 0;
  let completedRidesCount = 0;
  let cancelledRidesCount = 0;
  for (const s of settlements) {
    if (!claimedBookingIdsFromOpenBoard.has(s.bookingId)) {
      directBookingsCount += 1;
    }
    if (s.rideStatus === "COMPLETED") completedRidesCount += 1;
    if (s.rideStatus === "CANCELLED") cancelledRidesCount += 1;
  }

  const openRequestsCount = openReqs.length;
  const carpoolBookingsCount = carpoolBookings.length;
  const totalRequestedRides = openRequestsCount + directBookingsCount + carpoolBookingsCount;

  const recSummary = recommendations.listApprovedForPassenger(passengerId);
  const maxItems = Math.max(1, Math.min(20, input.maxRecommendations ?? 5));

  return {
    displayName: meta?.displayName,
    verifiedAccount: Boolean(meta?.emailVerified),
    authProvider: meta ? meta.authProvider : "guest",
    memberSinceIso: meta?.createdAtIso,
    googleDriveConnected: Boolean(meta?.googleDriveConnected),
    totalRequestedRides,
    openRequestsCount,
    directBookingsCount,
    carpoolBookingsCount,
    completedRidesCount,
    cancelledRidesCount,
    approvedRecommendationsCount: recSummary.count,
    approvedRatingAvg: recSummary.avgRating,
    anonymousRecommendations: recSummary.items.slice(0, maxItems),
  };
}

const BOOKING_SECRET_PREFIX = "bsec:v1:";

function deriveBookingSecretKey32(secret: string): Buffer {
  return Buffer.from(
    crypto.hkdfSync(
      "sha256",
      Buffer.from(secret, "utf-8"),
      Buffer.alloc(0),
      "openride:booking-secrets:v1",
      32,
    ),
  );
}

export function encryptBookingSecret(plain: string, secret: string): string {
  const key = deriveBookingSecretKey32(secret);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const enc = Buffer.concat([cipher.update(plain, "utf-8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${BOOKING_SECRET_PREFIX}${iv.toString("base64url")}:${tag.toString("base64url")}:${enc.toString("base64url")}`;
}

export function decryptBookingSecret(stored: string | undefined, secret: string): string | undefined {
  if (!stored) return undefined;
  if (!stored.startsWith(BOOKING_SECRET_PREFIX)) return stored;
  const parts = stored.slice(BOOKING_SECRET_PREFIX.length).split(":");
  if (parts.length !== 3) return undefined;
  try {
    const key = deriveBookingSecretKey32(secret);
    const iv = Buffer.from(parts[0]!, "base64url");
    const tag = Buffer.from(parts[1]!, "base64url");
    const ct = Buffer.from(parts[2]!, "base64url");
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ct), decipher.final()]).toString("utf-8");
  } catch {
    return undefined;
  }
}

const PIN_HMAC_V2_PREFIX = "hmac-v2:";

export function generateBoardingPin(
  secret?: string,
  bookingId?: string,
): { rawPin: string; pinHash: string } {
  let num = crypto.randomInt(1000, 10000);
  if (num === 1234 || num === 1111 || num === 9999) {
    num = crypto.randomInt(2000, 9000);
  }
  const rawPin = String(num);
  const pinHash = hashBookingPin(rawPin, secret, bookingId);
  return { rawPin, pinHash };
}

export function hashBookingPin(rawPin: string, secret?: string, bookingId?: string): string {
  const clean = rawPin.trim();
  if (secret && secret.trim().length > 0) {
    const key = deriveBookingSecretKey32(secret);
    const mac = crypto
      .createHmac("sha256", key)
      .update(`openride-pin-v2:${bookingId ?? ""}:${clean}`)
      .digest("hex");
    return `${PIN_HMAC_V2_PREFIX}${mac}`;
  }
  return crypto.createHash("sha256").update(`openride-pin-v1:${clean}`).digest("hex");
}

export function verifyBookingPinHash(
  rawPin: string,
  storedHashHex: string,
  secret?: string,
  bookingId?: string,
): boolean {
  const clean = rawPin.trim();
  if (!/^\d{4}$/.test(clean)) return false;
  if (storedHashHex.startsWith(PIN_HMAC_V2_PREFIX)) {
    if (!secret || secret.trim().length === 0) return false;
    const expectedHex = storedHashHex.slice(PIN_HMAC_V2_PREFIX.length);
    const actualHex = hashBookingPin(clean, secret, bookingId).slice(PIN_HMAC_V2_PREFIX.length);
    const actual = Buffer.from(actualHex, "hex");
    const expected = Buffer.from(expectedHex, "hex");
    if (actual.length === 0 || actual.length !== expected.length) return false;
    return crypto.timingSafeEqual(actual, expected);
  }
  // Legacy unsalted v1 SHA-256 verification (for in-flight bookings created prior to Wave 25)
  const actual = Buffer.from(
    crypto.createHash("sha256").update(`openride-pin-v1:${clean}`).digest("hex"),
    "hex",
  );
  const expected = Buffer.from(storedHashHex, "hex");
  if (actual.length === 0 || actual.length !== expected.length) return false;
  return crypto.timingSafeEqual(actual, expected);
}

export function generateTrackingShareToken(): { rawToken: string; tokenHash: string } {
  const rawToken = crypto.randomBytes(24).toString("hex");
  const tokenHash = hashTrackingShareToken(rawToken);
  return { rawToken, tokenHash };
}

export function hashTrackingShareToken(rawToken: string): string {
  return crypto.createHash("sha256").update(`openride-share-v1:${rawToken.trim()}`).digest("hex");
}
