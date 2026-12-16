import crypto from "node:crypto";
import { createRemoteJWKSet, jwtVerify } from "jose";

const GOOGLE_JWKS = createRemoteJWKSet(new URL("https://www.googleapis.com/oauth2/v3/certs"));

export interface GoogleOAuthConfig {
  clientId: string;
  clientSecret: string;
}

export interface VerifiedGoogleIdentity {
  sub: string;
  email: string;
  emailVerified: boolean;
  name: string;
}

export function createPkcePair(): { codeVerifier: string; codeChallenge: string } {
  const codeVerifier = crypto.randomBytes(32).toString("base64url");
  const codeChallenge = crypto.createHash("sha256").update(codeVerifier).digest("base64url");
  return { codeVerifier, codeChallenge };
}

export function resolveGoogleOAuthConfigFromEnv(
  override?: Partial<GoogleOAuthConfig>,
): GoogleOAuthConfig | null {
  const clientId = (override?.clientId ?? process.env.OPENRIDE_GOOGLE_CLIENT_ID ?? "").trim();
  const clientSecret = (override?.clientSecret ?? process.env.OPENRIDE_GOOGLE_CLIENT_SECRET ?? "").trim();
  if (!clientId || !clientSecret) return null;
  return { clientId, clientSecret };
}

export function buildGoogleAuthUrl(input: {
  clientId: string;
  redirectUri: string;
  state: string;
  nonce?: string;
  codeChallenge?: string;
}): string {
  const params: Record<string, string> = {
    client_id: input.clientId,
    redirect_uri: input.redirectUri,
    response_type: "code",
    scope: "openid email profile",
    state: input.state,
    prompt: "select_account",
  };
  if (input.nonce) {
    params.nonce = input.nonce;
  }
  if (input.codeChallenge) {
    params.code_challenge = input.codeChallenge;
    params.code_challenge_method = "S256";
  }
  const qs = new URLSearchParams(params);
  return `https://accounts.google.com/o/oauth2/v2/auth?${qs.toString()}`;
}

export async function exchangeGoogleCodeForIdentity(input: {
  cfg: GoogleOAuthConfig;
  code: string;
  redirectUri: string;
  codeVerifier?: string;
  expectedNonce?: string;
}): Promise<VerifiedGoogleIdentity> {
  const formBody: Record<string, string> = {
    code: input.code,
    client_id: input.cfg.clientId,
    client_secret: input.cfg.clientSecret,
    redirect_uri: input.redirectUri,
    grant_type: "authorization_code",
  };
  if (input.codeVerifier) {
    formBody.code_verifier = input.codeVerifier;
  }

  const tokenRes = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(formBody),
    redirect: "error",
    signal: AbortSignal.timeout(8000),
  });
  if (!tokenRes.ok) {
    throw new Error(`Falha na autenticação Google OAuth (HTTP ${tokenRes.status}).`);
  }
  const tokenJson = (await tokenRes.json()) as { id_token?: string };
  if (!tokenJson.id_token) {
    throw new Error("Google OAuth não retornou id_token.");
  }

  const { payload } = await jwtVerify(tokenJson.id_token, GOOGLE_JWKS, {
    issuer: ["https://accounts.google.com", "accounts.google.com"],
    audience: input.cfg.clientId,
  });

  if (input.expectedNonce) {
    const tokenNonce = typeof payload.nonce === "string" ? payload.nonce : "";
    const a = Buffer.from(tokenNonce, "utf8");
    const b = Buffer.from(input.expectedNonce, "utf8");
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      throw new Error("Falha na validação OIDC nonce do Google OAuth.");
    }
  }

  const sub = typeof payload.sub === "string" ? payload.sub : "";
  const email = typeof payload.email === "string" ? payload.email.trim().toLowerCase() : "";
  const emailVerified = payload.email_verified === true;
  const name =
    typeof payload.name === "string" && payload.name.trim().length >= 2
      ? payload.name.trim().slice(0, 80)
      : email.split("@")[0] || "Usuário Google";

  if (!sub || !email) {
    throw new Error("Token Google inválido (sub ou email ausente).");
  }
  if (!emailVerified) {
    throw new Error("Sua conta Google precisa estar com e-mail verificado.");
  }

  return { sub, email, emailVerified, name };
}
