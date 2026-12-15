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
}): string {
  const qs = new URLSearchParams({
    client_id: input.clientId,
    redirect_uri: input.redirectUri,
    response_type: "code",
    scope: "openid email profile",
    state: input.state,
    prompt: "select_account",
  });
  return `https://accounts.google.com/o/oauth2/v2/auth?${qs.toString()}`;
}

export async function exchangeGoogleCodeForIdentity(input: {
  cfg: GoogleOAuthConfig;
  code: string;
  redirectUri: string;
}): Promise<VerifiedGoogleIdentity> {
  const tokenRes = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      code: input.code,
      client_id: input.cfg.clientId,
      client_secret: input.cfg.clientSecret,
      redirect_uri: input.redirectUri,
      grant_type: "authorization_code",
    }),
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
