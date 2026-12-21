import crypto from "node:crypto";
import { createLocalJWKSet, createRemoteJWKSet, jwtVerify, type JSONWebKeySet } from "jose";

const GOOGLE_JWKS = createRemoteJWKSet(new URL("https://www.googleapis.com/oauth2/v3/certs"));

export const GOOGLE_DRIVE_FILE_SCOPE = "https://www.googleapis.com/auth/drive.file" as const;

export interface GoogleOAuthConfig {
  clientId: string;
  clientSecret: string;
}

export interface VerifiedGoogleIdentity {
  sub: string;
  email: string;
  emailVerified: boolean;
  name: string;
  accessToken?: string;
  refreshToken?: string;
  expiresIn?: number;
  grantedScopes?: string[];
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
  extraScopes?: ReadonlyArray<string>;
  requestOfflineAccess?: boolean;
  includeGrantedScopes?: boolean;
}): string {
  const scopeSet = new Set(["openid", "email", "profile"]);
  for (const s of input.extraScopes ?? []) {
    const clean = s.trim();
    if (clean) scopeSet.add(clean);
  }
  const params: Record<string, string> = {
    client_id: input.clientId,
    redirect_uri: input.redirectUri,
    response_type: "code",
    scope: [...scopeSet].join(" "),
    state: input.state,
    prompt: input.requestOfflineAccess ? "consent select_account" : "select_account",
  };
  if (input.requestOfflineAccess) {
    params.access_type = "offline";
  }
  if (input.includeGrantedScopes) {
    params.include_granted_scopes = "true";
  }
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
  fetchImpl?: typeof fetch;
}): Promise<VerifiedGoogleIdentity> {
  const fetchFn = input.fetchImpl ?? fetch;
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

  const tokenRes = await fetchFn("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(formBody),
    redirect: "error",
    signal: AbortSignal.timeout(8000),
  });
  if (!tokenRes.ok) {
    throw new Error(`Falha na autenticação Google OAuth (HTTP ${tokenRes.status}).`);
  }
  const tokenJson = (await tokenRes.json()) as {
    id_token?: string;
    access_token?: string;
    refresh_token?: string;
    expires_in?: number;
    scope?: string;
  };
  if (!tokenJson.id_token) {
    throw new Error("Google OAuth não retornou id_token.");
  }

  let jwksResolver: Parameters<typeof jwtVerify>[1] = GOOGLE_JWKS;
  if (input.fetchImpl) {
    const certsRes = await fetchFn("https://www.googleapis.com/oauth2/v3/certs", {
      redirect: "error",
      signal: AbortSignal.timeout(8000),
    });
    if (!certsRes.ok) {
      throw new Error(`Falha ao obter chaves JWKS do Google (HTTP ${certsRes.status}).`);
    }
    const jwksJson = (await certsRes.json()) as JSONWebKeySet;
    jwksResolver = createLocalJWKSet(jwksJson);
  }

  const { payload } = await jwtVerify(tokenJson.id_token, jwksResolver, {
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

  const grantedScopes =
    typeof tokenJson.scope === "string"
      ? tokenJson.scope
          .split(/\s+/)
          .map((s) => s.trim())
          .filter(Boolean)
      : undefined;

  return {
    sub,
    email,
    emailVerified,
    name,
    accessToken: typeof tokenJson.access_token === "string" ? tokenJson.access_token : undefined,
    refreshToken: typeof tokenJson.refresh_token === "string" ? tokenJson.refresh_token : undefined,
    expiresIn: typeof tokenJson.expires_in === "number" ? tokenJson.expires_in : undefined,
    grantedScopes,
  };
}

export async function refreshGoogleAccessToken(input: {
  cfg: GoogleOAuthConfig;
  refreshToken: string;
  fetchImpl?: typeof fetch;
}): Promise<{ accessToken: string; expiresIn: number; scope?: string }> {
  const fetchFn = input.fetchImpl ?? fetch;
  const res = await fetchFn("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: input.cfg.clientId,
      client_secret: input.cfg.clientSecret,
      refresh_token: input.refreshToken,
      grant_type: "refresh_token",
    }),
    redirect: "error",
    signal: AbortSignal.timeout(8000),
  });
  if (!res.ok) {
    throw new Error(`Falha ao renovar acesso do Google Drive (HTTP ${res.status}). Reconecte sua conta Google.`);
  }
  const data = (await res.json()) as {
    access_token?: string;
    expires_in?: number;
    scope?: string;
  };
  if (!data.access_token) {
    throw new Error("Google OAuth não retornou access_token.");
  }
  return {
    accessToken: data.access_token,
    expiresIn: Number(data.expires_in ?? 3600),
    scope: data.scope,
  };
}

export async function revokeGoogleTokenBestEffort(
  token: string | undefined,
  fetchImpl?: typeof fetch,
): Promise<boolean> {
  const clean = token?.trim();
  if (!clean) return false;
  try {
    const fn = fetchImpl ?? fetch;
    const res = await fn("https://oauth2.googleapis.com/revoke", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ token: clean }),
      redirect: "error",
      signal: AbortSignal.timeout(5000),
    });
    return res.ok;
  } catch {
    return false;
  }
}

export async function ensureOpenRideDriveFolder(input: {
  accessToken: string;
  existingFolderId?: string;
  folderName?: string;
  fetchImpl?: typeof fetch;
}): Promise<string> {
  const fetchFn = input.fetchImpl ?? fetch;
  if (input.existingFolderId) {
    const check = await fetchFn(
      `https://www.googleapis.com/drive/v3/files/${encodeURIComponent(input.existingFolderId)}?fields=id,trashed`,
      {
        headers: { Authorization: `Bearer ${input.accessToken}` },
        redirect: "error",
        signal: AbortSignal.timeout(8000),
      },
    );
    if (check.ok) {
      const meta = (await check.json()) as { id?: string; trashed?: boolean };
      if (meta.id && !meta.trashed) {
        return meta.id;
      }
    }
  }

  const folderName = (input.folderName ?? "OpenRide Seguranca").replace(/['"\\]/g, "").slice(0, 80);
  const createRes = await fetchFn("https://www.googleapis.com/drive/v3/files?fields=id", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${input.accessToken}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      name: folderName,
      mimeType: "application/vnd.google-apps.folder",
    }),
    redirect: "error",
    signal: AbortSignal.timeout(8000),
  });
  if (!createRes.ok) {
    throw new Error(`Falha ao criar pasta de segurança no Google Drive (HTTP ${createRes.status}).`);
  }
  const created = (await createRes.json()) as { id?: string };
  if (!created.id) {
    throw new Error("Google Drive não retornou ID da pasta criada.");
  }
  return created.id;
}

export async function uploadSafetyRecordingToGoogleDrive(input: {
  accessToken: string;
  folderId: string;
  fileName: string;
  mimeType: string;
  description?: string;
  content: Buffer;
  fetchImpl?: typeof fetch;
}): Promise<{ fileId: string; webViewLink?: string }> {
  const fetchFn = input.fetchImpl ?? fetch;
  const safeName = input.fileName.replace(/[^\w.\- ()]/g, "_").slice(0, 120) || "openride-recording.webm";
  const rawBaseMime = String(input.mimeType ?? "").split(";")[0]?.trim().toLowerCase() ?? "";
  const safeMime = /^(?:audio|video)\/[a-z0-9.+-]{1,32}$/.test(rawBaseMime)
    ? rawBaseMime
    : "application/octet-stream";
  const boundary = `openride_drive_${crypto.randomBytes(12).toString("hex")}`;
  const metadataJson = JSON.stringify({
    name: safeName,
    parents: [input.folderId],
    description: input.description?.slice(0, 300),
  });

  const body = Buffer.concat([
    Buffer.from(
      `--${boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n${metadataJson}\r\n` +
        `--${boundary}\r\nContent-Type: ${safeMime}\r\n\r\n`,
      "utf8",
    ),
    input.content,
    Buffer.from(`\r\n--${boundary}--\r\n`, "utf8"),
  ]);

  const res = await fetchFn(
    "https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&fields=id,webViewLink",
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${input.accessToken}`,
        "Content-Type": `multipart/related; boundary=${boundary}`,
      },
      body,
      redirect: "error",
      signal: AbortSignal.timeout(25_000),
    },
  );
  if (!res.ok) {
    throw new Error(`Falha ao enviar gravação para o Google Drive (HTTP ${res.status}).`);
  }
  const uploaded = (await res.json()) as { id?: string; webViewLink?: string };
  if (!uploaded.id) {
    throw new Error("Google Drive não retornou ID do arquivo enviado.");
  }
  return {
    fileId: uploaded.id,
    webViewLink:
      typeof uploaded.webViewLink === "string" && uploaded.webViewLink.startsWith("https://")
        ? uploaded.webViewLink
        : `https://drive.google.com/file/d/${encodeURIComponent(uploaded.id)}/view`,
  };
}
