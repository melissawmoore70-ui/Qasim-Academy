import type { AuthContext, Env, UserRow } from "./types";

const enc = new TextEncoder();
const PASSWORD_ROUNDS = 310_000;
const SESSION_SECONDS = 24 * 60 * 60;

export function base64Url(bytes: Uint8Array): string {
  let binary = "";
  const step = 0x8000;
  for (let i = 0; i < bytes.length; i += step) {
    binary += String.fromCharCode(...bytes.subarray(i, i + step));
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function fromBase64Url(value: string): Uint8Array {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

export async function sha256Hex(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", enc.encode(value));
  return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

export async function hashPassword(password: string): Promise<string> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt, iterations: PASSWORD_ROUNDS, hash: "SHA-256" }, key, 256,
  );
  return `pbkdf2_sha256$${PASSWORD_ROUNDS}$${base64Url(salt)}$${base64Url(new Uint8Array(bits))}`;
}

export async function verifyPassword(password: string, stored: string): Promise<boolean> {
  try {
    const [scheme, roundsText, saltText, expectedText] = stored.split("$");
    const rounds = Number(roundsText);
    if (scheme !== "pbkdf2_sha256" || !Number.isInteger(rounds) || rounds < 200_000 || rounds > 1_000_000) {
      return false;
    }
    const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
    const bits = await crypto.subtle.deriveBits(
      { name: "PBKDF2", salt: fromBase64Url(saltText) as unknown as BufferSource, iterations: rounds, hash: "SHA-256" }, key, 256,
    );
    const actual = new Uint8Array(bits);
    const expected = fromBase64Url(expectedText);
    if (actual.length !== expected.length) return false;
    let diff = 0;
    for (let i = 0; i < actual.length; i++) diff |= actual[i] ^ expected[i];
    return diff === 0;
  } catch {
    return false;
  }
}

export function secureEqual(left: string, right: string): boolean {
  const a = enc.encode(left);
  const b = enc.encode(right);
  let diff = a.length ^ b.length;
  const max = Math.max(a.length, b.length);
  for (let i = 0; i < max; i++) diff |= (a[i % (a.length || 1)] || 0) ^ (b[i % (b.length || 1)] || 0);
  return diff === 0;
}

export async function createSession(env: Env, userId: string): Promise<{ token: string; expiresAt: number }> {
  const token = base64Url(crypto.getRandomValues(new Uint8Array(32)));
  const tokenHash = await sha256Hex(token);
  const expiresAt = Math.floor(Date.now() / 1000) + SESSION_SECONDS;
  await env.DB.prepare(
    "INSERT INTO sessions (id, user_id, token_hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)",
  ).bind(crypto.randomUUID(), userId, tokenHash, expiresAt, Math.floor(Date.now() / 1000)).run();
  return { token, expiresAt };
}

export async function getAuth(request: Request, env: Env): Promise<AuthContext | null> {
  const header = request.headers.get("Authorization") || "";
  if (!header.startsWith("Bearer ")) return null;
  const token = header.slice(7).trim();
  if (token.length < 30 || token.length > 200) return null;
  const tokenHash = await sha256Hex(token);
  const now = Math.floor(Date.now() / 1000);
  const result = await env.DB.prepare(
    `SELECT s.id AS session_id, s.user_id, s.token_hash, s.expires_at,
            u.id, u.email, u.full_name, u.password_hash, u.role, u.is_active,
            u.failed_login_attempts, u.locked_until, u.created_at
     FROM sessions s JOIN users u ON u.id = s.user_id
     WHERE s.token_hash = ? LIMIT 1`,
  ).bind(tokenHash).first<UserRow & { session_id: string; user_id: string; expires_at: number }>();
  if (!result || result.expires_at <= now || !result.is_active) {
    if (result && result.expires_at <= now) {
      await env.DB.prepare("DELETE FROM sessions WHERE id = ?").bind(result.session_id).run();
    }
    return null;
  }
  const user: UserRow = {
    id: result.id,
    email: result.email,
    full_name: result.full_name,
    password_hash: result.password_hash,
    role: result.role,
    is_active: result.is_active,
    failed_login_attempts: result.failed_login_attempts,
    locked_until: result.locked_until,
    created_at: result.created_at,
  };
  return { user, sessionId: result.session_id, tokenHash };
}

export async function requireRole(request: Request, env: Env, role: "admin" | "student"): Promise<AuthContext> {
  const auth = await getAuth(request, env);
  if (!auth) throw new Response(JSON.stringify({ detail: "Please sign in again." }), {
    status: 401, headers: { "Content-Type": "application/json" },
  });
  if (auth.user.role !== role) throw new Response(JSON.stringify({ detail: `${role} access required.` }), {
    status: 403, headers: { "Content-Type": "application/json" },
  });
  return auth;
}
