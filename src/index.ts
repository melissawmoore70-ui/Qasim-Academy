import {
  createSession, getAuth, hashPassword, requireRole, secureEqual, sha256Hex, verifyPassword,
} from "./security";
import {
  detectImage, jsonResponse, renderCertificatePdf, renderCertificateSvg, validateLayout,
} from "./certificates";
import type { AuthContext, CertificateRow, CourseRow, Env, LayoutElement, TemplateRow, UserRow } from "./types";

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const REG_ID_RE = /^[A-Z0-9-]{6,40}$/;
const MAX_JSON_BYTES = 1_000_000;
const MAX_CSV_BYTES = 2_000_000;
const MAX_CSV_ROWS = 50;
const encoder = new TextEncoder();

class HttpError extends Error {
  constructor(public status: number, message: string, public detail?: unknown) { super(message); }
}

function fail(status: number, message: string, detail?: unknown): never {
  throw new HttpError(status, message, detail);
}

function ok(data: unknown, status = 200): Response {
  return jsonResponse(data, status, { "Cache-Control": "no-store" });
}

function id(): string { return crypto.randomUUID(); }
function nowSeconds(): number { return Math.floor(Date.now() / 1000); }
function text(value: unknown, max = 5000): string {
  return String(value ?? "").trim().slice(0, max);
}
function bool(value: number | boolean): boolean { return value === 1 || value === true; }

async function readJson(request: Request): Promise<Record<string, unknown>> {
  const length = Number(request.headers.get("Content-Length") || 0);
  if (length > MAX_JSON_BYTES) fail(413, "Request body is too large.");
  let data: unknown;
  try { data = await request.json(); } catch { fail(400, "Request body must be valid JSON."); }
  if (!data || typeof data !== "object" || Array.isArray(data)) fail(400, "JSON object expected.");
  return data as Record<string, unknown>;
}

function corslessError(error: unknown): Response {
  if (error instanceof Response) return error;
  if (error instanceof HttpError) return jsonResponse(
    error.detail === undefined ? { detail: error.message } : { detail: error.message, errors: error.detail },
    error.status,
    { "Cache-Control": "no-store" },
  );
  console.error("Unhandled BioBridge request error", error);
  return jsonResponse({ detail: "Internal server error." }, 500, { "Cache-Control": "no-store" });
}

function checkHost(request: Request, env: Env): void {
  const hostname = new URL(request.url).hostname.toLowerCase();
  const allowed = (env.ALLOWED_HOSTS || "localhost,127.0.0.1,*.workers.dev,*.pages.dev")
    .split(",").map((host) => host.trim().toLowerCase()).filter(Boolean);
  const match = allowed.some((rule) => rule.startsWith("*.")
    ? hostname.endsWith(rule.slice(1)) && hostname.length > rule.length - 1
    : hostname === rule);
  if (!match) fail(400, "Host is not on the configured allow-list.");
}

function addSecurityHeaders(response: Response, request: Request): Response {
  const headers = new Headers(response.headers);
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("X-Frame-Options", "DENY");
  headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
  headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  headers.set("Content-Security-Policy", "default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'");
  if (new URL(request.url).protocol === "https:") headers.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  if (new URL(request.url).pathname.startsWith("/api/")) headers.set("Cache-Control", "no-store");
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}

async function writeAudit(env: Env, actorId: string | null, action: string, entityType: string,
                          entityId: string, details: Record<string, unknown> = {}): Promise<void> {
  await env.DB.prepare(
    "INSERT INTO audit_events (id, actor_id, action, entity_type, entity_id, details_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
  ).bind(id(), actorId, action, entityType, entityId, JSON.stringify(details), nowSeconds()).run();
}

async function login(request: Request, env: Env): Promise<Response> {
  const body = await readJson(request);
  const email = text(body.email, 320).toLowerCase();
  const password = String(body.password ?? "");
  if (!EMAIL_RE.test(email) || password.length < 1 || password.length > 128) fail(401, "Email or password is incorrect.");
  const user = await env.DB.prepare("SELECT * FROM users WHERE email = ? LIMIT 1").bind(email).first<UserRow>();
  const now = nowSeconds();
  if (user?.locked_until && user.locked_until > now) fail(429, "Too many attempts. Wait 15 minutes and try again.");
  const valid = user ? await verifyPassword(password, user.password_hash) : false;
  if (!user || !valid) {
    if (user) {
      const attempts = user.failed_login_attempts + 1;
      const lockedUntil = attempts >= 8 ? now + 900 : null;
      await env.DB.prepare(
        "UPDATE users SET failed_login_attempts = ?, locked_until = ? WHERE id = ?",
      ).bind(lockedUntil ? 0 : attempts, lockedUntil, user.id).run();
    }
    fail(401, "Email or password is incorrect.");
  }
  if (!bool(user.is_active)) fail(403, "Your account is awaiting administrator approval.");
  await env.DB.prepare("UPDATE users SET failed_login_attempts = 0, locked_until = NULL WHERE id = ?").bind(user.id).run();
  const session = await createSession(env, user.id);
  return ok({ access_token: session.token, token_type: "bearer", expires_at: session.expiresAt,
    role: user.role, user: { id: user.id, email: user.email, full_name: user.full_name } });
}

async function registerStudent(request: Request, env: Env): Promise<Response> {
  const body = await readJson(request);
  const fullName = text(body.full_name, 255).replace(/\s+/g, " ");
  const email = text(body.email, 320).toLowerCase();
  const password = String(body.password ?? "");
  if (fullName.length < 2 || !EMAIL_RE.test(email)) fail(422, "Enter a valid name and email address.");
  if (password.length < 10 || password.length > 128) fail(422, "Password must be 10–128 characters.");
  const already = await env.DB.prepare("SELECT id FROM users WHERE email = ? LIMIT 1").bind(email).first<{ id: string }>();
  if (already) fail(409, "An account already exists for this email.");
  await env.DB.prepare(
    "INSERT INTO users (id, email, full_name, password_hash, role, is_active, created_at) VALUES (?, ?, ?, ?, 'student', 0, ?)",
  ).bind(id(), email, fullName, await hashPassword(password), nowSeconds()).run();
  return ok({ status: "pending_approval", message: "Account created. The academy team must approve it before sign-in." }, 201);
}

async function bootstrapAdmin(request: Request, env: Env): Promise<Response> {
  if (!env.ADMIN_BOOTSTRAP_SECRET) fail(503, "Admin bootstrap is not configured. Add ADMIN_BOOTSTRAP_SECRET in Cloudflare secrets.");
  const supplied = request.headers.get("X-Bootstrap-Secret") || "";
  if (!secureEqual(supplied, env.ADMIN_BOOTSTRAP_SECRET)) fail(401, "Invalid bootstrap secret.");
  const count = await env.DB.prepare("SELECT COUNT(*) AS n FROM users WHERE role = 'admin'").first<{ n: number }>();
  if ((count?.n ?? 0) > 0) fail(409, "An administrator already exists. Bootstrap is one-time only.");
  const body = await readJson(request);
  const fullName = text(body.full_name, 255).replace(/\s+/g, " ");
  const email = text(body.email, 320).toLowerCase();
  const password = String(body.password ?? "");
  if (fullName.length < 2 || !EMAIL_RE.test(email) || password.length < 14 || password.length > 128) {
    fail(422, "Provide a valid name/email and a password of at least 14 characters.");
  }
  const passwordHash = await hashPassword(password);
  const claim = await env.DB.prepare(
    "INSERT INTO admin_bootstrap_guard (singleton_id, claimed_at) VALUES (1, ?) ON CONFLICT(singleton_id) DO NOTHING",
  ).bind(nowSeconds()).run();
  if (!claim.meta.changes) fail(409, "Admin bootstrap has already been claimed.");
  const created = id();
  try {
    await env.DB.prepare(
      "INSERT INTO users (id, email, full_name, password_hash, role, is_active, created_at) VALUES (?, ?, ?, ?, 'admin', 1, ?)",
    ).bind(created, email, fullName, passwordHash, nowSeconds()).run();
    await writeAudit(env, created, "bootstrap_admin", "user", created);
  } catch (error) {
    const adminCount = await env.DB.prepare("SELECT COUNT(*) AS n FROM users WHERE role = 'admin'").first<{ n: number }>();
    if ((adminCount?.n ?? 0) === 0) {
      await env.DB.prepare("DELETE FROM admin_bootstrap_guard WHERE singleton_id = 1").run();
      if (String(error).includes("UNIQUE constraint failed: users.email")) fail(409, "That email address is already in use.");
    }
    throw error;
  }
  return ok({ status: "created", email }, 201);
}

async function authRoute(request: Request, env: Env, path: string): Promise<Response | null> {
  if (path === "/api/auth/login" && request.method === "POST") return login(request, env);
  if (path === "/api/auth/register" && request.method === "POST") return registerStudent(request, env);
  if (path === "/api/admin/bootstrap" && request.method === "POST") return bootstrapAdmin(request, env);
  if (path === "/api/auth/me" && request.method === "GET") {
    const auth = await getAuth(request, env);
    if (!auth) fail(401, "Please sign in again.");
    return ok({ id: auth.user.id, email: auth.user.email, full_name: auth.user.full_name, role: auth.user.role });
  }
  if (path === "/api/auth/logout" && request.method === "POST") {
    const auth = await getAuth(request, env);
    if (auth) await env.DB.prepare("DELETE FROM sessions WHERE id = ?").bind(auth.sessionId).run();
    return ok({ status: "signed_out" });
  }
  if (path === "/api/auth/change-password" && request.method === "POST") {
    const auth = await getAuth(request, env);
    if (!auth) fail(401, "Please sign in again.");
    const body = await readJson(request);
    const current = String(body.current_password ?? "");
    const next = String(body.new_password ?? "");
    if (next.length < 10 || next.length > 128) fail(422, "New password must be 10–128 characters.");
    if (!await verifyPassword(current, auth.user.password_hash)) fail(400, "Current password is incorrect.");
    await env.DB.prepare("UPDATE users SET password_hash = ? WHERE id = ?").bind(await hashPassword(next), auth.user.id).run();
    await env.DB.prepare("DELETE FROM sessions WHERE user_id = ? AND token_hash != ?").bind(auth.user.id, auth.tokenHash).run();
    await writeAudit(env, auth.user.id, "change_password", "user", auth.user.id);
    return ok({ status: "password_updated" });
  }
  return null;
}

async function adminCourses(request: Request, env: Env, auth: AuthContext, path: string): Promise<Response | null> {
  if (path === "/api/courses" && request.method === "GET") {
    const { results } = await env.DB.prepare("SELECT * FROM courses WHERE is_active = 1 ORDER BY title").all<CourseRow>();
    return ok(results);
  }
  if (path === "/api/courses" && request.method === "POST") {
    const body = await readJson(request);
    const code = text(body.code, 64).toUpperCase();
    const title = text(body.title, 255);
    if (!/^[A-Z0-9_-]{2,64}$/.test(code) || title.length < 2) fail(422, "Course code/title is invalid.");
    const courseId = id();
    const now = nowSeconds();
    try {
      await env.DB.prepare(
        "INSERT INTO courses (id, code, title, description, duration, fee_label, is_active, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)",
      ).bind(courseId, code, title, text(body.description, 5000), text(body.duration, 80), text(body.fee_label, 80), now, now).run();
    } catch { fail(409, "Course code already exists."); }
    await writeAudit(env, auth.user.id, "create_course", "course", courseId, { code, title });
    return ok({ id: courseId, code, title }, 201);
  }
  const match = path.match(/^\/api\/courses\/([0-9a-f-]{36})$/i);
  if (!match) return null;
  const courseId = match[1];
  if (request.method === "PUT") {
    const body = await readJson(request);
    const code = text(body.code, 64).toUpperCase();
    const title = text(body.title, 255);
    if (!/^[A-Z0-9_-]{2,64}$/.test(code) || title.length < 2) fail(422, "Course code/title is invalid.");
    try {
      const result = await env.DB.prepare(
        "UPDATE courses SET code = ?, title = ?, description = ?, duration = ?, fee_label = ?, updated_at = ? WHERE id = ? AND is_active = 1",
      ).bind(code, title, text(body.description, 5000), text(body.duration, 80), text(body.fee_label, 80), nowSeconds(), courseId).run();
      if (!result.meta.changes) fail(404, "Course not found.");
    } catch (error) { if (error instanceof HttpError) throw error; fail(409, "Course code already exists."); }
    await writeAudit(env, auth.user.id, "update_course", "course", courseId, { code, title });
    return ok({ id: courseId, code, title });
  }
  if (request.method === "DELETE") {
    const result = await env.DB.prepare("UPDATE courses SET is_active = 0, updated_at = ? WHERE id = ? AND is_active = 1")
      .bind(nowSeconds(), courseId).run();
    if (!result.meta.changes) fail(404, "Course not found.");
    await writeAudit(env, auth.user.id, "archive_course", "course", courseId);
    return new Response(null, { status: 204 });
  }
  return null;
}

async function templatesRoute(request: Request, env: Env, auth: AuthContext, path: string): Promise<Response | null> {
  if (path === "/api/templates" && request.method === "GET") {
    const { results } = await env.DB.prepare(
      "SELECT id, name, image_width, image_height, layout_json, created_at FROM certificate_templates WHERE is_active = 1 ORDER BY created_at DESC",
    ).all<Pick<TemplateRow, "id" | "name" | "image_width" | "image_height" | "layout_json" | "created_at">>();
    return ok(results.map((item) => ({ ...item, layout_schema: JSON.parse(item.layout_json) })));
  }
  if (path !== "/api/templates" || request.method !== "POST") return null;
  const length = Number(request.headers.get("Content-Length") || 0);
  if (length > 22 * 1024 * 1024) fail(413, "Template upload request exceeds 22 MB.");
  const form = await request.formData();
  const name = text(form.get("name"), 160);
  const file = form.get("image_file");
  const layoutText = text(form.get("layout_json"), 100_000);
  if (name.length < 2 || !(file instanceof File)) fail(422, "Template name and image are required.");
  let rawLayout: unknown;
  try { rawLayout = JSON.parse(layoutText); } catch { fail(422, "Layout JSON is invalid."); }
  const bytes = new Uint8Array(await file.arrayBuffer());
  const image = detectImage(bytes);
  const layout = validateLayout(rawLayout, image.width, image.height);
  const templateId = id();
  const extension = image.contentType === "image/png" ? "png" : "jpg";
  const objectKey = `templates/${templateId}.${extension}`;
  await env.FILES.put(objectKey, bytes, { httpMetadata: { contentType: image.contentType } });
  const now = nowSeconds();
  try {
    await env.DB.prepare(
      "INSERT INTO certificate_templates (id, name, object_key, content_type, image_width, image_height, layout_json, is_active, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)",
    ).bind(templateId, name, objectKey, image.contentType, image.width, image.height, JSON.stringify(layout), now, now).run();
  } catch (error) {
    await env.FILES.delete(objectKey);
    throw error;
  }
  await writeAudit(env, auth.user.id, "create_template", "template", templateId, { name, width: image.width, height: image.height });
  return ok({ id: templateId, name, image_width: image.width, image_height: image.height, layout_schema: layout }, 201);
}

async function issueCertificate(env: Env, actor: UserRow, body: Record<string, unknown>): Promise<Record<string, string>> {
  const studentName = text(body.student_name, 255).replace(/\s+/g, " ");
  const studentEmail = text(body.student_email, 320).toLowerCase() || null;
  const courseId = text(body.course_id, 36);
  const templateId = text(body.template_id, 36);
  const issueDate = text(body.issue_date, 10) || new Date().toISOString().slice(0, 10);
  if (studentName.length < 1 || !/^\d{4}-\d{2}-\d{2}$/.test(issueDate)) throw new Error("Student name and ISO issue date are required.");
  if (studentEmail && !EMAIL_RE.test(studentEmail)) throw new Error("Student email is invalid.");
  const course = await env.DB.prepare("SELECT * FROM courses WHERE id = ? AND is_active = 1 LIMIT 1").bind(courseId).first<CourseRow>();
  const template = await env.DB.prepare("SELECT * FROM certificate_templates WHERE id = ? AND is_active = 1 LIMIT 1").bind(templateId).first<TemplateRow>();
  if (!course || !template) throw new Error("Select an active course and certificate template.");
  const requestedId = text(body.registration_id, 40).toUpperCase();
  let registrationId = requestedId || `BB-${crypto.randomUUID().replace(/-/g, "").slice(0, 16).toUpperCase()}`;
  if (!REG_ID_RE.test(registrationId)) throw new Error("Registration ID must contain 6–40 letters, numbers, or hyphens.");
  const duplicate = await env.DB.prepare("SELECT id FROM certificates WHERE registration_id = ? LIMIT 1").bind(registrationId).first<{ id: string }>();
  if (duplicate) throw new Error("Registration ID already exists.");

  const templateObject = await env.FILES.get(template.object_key);
  if (!templateObject) throw new Error("Certificate background file is missing from R2.");
  const templateBytes = new Uint8Array(await templateObject.arrayBuffer());
  const layout = JSON.parse(template.layout_json) as LayoutElement[];
  const values: Record<string, string> = {
    name: studentName,
    course: course.title,
    issue_date: issueDate,
    registration_id: registrationId,
  };
  const svg = renderCertificateSvg(templateBytes, template.content_type, template, layout, values, registrationId);
  const pdf = await renderCertificatePdf(env, templateBytes, template.content_type, template, layout, values, registrationId);
  const certificateId = id();
  const svgKey = `certificates/${certificateId}.svg`;
  const pdfKey = `certificates/${certificateId}.pdf`;
  await Promise.all([
    env.FILES.put(svgKey, svg, { httpMetadata: { contentType: "image/svg+xml; charset=utf-8" } }),
    env.FILES.put(pdfKey, pdf, { httpMetadata: { contentType: "application/pdf" } }),
  ]);
  const linked = studentEmail
    ? await env.DB.prepare("SELECT id FROM users WHERE email = ? AND role = 'student' LIMIT 1").bind(studentEmail).first<{ id: string }>()
    : null;
  try {
    await env.DB.prepare(
      `INSERT INTO certificates (id, registration_id, student_name, student_email, student_id, course_id,
       template_id, issue_date, status, svg_key, pdf_key, created_by, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'verified', ?, ?, ?, ?)`,
    ).bind(certificateId, registrationId, studentName, studentEmail, linked?.id ?? null, course.id,
      template.id, issueDate, svgKey, pdfKey, actor.id, nowSeconds()).run();
    await writeAudit(env, actor.id, "issue_certificate", "certificate", registrationId,
      { student_name: studentName, course_id: course.id });
  } catch (error) {
    await Promise.all([env.FILES.delete(svgKey), env.FILES.delete(pdfKey)]);
    throw error;
  }
  return {
    registration_id: registrationId,
    status: "verified",
    verification_url: `/verify/${encodeURIComponent(registrationId)}`,
    certificate_url: `/media/${certificateId}.svg`,
    download_url: `/api/certificates/${encodeURIComponent(registrationId)}/download`,
  };
}

function parseCsv(input: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let cell = "";
  let quoted = false;
  for (let i = 0; i < input.length; i++) {
    const char = input[i];
    if (quoted) {
      if (char === '"' && input[i + 1] === '"') { cell += '"'; i++; }
      else if (char === '"') quoted = false;
      else cell += char;
    } else if (char === '"' && cell.length === 0) quoted = true;
    else if (char === ",") { row.push(cell); cell = ""; }
    else if (char === "\n") { row.push(cell.replace(/\r$/, "")); if (row.some((value) => value.trim())) rows.push(row); row = []; cell = ""; }
    else cell += char;
  }
  row.push(cell.replace(/\r$/, ""));
  if (row.some((value) => value.trim())) rows.push(row);
  if (quoted) throw new Error("CSV contains an unclosed quoted field.");
  return rows;
}

async function verifyCertificate(env: Env, regId: string): Promise<Response> {
  const certificate = await env.DB.prepare(
    `SELECT c.registration_id, c.student_name, c.student_email, c.issue_date, c.status,
            c.id, c.svg_key, co.title AS course_title
     FROM certificates c JOIN courses co ON co.id = c.course_id
     WHERE c.registration_id = ? AND c.status = 'verified' LIMIT 1`,
  ).bind(regId).first<CertificateRow & { course_title: string }>();
  if (!certificate) fail(404, "Certificate not found or not verified.");
  return ok({
    registration_id: certificate.registration_id,
    status: "verified",
    student_name: certificate.student_name,
    course_title: certificate.course_title,
    issue_date: certificate.issue_date,
    certificate_url: `/media/${certificate.id}.svg`,
    download_url: `/api/certificates/${encodeURIComponent(regId)}/download`,
  });
}

async function publicCertificateDownload(request: Request, env: Env, path: string): Promise<Response | null> {
  const match = path.match(/^\/api\/certificates\/([A-Z0-9-]{6,40})\/download$/i);
  if (!match || request.method !== "GET") return null;
  const regId = match[1].toUpperCase();
  const format = new URL(request.url).searchParams.get("format") === "svg" ? "svg" : "pdf";
  const row = await env.DB.prepare(
    "SELECT registration_id, status, svg_key, pdf_key FROM certificates WHERE registration_id = ? AND status = 'verified' LIMIT 1",
  ).bind(regId).first<Pick<CertificateRow, "registration_id" | "status" | "svg_key" | "pdf_key">>();
  if (!row) fail(404, "Certificate not found or not verified.");
  const key = format === "svg" ? row.svg_key : row.pdf_key;
  const object = await env.FILES.get(key);
  if (!object) fail(404, "Certificate file is unavailable.");
  return new Response(await object.arrayBuffer(), {
    headers: {
      "Content-Type": format === "svg" ? "image/svg+xml; charset=utf-8" : "application/pdf",
      "Content-Disposition": `attachment; filename=\"${regId}.${format}\"`,
      "Cache-Control": "private, no-store",
      "X-Content-Type-Options": "nosniff",
    },
  });
}

async function publicCourses(env: Env): Promise<Response> {
  const { results } = await env.DB.prepare(
    "SELECT id, code, title, description, duration, fee_label FROM courses WHERE is_active = 1 ORDER BY title",
  ).all<CourseRow>();
  return ok(results);
}

async function studentCertificates(env: Env, auth: AuthContext): Promise<Response> {
  const { results } = await env.DB.prepare(
    `SELECT c.registration_id, c.student_name, c.issue_date, c.status, co.title AS course_title
     FROM certificates c JOIN courses co ON co.id = c.course_id
     WHERE c.status = 'verified' AND (c.student_id = ? OR c.student_email = ?)
     ORDER BY c.issue_date DESC, c.created_at DESC`,
  ).bind(auth.user.id, auth.user.email).all<Record<string, string>>();
  return ok(results.map((item) => ({ ...item,
    download_url: `/api/certificates/${encodeURIComponent(item.registration_id)}/download`,
    png_url: `/api/certificates/${encodeURIComponent(item.registration_id)}/download?format=svg`,
  })));
}

async function adminStudents(request: Request, env: Env, auth: AuthContext, path: string): Promise<Response | null> {
  if (path === "/api/admin/students" && request.method === "GET") {
    const { results } = await env.DB.prepare(
      "SELECT id, email, full_name, is_active, created_at FROM users WHERE role = 'student' ORDER BY is_active, created_at DESC",
    ).all<{ id: string; email: string; full_name: string; is_active: number; created_at: number }>();
    return ok(results.map((row) => ({ ...row, is_active: bool(row.is_active), created_at: new Date(row.created_at * 1000).toISOString() })));
  }
  if (path === "/api/admin/students" && request.method === "POST") {
    const body = await readJson(request);
    const name = text(body.full_name, 255).replace(/\s+/g, " ");
    const email = text(body.email, 320).toLowerCase();
    const password = String(body.password ?? "");
    if (name.length < 2 || !EMAIL_RE.test(email) || password.length < 10 || password.length > 128) {
      fail(422, "Enter a valid name/email and password of at least 10 characters.");
    }
    const studentId = id();
    try {
      await env.DB.prepare(
        "INSERT INTO users (id, email, full_name, password_hash, role, is_active, created_at) VALUES (?, ?, ?, ?, 'student', 1, ?)",
      ).bind(studentId, email, name, await hashPassword(password), nowSeconds()).run();
    } catch { fail(409, "A student account already exists for this email."); }
    await writeAudit(env, auth.user.id, "create_student", "user", studentId, { email });
    return ok({ id: studentId, email, full_name: name, is_active: true }, 201);
  }
  const approve = path.match(/^\/api\/admin\/students\/([0-9a-f-]{36})\/approve$/i);
  if (approve && request.method === "POST") {
    const result = await env.DB.prepare("UPDATE users SET is_active = 1 WHERE id = ? AND role = 'student'").bind(approve[1]).run();
    if (!result.meta.changes) fail(404, "Student account not found.");
    await writeAudit(env, auth.user.id, "approve_student", "user", approve[1]);
    return ok({ status: "approved" });
  }
  return null;
}

async function adminCertificates(request: Request, env: Env, auth: AuthContext, path: string): Promise<Response | null> {
  if (path === "/api/admin/certificates" && request.method === "GET") {
    const { results } = await env.DB.prepare(
      `SELECT c.registration_id, c.student_name, c.student_email, c.issue_date, c.status, co.title AS course_title
       FROM certificates c JOIN courses co ON co.id = c.course_id ORDER BY c.created_at DESC LIMIT 250`,
    ).all<Record<string, string>>();
    return ok(results);
  }
  const match = path.match(/^\/api\/admin\/certificates\/([A-Z0-9-]{6,40})\/revoke$/i);
  if (match && request.method === "POST") {
    const regId = match[1].toUpperCase();
    const result = await env.DB.prepare("UPDATE certificates SET status = 'revoked' WHERE registration_id = ? AND status != 'revoked'").bind(regId).run();
    if (!result.meta.changes) {
      const exists = await env.DB.prepare("SELECT id FROM certificates WHERE registration_id = ?").bind(regId).first<{ id: string }>();
      if (!exists) fail(404, "Certificate not found.");
    }
    await writeAudit(env, auth.user.id, "revoke_certificate", "certificate", regId);
    return ok({ status: "revoked", registration_id: regId });
  }
  return null;
}

async function handleApi(request: Request, env: Env, path: string): Promise<Response> {
  const method = request.method;
  if (path === "/api/healthz" && method === "GET") return ok({ status: "ok" });
  if (path === "/api/readyz" && method === "GET") {
    await env.DB.prepare("SELECT 1").first();
    return ok({ status: "ready" });
  }
  const authResponse = await authRoute(request, env, path);
  if (authResponse) return authResponse;
  if (path === "/api/public/courses" && method === "GET") return publicCourses(env);

  if (path === "/api/verify" && method === "GET") {
    const reg = text(new URL(request.url).searchParams.get("reg_id"), 40).toUpperCase();
    if (!REG_ID_RE.test(reg)) fail(404, "Certificate not found.");
    return verifyCertificate(env, reg);
  }
  const directVerify = path.match(/^\/api\/verify\/([A-Z0-9-]{6,40})$/i);
  if (directVerify && method === "GET") return verifyCertificate(env, directVerify[1].toUpperCase());
  const publicDownload = await publicCertificateDownload(request, env, path);
  if (publicDownload) return publicDownload;

  if (path === "/api/student/certificates" && method === "GET") {
    const auth = await requireRole(request, env, "student");
    return studentCertificates(env, auth);
  }
  if (path === "/api/dashboard" && method === "GET") {
    await requireRole(request, env, "admin");
    const queries = await Promise.all([
      env.DB.prepare("SELECT COUNT(*) AS n FROM courses WHERE is_active = 1").first<{ n: number }>(),
      env.DB.prepare("SELECT COUNT(*) AS n FROM certificate_templates WHERE is_active = 1").first<{ n: number }>(),
      env.DB.prepare("SELECT COUNT(*) AS n FROM certificates WHERE status = 'verified'").first<{ n: number }>(),
    ]);
    return ok({ courses: queries[0]?.n ?? 0, templates: queries[1]?.n ?? 0, verified_certificates: queries[2]?.n ?? 0 });
  }

  const adminAuth = await requireRole(request, env, "admin");
  return await adminCourses(request, env, adminAuth, path)
    || await templatesRoute(request, env, adminAuth, path)
    || await adminStudents(request, env, adminAuth, path)
    || await adminCertificates(request, env, adminAuth, path)
    || await certificateRoutes(request, env, adminAuth, path)
    || jsonResponse({ detail: "API route not found." }, 404);
}

async function certificateRoutes(request: Request, env: Env, auth: AuthContext, path: string): Promise<Response | null> {
  if (path === "/api/certificates/generate" && request.method === "POST") {
    const body = await readJson(request);
    try {
      const result = await issueCertificate(env, auth.user, body);
      return ok(result, 201);
    } catch (error) {
      if (error instanceof Error) fail(422, error.message);
      throw error;
    }
  }
  if (path === "/api/certificates/import-csv" && request.method === "POST") {
    const form = await request.formData();
    const file = form.get("csv_file");
    if (!(file instanceof File) || file.size > MAX_CSV_BYTES) fail(413, "Select a CSV file smaller than 2 MB.");
    let csvRows: string[][];
    try { csvRows = parseCsv((await file.text()).replace(/^\uFEFF/, "")); } catch (error) { fail(422, error instanceof Error ? error.message : "Invalid CSV file."); }
    if (csvRows.length < 2) fail(422, "CSV must include a header and at least one student.");
    if (csvRows.length - 1 > MAX_CSV_ROWS) fail(422, `CSV maximum is ${MAX_CSV_ROWS} student rows per request.`);
    const headers = csvRows[0].map((item) => item.trim().toLowerCase());
    if (!headers.includes("student_name")) fail(422, "CSV requires a student_name column.");
    const courseId = text(form.get("course_id"), 36);
    const templateId = text(form.get("template_id"), 36);
    const indices = { name: headers.indexOf("student_name"), email: headers.indexOf("email"), date: headers.indexOf("issue_date"), reg: headers.indexOf("registration_id") };
    const created: Record<string, string>[] = [];
    const errors: Record<string, unknown>[] = [];
    const ids = new Set<string>();
    for (let i = 1; i < csvRows.length; i++) {
      const row = csvRows[i];
      const body: Record<string, unknown> = {
        student_name: row[indices.name] || "",
        student_email: indices.email >= 0 ? row[indices.email] || "" : "",
        issue_date: indices.date >= 0 ? row[indices.date] || "" : "",
        registration_id: indices.reg >= 0 ? row[indices.reg] || "" : "",
        course_id: courseId,
        template_id: templateId,
      };
      const rowId = text(body.registration_id, 40).toUpperCase();
      if (rowId && ids.has(rowId)) { errors.push({ line: i + 1, error: "Duplicate registration_id in this CSV." }); continue; }
      if (rowId) ids.add(rowId);
      try { created.push(await issueCertificate(env, auth.user, body)); }
      catch (error) { errors.push({ line: i + 1, error: error instanceof Error ? error.message : "Could not issue certificate." }); }
    }
    return ok({ issued: created.length, certificates: created, row_errors: errors });
  }

  return null;
}

async function media(request: Request, env: Env, path: string): Promise<Response> {
  const match = path.match(/^\/media\/([0-9a-f-]{36})\.svg$/i);
  if (!match) fail(404, "Certificate media not found.");
  const certificate = await env.DB.prepare(
    "SELECT svg_key FROM certificates WHERE id = ? AND status = 'verified' LIMIT 1",
  ).bind(match[1]).first<{ svg_key: string }>();
  if (!certificate) fail(404, "Certificate media not found.");
  const object = await env.FILES.get(certificate.svg_key);
  if (!object) fail(404, "Certificate media not found.");
  return new Response(await object.arrayBuffer(), {
    headers: { "Content-Type": "image/svg+xml; charset=utf-8", "Cache-Control": "public, max-age=300", "X-Content-Type-Options": "nosniff" },
  });
}

async function staticAsset(request: Request, env: Env, filePath: string): Promise<Response> {
  const url = new URL(request.url);
  url.pathname = filePath;
  return env.ASSETS.fetch(new Request(url.toString(), { method: "GET", headers: request.headers }));
}

export default {
  async fetch(request: Request, env: Env, _ctx: ExecutionContext): Promise<Response> {
    try {
      checkHost(request, env);
      const url = new URL(request.url);
      const path = decodeURIComponent(url.pathname);
      let response: Response;
      if (path.startsWith("/api/")) response = await handleApi(request, env, path);
      else if (path.startsWith("/media/")) response = await media(request, env, path);
      else if (path === "/admin") response = await staticAsset(request, env, "/admin.html");
      else if (path === "/" && url.hostname.toLowerCase().startsWith("admin.")) response = await staticAsset(request, env, "/admin.html");
      else if (path === "/" || path.startsWith("/verify/")) response = await staticAsset(request, env, "/index.html");
      else response = await env.ASSETS.fetch(request);
      return addSecurityHeaders(response, request);
    } catch (error) {
      return addSecurityHeaders(corslessError(error), request);
    }
  },
};
