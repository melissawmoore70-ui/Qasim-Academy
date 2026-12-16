export interface Env {
  DB: D1Database;
  FILES: R2Bucket;
  ASSETS: Fetcher;
  ADMIN_BOOTSTRAP_SECRET?: string;
  ALLOWED_HOSTS?: string;
}

export interface UserRow {
  id: string;
  email: string;
  full_name: string;
  password_hash: string;
  role: "student" | "admin";
  is_active: number;
  failed_login_attempts: number;
  locked_until: number | null;
  created_at: number;
}

export interface CourseRow {
  id: string;
  code: string;
  title: string;
  description: string;
  duration: string;
  fee_label: string;
  is_active: number;
  created_at: number;
  updated_at: number;
}

export interface TemplateRow {
  id: string;
  name: string;
  object_key: string;
  content_type: "image/png" | "image/jpeg";
  image_width: number;
  image_height: number;
  layout_json: string;
  is_active: number;
  created_at: number;
  updated_at: number;
}

export interface CertificateRow {
  id: string;
  registration_id: string;
  student_name: string;
  student_email: string | null;
  student_id: string | null;
  course_id: string;
  template_id: string;
  issue_date: string;
  status: "pending" | "verified" | "revoked";
  svg_key: string;
  pdf_key: string;
  created_by: string | null;
  created_at: number;
}

export interface AuthContext {
  user: UserRow;
  sessionId: string;
  tokenHash: string;
}

export interface LayoutElement {
  field: "name" | "course" | "issue_date" | "registration_id" | "barcode";
  x: number;
  y: number;
  fontSize?: number;
  fontColor?: string;
  fontFamily?: "DejaVuSans.ttf" | "DejaVuSerif.ttf" | "DejaVuSerif-Bold.ttf";
  align?: "left" | "center" | "right";
  width?: number;
  height?: number;
}
