import bwipjs from "bwip-js";
import { PDFDocument, rgb } from "pdf-lib";
import fontkit from "@pdf-lib/fontkit";
import type { Env, LayoutElement, TemplateRow } from "./types";

const MAX_TEMPLATE_BYTES = 20 * 1024 * 1024;
const MAX_TEMPLATE_PIXELS = 40_000_000;
const SAFE_FONTS = new Set(["DejaVuSans.ttf", "DejaVuSerif.ttf", "DejaVuSerif-Bold.ttf"]);
const enc = new TextEncoder();
const fontCache = new Map<string, Promise<Uint8Array>>();

export function jsonResponse(data: unknown, status = 200, headers: HeadersInit = {}): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...headers },
  });
}

export function validateLayout(input: unknown, imageWidth: number, imageHeight: number): LayoutElement[] {
  if (!Array.isArray(input) || input.length < 1 || input.length > 20) {
    throw new Error("Layout must contain 1–20 dynamic field zones.");
  }
  const allowedFields = new Set(["name", "course", "issue_date", "registration_id", "barcode"]);
  return input.map((raw) => {
    if (!raw || typeof raw !== "object") throw new Error("Layout field must be an object.");
    const value = raw as Record<string, unknown>;
    const field = value.field;
    const x = Number(value.x);
    const y = Number(value.y);
    if (typeof field !== "string" || !allowedFields.has(field)) throw new Error("Unsupported certificate field.");
    if (!Number.isInteger(x) || !Number.isInteger(y) || x < 0 || y < 0 || x >= imageWidth || y >= imageHeight) {
      throw new Error("Layout coordinates must fit inside the uploaded image.");
    }
    const fontSize = Math.round(Number(value.fontSize ?? 36));
    if (fontSize < 6 || fontSize > 300) throw new Error("Font size must be between 6 and 300 pixels.");
    const fontColor = String(value.fontColor ?? "#0F172A");
    if (!/^#[0-9A-Fa-f]{6}$/.test(fontColor)) throw new Error("fontColor must be a six-digit hex color.");
    const align = value.align ?? "left";
    if (align !== "left" && align !== "center" && align !== "right") throw new Error("Invalid text alignment.");
    const fontFamily = String(value.fontFamily ?? "DejaVuSans.ttf");
    if (!SAFE_FONTS.has(fontFamily)) throw new Error("Unsupported font. Choose a bundled BioBridge font.");
    const element: LayoutElement = {
      field: field as LayoutElement["field"], x, y, fontSize, fontColor,
      align: align as LayoutElement["align"], fontFamily: fontFamily as LayoutElement["fontFamily"],
    };
    if (field === "barcode") {
      const width = Math.round(Number(value.width));
      const height = Math.round(Number(value.height));
      if (width < 80 || height < 30 || x + width > imageWidth || y + height > imageHeight) {
        throw new Error("Barcode zone must be at least 80×30px and fit inside the image.");
      }
      element.width = width;
      element.height = height;
    }
    return element;
  });
}

export function detectImage(bytes: Uint8Array): { contentType: "image/png" | "image/jpeg"; width: number; height: number } {
  if (bytes.length > MAX_TEMPLATE_BYTES) throw new Error("Template image exceeds the 20 MB upload limit.");
  if (bytes.length >= 24 && bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47) {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const width = view.getUint32(16);
    const height = view.getUint32(20);
    validateImageDimensions(width, height);
    return { contentType: "image/png", width, height };
  }
  if (bytes.length >= 4 && bytes[0] === 0xff && bytes[1] === 0xd8) {
    let offset = 2;
    while (offset + 9 < bytes.length) {
      if (bytes[offset] !== 0xff) { offset++; continue; }
      const marker = bytes[offset + 1];
      const segmentLength = (bytes[offset + 2] << 8) | bytes[offset + 3];
      if ([0xc0, 0xc1, 0xc2, 0xc3, 0xc5, 0xc6, 0xc7, 0xc9, 0xca, 0xcb, 0xcd, 0xce, 0xcf].includes(marker)) {
        const height = (bytes[offset + 5] << 8) | bytes[offset + 6];
        const width = (bytes[offset + 7] << 8) | bytes[offset + 8];
        validateImageDimensions(width, height);
        return { contentType: "image/jpeg", width, height };
      }
      if (segmentLength < 2) break;
      offset += 2 + segmentLength;
    }
  }
  throw new Error("Upload a valid PNG or JPEG certificate image.");
}

function validateImageDimensions(width: number, height: number): void {
  if (!width || !height || width > 12_000 || height > 12_000 || width * height > MAX_TEMPLATE_PIXELS) {
    throw new Error("Template dimensions exceed the safe 40-megapixel limit.");
  }
}

function xmlEscape(value: string): string {
  return value.replace(/[&<>"']/g, (char) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&apos;" })[char]!);
}

function base64(bytes: Uint8Array): string {
  let value = "";
  for (let i = 0; i < bytes.length; i += 0x8000) value += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(value);
}

function makeBarcode(registrationId: string): { svg: string; width: number; height: number; paths: Array<{ strokeWidth: number; d: string }> } {
  const raw = bwipjs.toSVG({ bcid: "code128", text: registrationId, scale: 2, height: 15, includetext: false, padding: 0 });
  const viewBox = raw.match(/viewBox="0 0 ([\d.]+) ([\d.]+)"/);
  if (!viewBox) throw new Error("Could not render barcode.");
  const width = Number(viewBox[1]);
  const height = Number(viewBox[2]);
  const paths = [...raw.matchAll(/<path\b[^>]*stroke-width="([\d.]+)"[^>]*\bd="([^"]+)"[^>]*\/?\s*>/g)]
    .map((match) => ({ strokeWidth: Number(match[1]), d: match[2] }));
  if (!paths.length) throw new Error("Barcode renderer did not return bars.");
  return { svg: raw, width, height, paths };
}

function textValue(field: LayoutElement["field"], values: Record<string, string>): string {
  return values[field] ?? "";
}

export function renderCertificateSvg(
  templateBytes: Uint8Array,
  contentType: string,
  template: TemplateRow,
  layout: LayoutElement[],
  values: Record<string, string>,
  registrationId: string,
): string {
  const background = `data:${contentType};base64,${base64(templateBytes)}`;
  const zones = layout.map((zone) => {
    if (zone.field === "barcode") {
      const barcode = makeBarcode(registrationId);
      return `<svg x="${zone.x}" y="${zone.y}" width="${zone.width}" height="${zone.height}" viewBox="0 0 ${barcode.width} ${barcode.height}" preserveAspectRatio="none">${barcode.paths.map((path) => `<path stroke="#000" fill="none" stroke-width="${path.strokeWidth}" d="${path.d}"/>`).join("")}</svg>`;
    }
    const anchor = zone.align === "center" ? "middle" : zone.align === "right" ? "end" : "start";
    const font = zone.fontFamily ?? "DejaVuSans.ttf";
    return `<text x="${zone.x}" y="${zone.y}" dominant-baseline="middle" text-anchor="${anchor}" font-family="${font}" font-size="${zone.fontSize}" fill="${zone.fontColor}">${xmlEscape(textValue(zone.field, values))}</text>`;
  }).join("\n");
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${template.image_width}" height="${template.image_height}" viewBox="0 0 ${template.image_width} ${template.image_height}"><image href="${background}" x="0" y="0" width="${template.image_width}" height="${template.image_height}" preserveAspectRatio="none"/>${zones}</svg>`;
}

async function loadFont(env: Env, fileName: string): Promise<Uint8Array> {
  let cached = fontCache.get(fileName);
  if (!cached) {
    cached = (async () => {
      const url = new URL(`/assets/${encodeURIComponent(fileName)}`, "https://biobridge-assets.invalid");
      const response = await env.ASSETS.fetch(new Request(url));
      if (!response.ok) throw new Error(`Bundled font is missing: ${fileName}`);
      return new Uint8Array(await response.arrayBuffer());
    })();
    fontCache.set(fileName, cached);
  }
  return new Uint8Array(await cached);
}

function parseColor(value: string | undefined) {
  const hex = (value ?? "#0F172A").replace("#", "");
  return rgb(parseInt(hex.slice(0, 2), 16) / 255,
    parseInt(hex.slice(2, 4), 16) / 255, parseInt(hex.slice(4, 6), 16) / 255);
}

export async function renderCertificatePdf(
  env: Env,
  templateBytes: Uint8Array,
  contentType: string,
  template: TemplateRow,
  layout: LayoutElement[],
  values: Record<string, string>,
  registrationId: string,
): Promise<Uint8Array> {
  const doc = await PDFDocument.create();
  doc.registerFontkit(fontkit);
  const pxToPt = 0.75;
  const pageWidth = template.image_width * pxToPt;
  const pageHeight = template.image_height * pxToPt;
  const page = doc.addPage([pageWidth, pageHeight]);
  const image = contentType === "image/png" ? await doc.embedPng(templateBytes) : await doc.embedJpg(templateBytes);
  page.drawImage(image, { x: 0, y: 0, width: pageWidth, height: pageHeight });

  const fontBytes = new Map<string, Uint8Array>();
  for (const item of layout) {
    if (item.field === "barcode") continue;
    const fileName = item.fontFamily ?? "DejaVuSans.ttf";
    if (!fontBytes.has(fileName)) fontBytes.set(fileName, await loadFont(env, fileName));
    const font = await doc.embedFont(fontBytes.get(fileName)!, { subset: true });
    const text = textValue(item.field, values);
    const fontSize = (item.fontSize ?? 36) * pxToPt;
    const textWidth = font.widthOfTextAtSize(text, fontSize);
    let x = item.x * pxToPt;
    if (item.align === "center") x -= textWidth / 2;
    if (item.align === "right") x -= textWidth;
    page.drawText(text, {
      x,
      y: pageHeight - (item.y + (item.fontSize ?? 36)) * pxToPt,
      size: fontSize,
      font,
      color: parseColor(item.fontColor),
      maxWidth: pageWidth,
    });
  }

  const barcodeZone = layout.find((item) => item.field === "barcode");
  if (barcodeZone?.width && barcodeZone.height) {
    const barcode = makeBarcode(registrationId);
    const xScale = barcodeZone.width / barcode.width;
    const yScale = barcodeZone.height / barcode.height;
    const strokeRegex = /<path\b[^>]*stroke-width="([\d.]+)"[^>]*\bd="([^"]+)"[^>]*\/?\s*>/g;
    for (const match of barcode.svg.matchAll(strokeRegex)) {
      const strokeWidth = Number(match[1]);
      const d = match[2];
      const segmentRegex = /M\s*([\d.]+)\s+([\d.]+)L\s*([\d.]+)\s+([\d.]+)/g;
      for (const segment of d.matchAll(segmentRegex)) {
        const x1 = Number(segment[1]);
        const y1 = Number(segment[2]);
        const x2 = Number(segment[3]);
        const y2 = Number(segment[4]);
        if (Math.abs(x1 - x2) > 0.01) continue;
        const barX = (barcodeZone.x + x1 * xScale - (strokeWidth * xScale) / 2) * pxToPt;
        const top = barcodeZone.y + Math.min(y1, y2) * yScale;
        const barH = Math.abs(y2 - y1) * yScale;
        page.drawRectangle({
          x: barX,
          y: pageHeight - (top + barH) * pxToPt,
          width: strokeWidth * xScale * pxToPt,
          height: barH * pxToPt,
          color: rgb(0, 0, 0),
        });
      }
    }
  }
  return doc.save({ useObjectStreams: false });
}
