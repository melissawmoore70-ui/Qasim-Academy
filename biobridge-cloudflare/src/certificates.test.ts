import { describe, expect, it } from "vitest";
import { detectImage, renderCertificateSvg, validateLayout } from "./certificates";
import type { TemplateRow } from "./types";

const onePixelPng = Uint8Array.from(atob("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/F1sAAAAASUVORK5CYII="), (c) => c.charCodeAt(0));

const template: TemplateRow = {
  id: "test-template", name: "Test", object_key: "templates/test.png", content_type: "image/png",
  image_width: 200, image_height: 100, layout_json: "[]", is_active: 1, created_at: 0, updated_at: 0,
};

describe("certificate inputs and renderers", () => {
  it("detects PNG dimensions from its header", () => {
    expect(detectImage(onePixelPng)).toEqual({ contentType: "image/png", width: 1, height: 1 });
  });

  it("rejects non-image bytes", () => {
    expect(() => detectImage(new TextEncoder().encode("not an image"))).toThrow(/valid PNG or JPEG/i);
  });

  it("accepts bounded text and barcode layout zones", () => {
    const result = validateLayout([
      { field: "name", x: 50, y: 30, fontSize: 32, align: "center", fontColor: "#123456" },
      { field: "barcode", x: 10, y: 60, width: 120, height: 35 },
    ], 200, 100);
    expect(result).toHaveLength(2);
    expect(result[0].fontSize).toBe(32);
    expect(result[1].width).toBe(120);
  });

  it("rejects zones outside the image and unsafe fields", () => {
    expect(() => validateLayout([{ field: "name", x: 200, y: 10 }], 200, 100)).toThrow(/coordinates/i);
    expect(() => validateLayout([{ field: "<script>", x: 10, y: 10 }], 200, 100)).toThrow(/unsupported/i);
  });

  it("escapes student text and emits a scannable Code 128 vector path", () => {
    const layout = validateLayout([
      { field: "name", x: 100, y: 30, fontSize: 18, fontColor: "#222222", align: "center" },
      { field: "barcode", x: 20, y: 55, width: 150, height: 35 },
    ], template.image_width, template.image_height);
    const svg = renderCertificateSvg(onePixelPng, "image/png", template, layout,
      { name: "<A&B>", course: "Biology", issue_date: "2026-12-16", registration_id: "BB-ABC123" }, "BB-ABC123");
    expect(svg).toContain("&lt;A&amp;B&gt;");
    expect(svg).toContain("<path stroke=\"#000\"");
    expect(svg).toContain("viewBox=\"0 0");
  });
});
