import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { paginate } from "./paginate";

const rows = Array.from({ length: 98 }, (_, i) => i + 1);

describe("paginate", () => {
  it("returns the requested page with 1-based range", () => {
    const p = paginate(rows, 2, 25);
    expect(p.slice[0]).toBe(26);
    expect(p.slice).toHaveLength(25);
    expect([p.from, p.to, p.pages]).toEqual([26, 50, 4]);
  });

  it("last page holds the remainder", () => {
    const p = paginate(rows, 4, 25);
    expect(p.slice).toEqual([76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97, 98]);
    expect([p.from, p.to]).toEqual([76, 98]);
  });

  it("clamps the page when filtering shrinks the result (no empty page after a filter)", () => {
    const p = paginate(rows.slice(0, 10), 4, 25);
    expect(p.page).toBe(1);
    expect(p.slice).toHaveLength(10);
  });

  it("empty result is a single empty page", () => {
    const p = paginate([], 3, 25);
    expect([p.page, p.pages, p.from, p.to, p.slice.length]).toEqual([1, 1, 0, 0, 0]);
  });

  it("guards against invalid page and size", () => {
    expect(paginate(rows, 0, 0).slice).toEqual([1]);
    expect(paginate(rows, Number.NaN, 50).page).toBe(1);
  });
});

describe("UI shell CSS regressions", () => {
  const css = readFileSync(join(__dirname, "..", "app", "globals.css"), "utf8");

  it("menu toggle is hidden on desktop with a selector stronger than .btn (was always visible)", () => {
    // .btn задаёт display:inline-flex; правило с одним классом .menu-button проигрывало ему по порядку.
    expect(css).toMatch(/\.header \.menu-button\s*\{\s*display:\s*none;/);
    expect(css).not.toMatch(/^\.menu-button\s*\{\s*display:\s*none;/m);
  });

  it("uses IBM Plex Sans / Mono as the primary families", () => {
    expect(css).toMatch(/--font:\s*"IBM Plex Sans"/);
    expect(css).toMatch(/--mono:\s*"IBM Plex Mono"/);
  });
});
