import { describe, expect, it } from "vitest";
import type { Asset, RunbookParam } from "./api/types";
import { arrangeFields, buildParamFields, coerceParamValues, hasNetworkPair, initialParamValues, parseIp, payloadFingerprint, suggestGateway, validateParamValues, hasAccessGroup, normalizeDns, hasSourceChoice, fieldsForSource, isoLabel } from "./params";

// Схемы параметров из runbooks/catalog (как их отдаёт GET /api/v1/runbooks).
const dockerRestart: Record<string, RunbookParam> = {
  container_id: { type: "string", pattern: "^[a-f0-9]{12,64}$", source: "asset_inventory", kind: "container" },
};
const logsCleanup: Record<string, RunbookParam> = {
  directory: { type: "string", enum: ["/var/log/nginx", "/var/log/app", "/var/log/journal-archive"], source: "asset_inventory", kind: "log_directory" },
  older_than_days: { type: "integer", minimum: 3, maximum: 365, default: 14 },
  dry_run: { type: "boolean", default: false },
};

const dockerHost = {
  id: "a2",
  objects: { container: ["3f2a9c1b7d4e", "9b8c7d6e5f4a", "0a1b2c3d4e5f"] },
  protected: ["0a1b2c3d4e5f"],
} as unknown as Asset;
const linuxHost = { id: "a3", objects: { log_directory: ["/var/log/nginx", "/var/log/app"] } } as unknown as Asset;

describe("buildParamFields", () => {
  it("maps enum → select, integer → number with min/max, boolean → checkbox", () => {
    const f = buildParamFields(logsCleanup);
    const by = Object.fromEntries(f.map((x) => [x.name, x]));
    expect(by.directory!.control).toBe("select");
    expect(by.directory!.options).toEqual(["/var/log/nginx", "/var/log/app", "/var/log/journal-archive"]);
    expect(by.older_than_days!.control).toBe("number");
    expect(by.older_than_days!.min).toBe(3);
    expect(by.older_than_days!.max).toBe(365);
    expect(by.older_than_days!.required).toBe(false); // есть default
    expect(by.dry_run!.control).toBe("checkbox");
  });

  it("keeps a pattern hint for free-text strings", () => {
    const [f] = buildParamFields(dockerRestart);
    expect(f!.control).toBe("text");
    expect(f!.pattern).toBe("^[a-f0-9]{12,64}$");
    expect(f!.required).toBe(true);
    expect(f!.inventoryKind).toBe("container");
  });

  it("narrows inventory-sourced values to the selected asset's objects", () => {
    const [c] = buildParamFields(dockerRestart, dockerHost);
    expect(c!.control).toBe("select");
    expect(c!.options).toEqual(["3f2a9c1b7d4e", "9b8c7d6e5f4a", "0a1b2c3d4e5f"]);
    expect(c!.protectedOptions).toEqual(["0a1b2c3d4e5f"]);
    const dir = buildParamFields(logsCleanup, linuxHost).find((x) => x.name === "directory")!;
    expect(dir.options).toEqual(["/var/log/nginx", "/var/log/app"]); // enum ∩ objects
    const none = buildParamFields(logsCleanup, { id: "x", objects: {} } as unknown as Asset).find((x) => x.name === "directory")!;
    expect(none.options).toEqual([]);
  });
});

describe("values", () => {
  it("fills defaults and coerces types for the request body", () => {
    const fields = buildParamFields(logsCleanup, linuxHost);
    const v = initialParamValues(fields);
    expect(v).toEqual({ directory: "", dry_run: false, older_than_days: "14" });
    v.directory = "/var/log/nginx";
    expect(coerceParamValues(fields, v)).toEqual({ directory: "/var/log/nginx", dry_run: false, older_than_days: 14 });
  });

  it("omits empty optional values", () => {
    const fields = buildParamFields({ note: { type: "string", required: false } });
    expect(coerceParamValues(fields, { note: "  " })).toEqual({});
  });

  it("validates required, pattern, integer and range", () => {
    const fields = [...buildParamFields(dockerRestart), ...buildParamFields(logsCleanup)];
    expect(validateParamValues(fields, { container_id: "", directory: "/var/log/app", older_than_days: "14", dry_run: false })).toEqual({
      container_id: { code: "required" },
    });
    const e = validateParamValues(fields, { container_id: "ZZZ", directory: "/etc", older_than_days: "2.5", dry_run: false });
    expect(e.container_id!.code).toBe("pattern");
    expect(e.directory!.code).toBe("enum");
    expect(e.older_than_days!.code).toBe("integer");
    expect(validateParamValues(fields, { container_id: "3f2a9c1b7d4e", directory: "/var/log/app", older_than_days: "1", dry_run: true }).older_than_days).toEqual({ code: "min", limit: 3 });
    expect(validateParamValues(fields, { container_id: "3f2a9c1b7d4e", directory: "/var/log/app", older_than_days: "400", dry_run: true }).older_than_days).toEqual({ code: "max", limit: 365 });
  });
});

describe("payloadFingerprint", () => {
  it("is stable regardless of key order", () => {
    expect(payloadFingerprint({ a: 1, b: { y: 2, x: 1 } })).toBe(payloadFingerprint({ b: { x: 1, y: 2 }, a: 1 }));
    expect(payloadFingerprint({ a: 1 })).not.toBe(payloadFingerprint({ a: 2 }));
  });
});

// Создание ВМ Proxmox (runbooks/catalog/proxmox.vm.create.yaml): готовые значения, «Сеть», «Дополнительно».
const vmCreate: Record<string, RunbookParam> = {
  name: { type: "string", pattern: "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$" },
  node: { type: "string", pattern: "^[A-Za-z0-9-]+$", required: false },
  template: { type: "string", pattern: "^[A-Za-z0-9.-]+$" },
  cores: { type: "integer", minimum: 1, maximum: 64 },
  memory_mb: { type: "integer", minimum: 512, maximum: 262144 },
  disk_gb: { type: "integer", minimum: 1, maximum: 4096, required: false },
  bridge: { type: "string", pattern: "^vmbr[0-9]{1,4}$" },
  ip: { type: "string", pattern: "^(dhcp|[0-9./]+)$", default: "dhcp" },
  gateway: { type: "string", pattern: "^[0-9.]+$", required: false },
  ssh_public_key: { type: "string", pattern: "^ssh-.+$", required: false },
  ci_user: { type: "string", pattern: "^[a-z_][a-z0-9_-]{0,31}$", required: false },
  ci_password_hash: { type: "string", pattern: "^\\$6\\$[./A-Za-z0-9]{1,16}\\$[./A-Za-z0-9]{86}$", required: false },
  dns: { type: "string", pattern: "^[0-9.]+( [0-9.]+){0,2}$", required: false },
  start: { type: "boolean", default: true },
};

describe("form convenience", () => {
  it("offers presets for sizes and bridges, and selects discovered templates", () => {
    const hv = { id: "h1", objects: { vm_template: ["ubuntu-24.04-cloud", "9000"], bridge: ["vmbr0", "vmbr1", "eth0"] } } as unknown as Asset;
    const by = Object.fromEntries(buildParamFields(vmCreate, hv).map((x) => [x.name, x]));
    expect(by.cores!.presets!.map((p) => p.value)).toEqual(["1", "2", "4", "8", "16", "32"]);
    expect(by.memory_mb!.presets![0]!.value).toBe("1024");
    expect(by.template!.control).toBe("select");
    expect(by.template!.options).toEqual(["ubuntu-24.04-cloud", "9000"]);
    expect(by.template!.discovered).toBe(true);
    // eth0 не проходит pattern моста — не предлагается
    expect(by.bridge!.options).toEqual(["vmbr0", "vmbr1"]);
    // без собранных объектов — типовые мосты с «Другое…»
    const plain = Object.fromEntries(buildParamFields(vmCreate).map((x) => [x.name, x]));
    expect(plain.bridge!.presets!.map((p) => p.value)).toEqual(["vmbr0", "vmbr1"]);
    expect(plain.template!.control).toBe("text");
  });

  it("orders main fields and folds optional ones into Advanced", () => {
    const { main, advanced } = arrangeFields(buildParamFields(vmCreate));
    expect(main.map((f) => f.name)).toEqual(["name", "node", "template", "cores", "memory_mb", "disk_gb", "bridge", "ip", "gateway", "dns", "ci_user", "ssh_public_key", "ci_password_hash", "start"]);
    expect(advanced).toEqual([]);
    expect(hasNetworkPair(buildParamFields(vmCreate))).toBe(true);
    expect(hasAccessGroup(buildParamFields(vmCreate))).toBe(true);
    expect(buildParamFields(vmCreate).find((f) => f.name === "ci_user")!.presets!.map((p) => p.value)).toEqual(["ubuntu", "debian", "admin"]);
  });

  it("requires a gateway for a static address and parses ip values", () => {
    const fields = buildParamFields(vmCreate);
    const base = { name: "web-02", template: "9000", cores: "2", memory_mb: "2048", bridge: "vmbr0", start: true };
    expect(validateParamValues(fields, { ...base, ip: "dhcp", gateway: "" }).gateway).toBeUndefined();
    expect(validateParamValues(fields, { ...base, ip: "10.0.1.50/24", gateway: "" }).gateway).toEqual({ code: "required" });
    expect(validateParamValues(fields, { ...base, ip: "10.0.1.50/24", gateway: "10.0.1.1" })).toEqual({});
    expect(parseIp("dhcp").mode).toBe("dhcp");
    expect(parseIp("10.0.1.50/23")).toEqual({ mode: "static", address: "10.0.1.50", prefix: "23" });
    expect(suggestGateway("10.0.1.50")).toBe("10.0.1.1");
    expect(suggestGateway("bad")).toBe("");
    const st = { ...base, ip: "10.0.1.50/24", gateway: "10.0.1.1" };
    expect(validateParamValues(fields, { ...st, dns: "1.1.1.1, 8.8.8.8" })).toEqual({});
    expect(coerceParamValues(fields, { ...st, dns: " 1.1.1.1,8.8.8.8 " }).dns).toBe("1.1.1.1 8.8.8.8");
    expect(normalizeDns("1.1.1.1;  8.8.8.8")).toBe("1.1.1.1 8.8.8.8");
  });
});

describe("VM source: template or ISO", () => {
  const withIso: Record<string, RunbookParam> = {
    ...vmCreate,
    template: { ...vmCreate.template!, required: false },
    iso: { type: "string", pattern: "^[A-Za-z][A-Za-z0-9_.-]{0,63}:iso/[A-Za-z0-9_.+()-]{1,200}\\.iso$", required: false },
    os_type: { type: "string", enum: ["l26", "win11"], required: false },
  };
  it("hides the other source's fields and sets requiredness", () => {
    const hv = { id: "h1", objects: { iso: ["local:iso/ubuntu.iso", "bad iso"] } } as unknown as Asset;
    const fields = buildParamFields(withIso, hv);
    expect(hasSourceChoice(fields)).toBe(true);
    const tpl = fieldsForSource(fields, "template");
    expect(tpl.map((f) => f.name)).not.toContain("iso");
    expect(tpl.find((f) => f.name === "template")!.required).toBe(true);
    const iso = fieldsForSource(fields, "iso");
    const names = iso.map((f) => f.name);
    for (const n of ["template", "ip", "gateway", "dns", "ci_user", "ssh_public_key"]) expect(names).not.toContain(n);
    expect(iso.find((f) => f.name === "iso")!.options).toEqual(["local:iso/ubuntu.iso"]);
    expect(iso.find((f) => f.name === "disk_gb")!.required).toBe(true);
    const body = coerceParamValues(iso, { name: "w1", iso: "local:iso/ubuntu.iso", cores: "2", memory_mb: "2048", disk_gb: "32", bridge: "vmbr0", ip: "dhcp", start: true });
    expect(body.ip).toBeUndefined();
    expect(validateParamValues(iso, { name: "w1", iso: "local:iso/ubuntu.iso", cores: "2", memory_mb: "2048", disk_gb: "", bridge: "vmbr0", start: true }).disk_gb).toEqual({ code: "required" });
    expect(isoLabel("local:iso/ubuntu.iso")).toBe("ubuntu.iso (local)");
  });
});

describe("VM form layout in ISO mode", () => {
  it("keeps node, OS and storage in the main part", () => {
    const p: Record<string, RunbookParam> = {
      name: { type: "string" },
      node: { type: "string", required: false },
      iso: { type: "string", required: false },
      os_type: { type: "string", enum: ["l26", "win11"], required: false },
      cores: { type: "integer" },
      disk_gb: { type: "integer", required: false },
      storage: { type: "string", required: false },
      bridge: { type: "string" },
      start: { type: "boolean", default: true },
    };
    expect(arrangeFields(buildParamFields(p)).advanced).toEqual([]);
  });
});
