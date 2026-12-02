// Генерация формы параметров runbook по его схеме (подмножество JSON Schema + allowlist + источник CMDB).
// Окончательная валидация — на сервере (runbook.ValidateParams); здесь — подсказки и типизация значений.
import type { Asset, RunbookParam } from "./api/types";

export type ParamControl = "select" | "text" | "number" | "checkbox";

export interface ParamField {
  name: string;
  control: ParamControl;
  type: string;
  required: boolean;
  options?: string[];
  pattern?: string;
  min?: number;
  max?: number;
  maxLength?: number;
  defaultValue?: unknown;
  /** Значение должно существовать в CMDB tenant для целевого актива. */
  inventoryKind?: string;
  /** Варианты ограничены объектами актива (objects[kind]). */
  fromInventory: boolean;
  /** Защищённые объекты (preflight not_in_protected_list их отклонит). */
  protectedOptions?: string[];
  /** Готовые варианты значения (выбор вместо ввода); «Другое…» открывает поле ввода. */
  presets?: ParamPreset[];
  /** Варианты взяты из объектов актива, собранных discovery (шаблоны, мосты, хранилища, узлы). */
  discovered?: boolean;
}

export interface ParamPreset {
  value: string;
  /** Подпись: число с единицей (presetUnit) или само значение. */
  label: string;
}

export type ParamValues = Record<string, string | boolean>;

function isRequired(p: RunbookParam): boolean {
  return p.required === undefined || p.required === true;
}

/**
 * Строит описания полей: enum → select, boolean → checkbox, integer/number → number с min/max,
 * string → text с подсказкой pattern. Для source=asset_inventory варианты берутся из объектов
 * выбранного актива (пересечение с enum, если он задан).
 */
export function buildParamFields(params: Record<string, RunbookParam> | null | undefined, asset?: Asset | null): ParamField[] {
  const names = Object.keys(params || {}).sort();
  return names.map((name) => {
    const p = (params || {})[name]!;
    const required = isRequired(p) && p.default === undefined;
    const base: ParamField = {
      name,
      control: "text",
      type: p.type,
      required,
      pattern: p.pattern,
      maxLength: p.max_length || undefined,
      defaultValue: p.default,
      inventoryKind: p.source === "asset_inventory" ? p.kind : undefined,
      fromInventory: false,
    };
    if (p.type === "boolean") return { ...base, control: "checkbox" };
    if (p.type === "integer" || p.type === "number") {
      const min = p.minimum ?? undefined;
      const max = p.maximum ?? undefined;
      return { ...base, control: "number", min, max, presets: numberPresets(name, min, max) };
    }
    // Объекты актива, собранные discovery (например, шаблоны и мосты гипервизора), — выбор из списка.
    if (!p.enum?.length && !base.inventoryKind && asset) {
      for (const kind of DISCOVERED_KINDS[name] || []) {
        const objs = (asset.objects?.[kind] || []).filter((o) => !p.pattern || safeTest(p.pattern, o));
        if (objs.length > 0) return { ...base, control: "select", options: [...objs], discovered: true };
      }
    }
    if (!p.enum?.length && !base.inventoryKind && STRING_PRESETS[name]) {
      return { ...base, presets: STRING_PRESETS[name]!.filter((v) => !p.pattern || safeTest(p.pattern, v)).map((v) => ({ value: v, label: v })) };
    }
    let options = p.enum && p.enum.length > 0 ? [...p.enum] : undefined;
    let fromInventory = false;
    if (base.inventoryKind && asset) {
      const objs = asset.objects?.[base.inventoryKind];
      if (objs && objs.length > 0) {
        options = options ? options.filter((o) => objs.includes(o)) : [...objs];
        fromInventory = true;
      } else if (options) {
        // У актива нет объектов нужного вида: сервер отклонит любое значение.
        options = [];
        fromInventory = true;
      }
    }
    if (options) {
      const prot = (asset?.protected || []).filter((o) => options!.includes(o));
      return { ...base, control: "select", options, fromInventory, protectedOptions: prot.length ? prot : undefined };
    }
    return base;
  });
}

// --- удобство формы: готовые значения, порядок полей, сеть ---

/** Готовые значения числовых параметров по имени (в пределах min/max схемы). */
const NUMBER_PRESETS: Record<string, { values: number[]; unit: "cpu" | "mb" | "gb" | "days" }> = {
  cores: { values: [1, 2, 4, 8, 16, 32], unit: "cpu" },
  memory_mb: { values: [1024, 2048, 4096, 8192, 16384, 32768, 65536], unit: "mb" },
  disk_gb: { values: [20, 40, 80, 160, 320, 500, 1000], unit: "gb" },
  older_than_days: { values: [7, 14, 30, 90], unit: "days" },
};

/** Подпись готового значения: «4 ГБ» для памяти в МБ и т. п. Единицы — ключи i18n params.unit.*. */
export function presetUnit(name: string): "cpu" | "mb" | "gb" | "days" | undefined {
  return NUMBER_PRESETS[name]?.unit;
}

function numberPresets(name: string, min?: number, max?: number): ParamPreset[] | undefined {
  const p = NUMBER_PRESETS[name];
  if (!p) return undefined;
  const vals = p.values.filter((v) => (min === undefined || v >= min) && (max === undefined || v <= max));
  return vals.length ? vals.map((v) => ({ value: String(v), label: String(v) })) : undefined;
}

/** Типовые строковые значения, когда discovery ещё не собрал список (например, мосты Proxmox). */
const STRING_PRESETS: Record<string, string[]> = {
  bridge: ["vmbr0", "vmbr1"],
  ci_user: ["ubuntu", "debian", "admin"],
};

/** Виды объектов актива, из которых берутся варианты параметра (имя параметра → objects[kind]). */
const DISCOVERED_KINDS: Record<string, string[]> = {
  template: ["vm_template", "template"],
  bridge: ["bridge", "network_bridge"],
  storage: ["storage"],
  node: ["node", "pve_node"],
  iso: ["iso"],
};

function safeTest(pattern: string, v: string): boolean {
  try {
    return new RegExp(pattern, "u").test(v);
  } catch {
    return true;
  }
}

/** Параметры, порядок которых важен для человека (сначала главное), остальные — по алфавиту. */
const FIELD_ORDER = ["name", "node", "template", "iso", "os_type", "image", "repo_url", "branch", "package", "unit", "container_id", "directory", "cores", "memory_mb", "disk_gb", "storage", "bridge", "ip", "gateway", "dns", "ci_user", "ssh_public_key", "ci_password_hash", "ports", "start"];

/** Вход в новую ВМ: SSH-ключ или пароль (хэш считает браузер) — один блок «Доступ». */
export function hasAccessGroup(fields: ParamField[]): boolean {
  return fields.some((f) => f.name === "ssh_public_key") && fields.some((f) => f.name === "ci_password_hash");
}

/** Поля, которые форма собирает в блоки «Сеть» и «Доступ», и всегда показывает в основной части. */
function grouped(fields: ParamField[], name: string): boolean {
  // Форма создания ВМ: всё на виду, без свёрнутого блока «Дополнительно».
  const vm = hasNetworkPair(fields) || fields.some((f) => f.name === "iso" || f.name === "template");
  if (vm && fields.some((f) => f.name === "bridge") && ["ip", "gateway", "dns", "disk_gb", "node", "storage", "template", "iso", "os_type"].includes(name)) return true;
  return hasAccessGroup(fields) && ["ci_user", "ssh_public_key", "ci_password_hash"].includes(name);
}

/** Источник ВМ: клон шаблона cloud-init или установка с ISO-образа. */
export type VMSource = "template" | "iso";

/** Поля, которые имеют смысл только для одного источника ВМ. */
const SOURCE_ONLY: Record<VMSource, string[]> = {
  template: ["template", "ci_user", "ssh_public_key", "ci_password_hash", "ip", "gateway", "dns"],
  iso: ["iso", "os_type"],
};

/** runbook принимает и template, и iso — форма предлагает выбор источника. */
export function hasSourceChoice(fields: ParamField[]): boolean {
  return fields.some((f) => f.name === "template") && fields.some((f) => f.name === "iso");
}

/**
 * Поля для выбранного источника: поля другого источника скрываются (и не отправляются),
 * обязательность — по источнику (шаблон; ISO + размер диска).
 */
export function fieldsForSource(fields: ParamField[], source: VMSource): ParamField[] {
  if (!hasSourceChoice(fields)) return fields;
  const other = source === "template" ? "iso" : "template";
  const need = source === "template" ? ["template"] : ["iso", "disk_gb"];
  return fields
    .filter((f) => !SOURCE_ONLY[other].includes(f.name))
    .map((f) => (need.includes(f.name) ? { ...f, required: true } : f));
}

/** Подпись ISO-образа: «файл.iso (хранилище)». */
export function isoLabel(volid: string): string {
  const m = /^([^:]+):iso\/(.+)$/.exec(volid);
  return m ? `${m[2]} (${m[1]})` : volid;
}

/** Пара ip/gateway с ip = dhcp | IPv4/префикс — показывается одним блоком «Сеть». */
export function hasNetworkPair(fields: ParamField[]): boolean {
  const ip = fields.find((f) => f.name === "ip");
  return !!ip && fields.some((f) => f.name === "gateway") && (ip.pattern || "").includes("dhcp");
}

/**
 * Делит поля на основные и дополнительные: обязательные, сеть и параметры с готовыми вариантами — основные;
 * необязательные без значения по умолчанию — в свёрнутый блок «Дополнительно».
 */
export function arrangeFields(fields: ParamField[]): { main: ParamField[]; advanced: ParamField[] } {
  const rank = (f: ParamField) => {
    const i = FIELD_ORDER.indexOf(f.name);
    return i < 0 ? FIELD_ORDER.length : i;
  };
  const sorted = [...fields].sort((a, b) => rank(a) - rank(b) || a.name.localeCompare(b.name));
  const net = hasNetworkPair(fields);
  const main: ParamField[] = [];
  const advanced: ParamField[] = [];
  for (const f of sorted) {
    const important = f.required || f.control === "checkbox" || grouped(fields, f.name) || (net && f.name === "ip") || f.defaultValue !== undefined;
    (important ? main : advanced).push(f);
  }
  // Без обязательных полей нет смысла прятать всё: короткий список показывается целиком.
  if (main.length === 0 || advanced.length === 1) return { main: [...main, ...advanced], advanced: [] };
  return { main, advanced };
}

/** Разбор значения ip пары «Сеть»: dhcp или адрес/префикс. */
export function parseIp(v: string): { mode: "dhcp" | "static"; address: string; prefix: string } {
  const s = v.trim();
  if (s === "" || s === "dhcp") return { mode: "dhcp", address: "", prefix: "24" };
  const [address = "", prefix = "24"] = s.split("/");
  return { mode: "static", address, prefix };
}

/** Предлагаемый шлюз: первый адрес подсети /24 (a.b.c.1). */
export function suggestGateway(address: string): string {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.\d{1,3}$/.exec(address.trim());
  return m ? `${m[1]}.${m[2]}.${m[3]}.1` : "";
}

/** Список DNS-серверов: запятые и лишние пробелы → один пробел. */
export function normalizeDns(v: string): string {
  return v.split(/[\s,;]+/).filter(Boolean).join(" ");
}

/** Начальные значения формы (default из схемы или пусто). */
export function initialParamValues(fields: ParamField[]): ParamValues {
  const v: ParamValues = {};
  for (const f of fields) {
    if (f.control === "checkbox") v[f.name] = f.defaultValue === true;
    else if (f.defaultValue !== undefined && f.defaultValue !== null) v[f.name] = String(f.defaultValue);
    else if (f.control === "select" && f.options && f.options.length === 1 && f.required) v[f.name] = f.options[0]!;
    else v[f.name] = "";
  }
  return v;
}

export type ParamErrorCode = "required" | "pattern" | "integer" | "number" | "min" | "max" | "max_length" | "enum";

export interface ParamError {
  code: ParamErrorCode;
  limit?: number | string;
}

/** Клиентская проверка (подсказка до отправки). */
export function validateParamValues(fields: ParamField[], values: ParamValues): Record<string, ParamError> {
  const errs: Record<string, ParamError> = {};
  // Статический адрес пары «Сеть» требует шлюз (сервер проверит и совпадение подсети).
  if (hasNetworkPair(fields)) {
    const ip = typeof values.ip === "string" ? values.ip.trim() : "";
    const gw = typeof values.gateway === "string" ? values.gateway.trim() : "";
    if (ip !== "" && ip !== "dhcp" && gw === "") errs.gateway = { code: "required" };
  }
  // DNS вводят через пробел или запятую — нормализует normalizeDns до проверки.
  if (typeof values.dns === "string" && values.dns.trim() !== "") values = { ...values, dns: normalizeDns(values.dns) };
  for (const f of fields) {
    const raw = values[f.name];
    if (f.control === "checkbox") continue;
    const s = typeof raw === "string" ? raw.trim() : "";
    if (s === "") {
      if (f.required) errs[f.name] = { code: "required" };
      continue;
    }
    if (f.control === "number") {
      const n = Number(s);
      if (!Number.isFinite(n)) {
        errs[f.name] = { code: "number" };
        continue;
      }
      if (f.type === "integer" && !Number.isInteger(n)) {
        errs[f.name] = { code: "integer" };
        continue;
      }
      if (f.min !== undefined && n < f.min) errs[f.name] = { code: "min", limit: f.min };
      else if (f.max !== undefined && n > f.max) errs[f.name] = { code: "max", limit: f.max };
      continue;
    }
    if (f.control === "select" && f.options && !f.options.includes(s)) {
      errs[f.name] = { code: "enum" };
      continue;
    }
    if (f.maxLength && [...s].length > f.maxLength) {
      errs[f.name] = { code: "max_length", limit: f.maxLength };
      continue;
    }
    if (f.pattern) {
      let re: RegExp | null = null;
      try {
        re = new RegExp(f.pattern, "u");
      } catch {
        re = null; // RE2-синтаксис может не совпасть с JS — проверит сервер
      }
      if (re && !re.test(s)) errs[f.name] = { code: "pattern", limit: f.pattern };
    }
  }
  return errs;
}

/** Типизированные значения для тела запроса: пустые необязательные поля опускаются. */
export function coerceParamValues(fields: ParamField[], values: ParamValues): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const f of fields) {
    const raw = values[f.name];
    if (f.control === "checkbox") {
      out[f.name] = raw === true;
      continue;
    }
    let s = typeof raw === "string" ? raw.trim() : "";
    if (s === "") continue;
    if (f.name === "dns") s = normalizeDns(s);
    if (f.control === "number") {
      const n = Number(s);
      out[f.name] = Number.isFinite(n) ? n : s;
    } else out[f.name] = s;
  }
  return out;
}

/** Стабильный ключ полезной нагрузки — Idempotency-Key обновляется при её изменении. */
export function payloadFingerprint(v: unknown): string {
  const stable = (x: unknown): unknown => {
    if (Array.isArray(x)) return x.map(stable);
    if (x && typeof x === "object") {
      return Object.keys(x as Record<string, unknown>)
        .sort()
        .reduce<Record<string, unknown>>((acc, k) => {
          acc[k] = stable((x as Record<string, unknown>)[k]);
          return acc;
        }, {});
    }
    return x;
  };
  return JSON.stringify(stable(v));
}
