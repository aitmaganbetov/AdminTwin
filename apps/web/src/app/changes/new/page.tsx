"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { RunbookSummary } from "@/components/RunbookSummary";
import { DataState, Notice, PageHeader, ProblemView } from "@/components/ui";
import { randomId } from "@/lib/api/client";
import { isApiError, paramFieldErrors, type ApiError } from "@/lib/api/problem";
import type { ChangeType, Runbook } from "@/lib/api/types";
import { useApi, useAuth } from "@/lib/auth/AuthProvider";
import { useAssets } from "@/lib/hooks";
import type { MessageKey } from "@/lib/i18n/core";
import { useI18n } from "@/lib/i18n/I18nProvider";
import { sha512Crypt } from "@/lib/sha512crypt";
import {
  arrangeFields,
  buildParamFields,
  coerceParamValues,
  fieldsForSource,
  hasAccessGroup,
  hasSourceChoice,
  isoLabel,
  type VMSource,
  hasNetworkPair,
  parseIp,
  presetUnit,
  suggestGateway,
  initialParamValues,
  payloadFingerprint,
  validateParamValues,
  type ParamError,
  type ParamField,
  type ParamValues,
} from "@/lib/params";
import { can } from "@/lib/permissions";
import { useResource } from "@/lib/useResource";

export default function NewChangePage() {
  return (
    <Suspense>
      <NewChange />
    </Suspense>
  );
}

function NewChange() {
  const { t } = useI18n();
  const api = useApi();
  const { identity } = useAuth();
  const search = useSearchParams();
  const runbooks = useResource(() => api.runbooks(), [api]);
  const assets = useAssets();

  if (!can.proposeChange(identity)) {
    return (
      <>
        <PageHeader back={{ href: "/changes", label: t("nav.changes") }} title={t("changes.new")} />
        <Notice tone="warning" title={t("perm.denied")}>
          <p>{t("perm.proposeChange")}</p>
        </Notice>
      </>
    );
  }

  return (
    <>
      <PageHeader back={{ href: "/changes", label: t("nav.changes") }} title={t("changes.new")} subtitle={t("changes.new.subtitle")} />
      <DataState res={runbooks} isEmpty={(d) => d.items.length === 0} emptyText={t("runbooks.empty")}>
        {(d) => (
          <ChangeForm
            runbooks={d.items}
            assets={assets.list}
            initialRunbook={search.get("runbook") || ""}
            initialAsset={search.get("asset") || ""}
            initialIncident={search.get("incident") || ""}
          />
        )}
      </DataState>
    </>
  );
}

function ChangeForm({
  runbooks,
  assets,
  initialRunbook,
  initialAsset,
  initialIncident,
}: {
  runbooks: Runbook[];
  assets: ReturnType<typeof useAssets>["list"];
  initialRunbook: string;
  initialAsset: string;
  initialIncident: string;
}) {
  const { t, te } = useI18n();
  const api = useApi();
  const { identity } = useAuth();
  const router = useRouter();

  const [runbookId, setRunbookId] = useState(runbooks.some((r) => r.id === initialRunbook) ? initialRunbook : "");
  const rb = runbooks.find((r) => r.id === runbookId);
  const scopeTypes = useMemo(() => (rb?.scope || []).map((s) => s.asset_type), [rb]);
  const eligibleAssets = useMemo(
    () => (scopeTypes.length ? assets.filter((a) => scopeTypes.includes(a.type)) : assets),
    [assets, scopeTypes],
  );
  const [assetId, setAssetId] = useState(initialAsset);
  const asset = assets.find((a) => a.id === assetId) || null;
  const allFields = useMemo<ParamField[]>(() => buildParamFields(rb?.parameters, asset), [rb, asset]);
  // Создание ВМ: источник — шаблон cloud-init или ISO-образ; поля другого источника скрыты и не отправляются.
  const sourceChoice = hasSourceChoice(allFields);
  const [source, setSource] = useState<VMSource>("template");
  const fields = useMemo(() => fieldsForSource(allFields, source), [allFields, source]);
  // Узел просканирован, ISO найдены, а шаблонов (template=1) нет — ввод имени вручную приведёт к template_exists.
  const noTemplates =
    sourceChoice && !allFields.find((f) => f.name === "template")?.discovered && !!allFields.find((f) => f.name === "iso")?.discovered;
  const layout = useMemo(() => arrangeFields(fields), [fields]);
  const vmForm = hasNetworkPair(allFields);
  const network = hasNetworkPair(fields);
  const access = hasAccessGroup(fields);
  const [accessMode, setAccessMode] = useState<AccessMode>("ssh");
  const [accessError, setAccessError] = useState(false);
  const hasDns = fields.some((f) => f.name === "dns");
  const [values, setValues] = useState<ParamValues>({});
  const [reason, setReason] = useState("");
  const [type, setType] = useState<ChangeType>("normal");
  const [dryRun, setDryRun] = useState(false);
  const [incidentId, setIncidentId] = useState(initialIncident);
  const [clientErrors, setClientErrors] = useState<Record<string, ParamError>>({});
  const [reasonError, setReasonError] = useState(false);
  const [targetError, setTargetError] = useState(false);
  const [serverError, setServerError] = useState<ApiError | null>(null);
  const [busy, setBusy] = useState(false);
  const formRef = useRef<HTMLFormElement>(null);

  // Сброс параметров при смене runbook/актива.
  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- значения формы зависят от схемы runbook
    setValues(initialParamValues(allFields));
    setClientErrors({});
    setAccessMode("ssh");
    setAccessError(false);
    setSource("template");
  }, [allFields]);

  useEffect(() => {
    if (rb) {
      const def = rb.change_type_default === "standard" || rb.change_type_default === "normal" ? rb.change_type_default : "normal";
      // eslint-disable-next-line react-hooks/set-state-in-effect -- тип по умолчанию из runbook
      setType(def);
    }
  }, [rb]);

  useEffect(() => {
    // список активов загружается асинхронно: до загрузки актив из ссылки (?asset=) не сбрасываем
    if (assets.length > 0 && assetId && !eligibleAssets.some((a) => a.id === assetId)) {
      // eslint-disable-next-line react-hooks/set-state-in-effect -- актив вне scope runbook
      setAssetId("");
    }
  }, [assets.length, eligibleAssets, assetId]);

  const body = useMemo(
    () => ({
      runbook_id: runbookId,
      asset_id: assetId,
      params: coerceParamValues(fields, values),
      reason: reason.trim(),
      type,
      dry_run: dryRun,
      ...(incidentId.trim() ? { incident_id: incidentId.trim() } : {}),
    }),
    [runbookId, assetId, fields, values, reason, type, dryRun, incidentId],
  );
  // Idempotency-Key: один ключ на одну полезную нагрузку; повтор той же отправки безопасен.
  const fp = payloadFingerprint(body);
  const [idem, setIdem] = useState<{ fp: string; key: string }>(() => ({ fp, key: randomId() }));
  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- новый ключ для новой полезной нагрузки
    if (idem.fp !== fp) setIdem({ fp, key: randomId() });
  }, [fp, idem.fp]);
  const idemKey = idem.fp === fp ? idem.key : null;

  const serverFieldErrors = paramFieldErrors(serverError?.fieldErrors);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setServerError(null);
    const ce = validateParamValues(fields, values);
    setClientErrors(ce);
    const reasonMissing = !reason.trim();
    setReasonError(reasonMissing);
    setTargetError(!runbookId || !assetId);
    // Выбран вход по паролю, но пароль не введён или не совпал с подтверждением.
    const accessMissing = access && accessMode === "password" && !values.ci_password_hash && fields.some((f) => f.name === "ci_password_hash");
    setAccessError(accessMissing);
    if (!runbookId || !assetId || reasonMissing || accessMissing || Object.keys(ce).length > 0) {
      requestAnimationFrame(() => formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus());
      return;
    }
    const key = idemKey ?? randomId();
    setIdem({ fp, key });
    setBusy(true);
    try {
      const res = await api.createChange(body, key);
      router.push(`/changes/${res.data.id}?created=${res.status}`);
    } catch (err) {
      if (isApiError(err)) setServerError(err);
      else throw err;
      setBusy(false);
    }
  };

  // Подписи вариантов: файл ISO вместо volid, «Linux (ядро 6.x – 2.6)» вместо кода l26.
  const optionLabelFor = (name: string): ((o: string) => string) | undefined =>
    name === "iso" ? isoLabel : name === "os_type" ? (o) => t(`osType.${o}` as MessageKey) : undefined;

  const errText = (f: ParamField): string | null => {
    const ce = clientErrors[f.name];
    if (ce) return t(`params.error.${ce.code}` as MessageKey, { limit: String(ce.limit ?? "") });
    return serverFieldErrors[f.name] || null;
  };

  return (
    <form ref={formRef} onSubmit={submit} noValidate data-testid="change-form">
      <div className="grid grid-2">
        <div className="card">
          <h2>{t("changes.new.target")}</h2>
          <div className="field">
            <label htmlFor="cf-runbook">
              {t("change.runbook")} <span className="req" aria-hidden="true">*</span>
            </label>
            <select
              id="cf-runbook"
              value={runbookId}
              onChange={(e) => setRunbookId(e.target.value)}
              required
              aria-invalid={targetError && !runbookId ? true : undefined}
              aria-describedby={targetError && !runbookId ? "cf-runbook-err" : undefined}
              data-testid="cf-runbook"
            >
              <option value="">{t("changes.new.pickRunbook")}</option>
              {runbooks.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.id} — {r.title} ({te("st.risk", r.risk)})
                </option>
              ))}
            </select>
            {targetError && !runbookId ? (
              <span id="cf-runbook-err" className="error-text">
                {t("params.error.required")}
              </span>
            ) : null}
          </div>
          <div className="field">
            <label htmlFor="cf-asset">
              {t("change.asset")} <span className="req" aria-hidden="true">*</span>
            </label>
            <select
              id="cf-asset"
              value={assetId}
              onChange={(e) => setAssetId(e.target.value)}
              required
              aria-describedby={targetError && !assetId ? "cf-asset-err cf-asset-hint" : "cf-asset-hint"}
              aria-invalid={targetError && !assetId ? true : undefined}
              data-testid="cf-asset"
            >
              <option value="">{t("changes.new.pickAsset")}</option>
              {eligibleAssets.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.name} · {a.type} · {a.environment}
                  {a.legal_hold ? ` · ${t("asset.legalHold")}` : ""}
                </option>
              ))}
            </select>
            {targetError && !assetId ? (
              <span id="cf-asset-err" className="error-text">
                {t("params.error.required")}
              </span>
            ) : null}
            <span id="cf-asset-hint" className="hint">
              {scopeTypes.length ? t("changes.new.scopeHint", { types: scopeTypes.join(", ") }) : t("changes.new.assetHint")}
            </span>
          </div>
          {asset?.legal_hold ? (
            <Notice tone="warning" icon="lock" title={t("asset.legalHold")}>
              <p>{t("changes.new.legalHoldWarning")}</p>
            </Notice>
          ) : null}

          <fieldset>
            <legend>{t("changes.new.params")}</legend>
            {!rb ? <p className="muted small">{t("changes.new.pickRunbookFirst")}</p> : null}
            {rb && fields.length === 0 ? <p className="muted small">{t("changes.new.noParams")}</p> : null}
            {sourceChoice ? (
              <fieldset className="field" data-testid="param-source">
                <legend>{t("vmSource.title")}</legend>
                <div className="row" style={{ gap: 16 }}>
                  {(["template", "iso"] as const).map((s) => (
                    <label key={s} className="check">
                      <input
                        type="radio"
                        name="vm-source"
                        checked={source === s}
                        onChange={() => {
                          setSource(s);
                          setClientErrors({});
                          // ISO: гостевая ОС сразу Linux — меняется списком.
                          if (s === "iso") setValues((cur) => (cur.os_type ? cur : { ...cur, os_type: "l26" }));
                        }}
                        data-testid={`source-${s}`}
                      />
                      {t(`vmSource.${s}` as MessageKey)}
                    </label>
                  ))}
                </div>
                <span className="hint">{t(`vmSource.${source}Hint` as MessageKey)}</span>
                {noTemplates && source === "template" ? (
                  <p className="error-text" role="status" data-testid="no-templates">
                    {t("vmSource.noTemplates")}
                  </p>
                ) : null}
              </fieldset>
            ) : null}
            {layout.main.map((f) =>
              (network && (f.name === "gateway" || f.name === "dns")) || (access && f.name === "ci_password_hash") ? null : network && f.name === "ip" ? (
                <NetworkInput
                  key={`${runbookId}:${assetId}:network`}
                  ip={typeof values.ip === "string" ? values.ip : ""}
                  gateway={typeof values.gateway === "string" ? values.gateway : ""}
                  dns={hasDns && typeof values.dns === "string" ? values.dns : null}
                  ipError={errText(f)}
                  gatewayError={errText(fields.find((x) => x.name === "gateway")!)}
                  dnsError={hasDns ? errText(fields.find((x) => x.name === "dns")!) : null}
                  onChange={(ip, gateway, dns) => setValues((cur) => ({ ...cur, ip, gateway, ...(hasDns ? { dns } : {}) }))}
                />
              ) : access && f.name === "ssh_public_key" ? (
                <AccessInput
                  key={`${runbookId}:${assetId}:access`}
                  mode={accessMode}
                  sshKey={typeof values.ssh_public_key === "string" ? values.ssh_public_key : ""}
                  hashReady={!!values.ci_password_hash}
                  sshError={errText(f)}
                  passwordMissing={accessError && !values.ci_password_hash}
                  onMode={(m) => {
                    setAccessMode(m);
                    setAccessError(false);
                    setValues((cur) => ({ ...cur, ssh_public_key: "", ci_password_hash: "" }));
                  }}
                  onSshKey={(v) => setValues((cur) => ({ ...cur, ssh_public_key: v }))}
                  onHash={(h) => setValues((cur) => ({ ...cur, ci_password_hash: h }))}
                />
              ) : (
                <ParamInput
                  key={`${runbookId}:${assetId}:${f.name}`}
                  field={f}
                  value={values[f.name]}
                  error={errText(f)}
                  label={vmForm && f.name === "name" ? t("param.vmName") : undefined}
                  optionLabel={optionLabelFor(f.name)}
                  onChange={(v) => setValues((cur) => ({ ...cur, [f.name]: v }))}
                />
              ),
            )}
            {layout.advanced.length > 0 ? (
              <details className="param-advanced" open={layout.advanced.some((f) => !!errText(f)) || undefined} data-testid="param-advanced">
                <summary>
                  {t("params.advanced")} <span className="muted small">({layout.advanced.map((f) => paramLabel(t, f.name)).join(", ")})</span>
                </summary>
                {layout.advanced.map((f) => (
                  <ParamInput
                    key={`${runbookId}:${assetId}:${f.name}`}
                    field={f}
                    value={values[f.name]}
                    error={errText(f)}
                    optionLabel={optionLabelFor(f.name)}
                    onChange={(v) => setValues((cur) => ({ ...cur, [f.name]: v }))}
                  />
                ))}
              </details>
            ) : null}
          </fieldset>

          <div className="field">
            <label htmlFor="cf-reason">
              {t("change.reason")} <span className="req" aria-hidden="true">*</span>
            </label>
            <textarea
              id="cf-reason"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              required
              aria-invalid={reasonError || undefined}
              aria-describedby={reasonError ? "cf-reason-err" : undefined}
              data-testid="cf-reason"
            />
            {reasonError ? (
              <span id="cf-reason-err" className="error-text">
                {t("params.error.required")}
              </span>
            ) : null}
          </div>

          <div className="grid grid-2">
            <div className="field">
              <label htmlFor="cf-type">{t("change.type")}</label>
              <select id="cf-type" value={type} onChange={(e) => setType(e.target.value as ChangeType)} aria-describedby="cf-type-hint">
                <option value="standard">{te("changeType", "standard")}</option>
                <option value="normal">{te("changeType", "normal")}</option>
                {can.breakGlass(identity) ? <option value="emergency">{te("changeType", "emergency")}</option> : null}
              </select>
              <span id="cf-type-hint" className="hint">
                {t(`changeType.${type}.hint` as MessageKey)}
              </span>
            </div>
            <div className="field">
              <label htmlFor="cf-incident">{t("change.incident")}</label>
              <input id="cf-incident" value={incidentId} onChange={(e) => setIncidentId(e.target.value)} placeholder="uuid" />
            </div>
          </div>

          <label className="check">
            <input type="checkbox" checked={dryRun} onChange={(e) => setDryRun(e.target.checked)} data-testid="cf-dry-run" />
            {t("change.dryRun")}
          </label>
          <p className="hint small muted">
            {rb?.execute?.supports_dry_run ? t("changes.new.dryRunSupported") : t("changes.new.dryRunHint")}
          </p>
        </div>

        <div className="stack">
          {rb ? <RunbookSummary rb={rb} compact /> : null}
          <div className="card">
            <h2>{t("changes.new.submitTitle")}</h2>
            <p className="small muted">{t("changes.new.submitHint")}</p>
            <p className="small">
              Idempotency-Key: <code data-testid="idem-key">{idemKey ?? t("changes.new.idemNew")}</code>
            </p>
            {serverError ? <ProblemView error={serverError} /> : null}
            <div className="row">
              <button type="submit" className="btn btn-primary" disabled={busy} aria-busy={busy || undefined} data-testid="cf-submit">
                {busy ? t("common.sending") : t("changes.new.submit")}
              </button>
              <Link href="/changes" className="btn btn-secondary">
                {t("common.cancel")}
              </Link>
            </div>
          </div>
        </div>
      </div>
    </form>
  );
}

function ParamInput({
  field: f,
  value,
  error,
  label,
  optionLabel,
  onChange,
}: {
  field: ParamField;
  value: string | boolean | undefined;
  error: string | null;
  /** Подпись вместо стандартной param.<name> (например, «Имя ВМ (hostname)»). */
  label?: string;
  /** Подпись варианта списка (например, имя файла ISO вместо volid). */
  optionLabel?: (o: string) => string;
  onChange: (v: string | boolean) => void;
}) {
  const { t } = useI18n();
  const id = `param-${f.name}`;
  const hintId = `${id}-hint`;
  const errId = `${id}-err`;
  const describedBy = [hintId, error ? errId : null].filter(Boolean).join(" ");
  const hints: string[] = [];
  const friendly = KNOWN_PARAMS.includes(f.name);
  // Для известных параметров — понятная подсказка вместо регулярного выражения.
  if (friendly && HINTED_PARAMS.includes(f.name)) hints.push(t(`paramHint.${f.name}` as MessageKey));
  else if (f.pattern && !f.presets && f.control !== "select") hints.push(t("params.hint.pattern", { pattern: f.pattern }));
  if (!f.presets && (f.min !== undefined || f.max !== undefined)) hints.push(t("params.hint.range", { min: f.min ?? "−∞", max: f.max ?? "∞" }));
  if (f.maxLength && !friendly) hints.push(t("params.hint.maxLength", { n: f.maxLength }));
  if (f.discovered) hints.push(t("params.hint.discovered"));
  if (f.inventoryKind) hints.push(t("params.hint.inventory", { kind: f.inventoryKind }));
  if (f.defaultValue !== undefined) hints.push(t("params.hint.default", { v: String(f.defaultValue) }));
  if (f.protectedOptions?.length) hints.push(t("params.hint.protected", { list: f.protectedOptions.join(", ") }));

  if (f.control === "checkbox") {
    return (
      <div className="field">
        <label className="check" htmlFor={id}>
          <input id={id} type="checkbox" checked={value === true} onChange={(e) => onChange(e.target.checked)} aria-describedby={describedBy} />
          {friendly ? paramLabel(t, f.name) : <code>{f.name}</code>}
        </label>
        <span id={hintId} className="hint">
          {friendly ? "" : t("params.type.boolean")}
        </span>
      </div>
    );
  }
  const common = {
    id,
    "aria-describedby": describedBy,
    "aria-invalid": error ? true : undefined,
    "aria-required": f.required || undefined,
    "data-testid": id,
  } as const;
  return (
    <div className="field">
      <label htmlFor={id}>
        {friendly ? (
          <>
            {label || paramLabel(t, f.name)} <code className="muted small">{f.name}</code>
          </>
        ) : (
          <code>{f.name}</code>
        )}{" "}
        {f.required ? <span className="req" aria-hidden="true">*</span> : null}
      </label>
      {f.presets ? (
        <PresetInput field={f} value={typeof value === "string" ? value : ""} onChange={onChange} common={common} />
      ) : f.control === "select" ? (
        <select {...common} value={typeof value === "string" ? value : ""} onChange={(e) => onChange(e.target.value)}>
          <option value="">{f.required ? t("params.choose") : t("params.useDefault")}</option>
          {(f.options || []).map((o) => (
            <option key={o} value={o}>
              {optionLabel ? optionLabel(o) : o}
              {f.protectedOptions?.includes(o) ? ` (${t("params.protected")})` : ""}
            </option>
          ))}
        </select>
      ) : f.control === "number" ? (
        <input
          {...common}
          type="number"
          inputMode="numeric"
          step={f.type === "integer" ? 1 : "any"}
          min={f.min}
          max={f.max}
          value={typeof value === "string" ? value : ""}
          onChange={(e) => onChange(e.target.value)}
        />
      ) : (
        <input
          {...common}
          type="text"
          spellCheck={false}
          autoComplete="off"
          maxLength={f.maxLength}
          value={typeof value === "string" ? value : ""}
          onChange={(e) => onChange(e.target.value)}
        />
      )}
      <span id={hintId} className="hint">
        {friendly ? null : t(`params.type.${f.type === "integer" || f.type === "number" || f.type === "boolean" ? f.type : "string"}` as MessageKey)}
        {f.fromInventory && f.options?.length === 0 ? ` · ${t("params.noInventory")}` : ""}
        {hints.length ? `${friendly ? "" : " · "}${hints.join(" · ")}` : ""}
      </span>
      {error ? (
        <span id={errId} className="error-text">
          {error}
        </span>
      ) : null}
    </div>
  );
}

type TFn = ReturnType<typeof useI18n>["t"];

/** Параметры с понятными подписями (i18n param.<name>); остальные показываются по имени схемы. */
const KNOWN_PARAMS = [
  "name",
  "template",
  "cores",
  "memory_mb",
  "disk_gb",
  "bridge",
  "ip",
  "gateway",
  "ssh_public_key",
  "ci_user",
  "ci_password_hash",
  "dns",
  "iso",
  "os_type",
  "storage",
  "node",
  "start",
  "package",
  "image",
  "ports",
  "repo_url",
  "branch",
  "unit",
  "directory",
  "older_than_days",
  "container_id",
];
/** Параметры с текстовой подсказкой paramHint.<name> вместо регулярного выражения. */
const HINTED_PARAMS = ["name", "template", "iso", "disk_gb", "node", "storage", "ssh_public_key", "ci_user", "storage", "node", "image", "ports", "repo_url", "branch"];

function paramLabel(t: TFn, name: string): string {
  return KNOWN_PARAMS.includes(name) ? t(`param.${name}` as MessageKey) : name;
}

const CUSTOM = "__custom__";

/** Выбор из готовых значений с «Другое…» для своего значения (число или строка). */
function PresetInput({
  field: f,
  value,
  onChange,
  common,
}: {
  field: ParamField;
  value: string;
  onChange: (v: string) => void;
  common: Record<string, unknown>;
}) {
  const { t } = useI18n();
  const presets = f.presets || [];
  const inList = value === "" || presets.some((p) => p.value === value);
  const [custom, setCustom] = useState(!inList);
  const unit = presetUnit(f.name);
  const label = (v: string) => {
    const n = Number(v);
    switch (unit) {
      case "mb":
        return n >= 1024 ? t("params.unit.gb", { n: n / 1024 }) : t("params.unit.mb", { n });
      case "gb":
        return t("params.unit.gb", { n });
      case "cpu":
        return t("params.unit.cpu", { n });
      case "days":
        return t("params.unit.days", { n });
    }
    return v;
  };
  return (
    <div className="row" style={{ gap: 8, alignItems: "stretch" }}>
      <select
        {...(custom ? {} : common)}
        aria-label={custom ? t("params.presetChoice") : undefined}
        value={custom ? CUSTOM : value}
        onChange={(e) => {
          if (e.target.value === CUSTOM) {
            setCustom(true);
            return;
          }
          setCustom(false);
          onChange(e.target.value);
        }}
        style={custom ? { maxWidth: 200 } : undefined}
      >
        <option value="">{f.required ? t("params.choose") : t("params.useDefault")}</option>
        {presets.map((p) => (
          <option key={p.value} value={p.value}>
            {label(p.value)}
          </option>
        ))}
        <option value={CUSTOM}>{t("params.custom")}</option>
      </select>
      {custom ? (
        <input
          {...common}
          type={f.control === "number" ? "number" : "text"}
          inputMode={f.control === "number" ? "numeric" : undefined}
          step={f.type === "integer" ? 1 : undefined}
          min={f.min}
          max={f.max}
          spellCheck={false}
          autoComplete="off"
          value={value}
          placeholder={f.control === "number" && f.min !== undefined ? `${f.min}–${f.max ?? ""}` : ""}
          onChange={(e) => onChange(e.target.value)}
        />
      ) : null}
    </div>
  );
}

const PREFIXES = ["8", "16", "20", "21", "22", "23", "24", "25", "26", "27", "28", "29", "30"];

/** Блок «Сеть»: DHCP или статический адрес (адрес, маска, шлюз) — собирает параметры ip и gateway. */
function NetworkInput({
  ip,
  gateway,
  dns,
  ipError,
  gatewayError,
  dnsError,
  onChange,
}: {
  ip: string;
  gateway: string;
  /** null — runbook не принимает DNS. */
  dns: string | null;
  ipError: string | null;
  gatewayError: string | null;
  dnsError: string | null;
  onChange: (ip: string, gateway: string, dns: string) => void;
}) {
  const { t } = useI18n();
  const cur = parseIp(ip);
  const [addr, setAddr] = useState(cur.address);
  const [prefix, setPrefix] = useState(cur.prefix);
  const [mode, setMode] = useState<"dhcp" | "static">(cur.mode);
  const dnsV = dns ?? "";
  const emit = (m: "dhcp" | "static", a: string, p: string, gw: string, d: string = dnsV) => {
    if (m === "dhcp") onChange("dhcp", "", "");
    else onChange(a.trim() ? `${a.trim()}/${p}` : "", gw, d);
  };
  return (
    <fieldset className="field" data-testid="param-network">
      <legend>{t("param.network")}</legend>
      <div className="row" style={{ gap: 16 }}>
        <label className="check">
          <input
            type="radio"
            name="net-mode"
            checked={mode === "dhcp"}
            onChange={() => {
              setMode("dhcp");
              emit("dhcp", addr, prefix, gateway);
            }}
            data-testid="net-dhcp"
          />
          {t("net.dhcp")}
        </label>
        <label className="check">
          <input
            type="radio"
            name="net-mode"
            checked={mode === "static"}
            onChange={() => {
              setMode("static");
              emit("static", addr, prefix, gateway);
            }}
            data-testid="net-static"
          />
          {t("net.static")}
        </label>
      </div>
      {mode === "dhcp" ? (
        <span className="hint">{t("net.dhcpHint")}</span>
      ) : (
        <>
          <div className="row" style={{ gap: 8, alignItems: "flex-end", flexWrap: "wrap" }}>
            <div className="field" style={{ flex: "2 1 180px" }}>
              <label htmlFor="net-addr">{t("net.address")}</label>
              <input
                id="net-addr"
                inputMode="decimal"
                placeholder="10.0.1.50"
                autoComplete="off"
                value={addr}
                aria-invalid={ipError ? true : undefined}
                onChange={(e) => {
                  setAddr(e.target.value);
                  emit("static", e.target.value, prefix, gateway);
                }}
                onBlur={() => {
                  if (!gateway) emit("static", addr, prefix, suggestGateway(addr));
                }}
                data-testid="net-address"
              />
            </div>
            <div className="field" style={{ flex: "1 1 110px" }}>
              <label htmlFor="net-prefix">{t("net.prefix")}</label>
              <select
                id="net-prefix"
                value={prefix}
                onChange={(e) => {
                  setPrefix(e.target.value);
                  emit("static", addr, e.target.value, gateway);
                }}
              >
                {PREFIXES.map((p) => (
                  <option key={p} value={p}>
                    /{p}
                  </option>
                ))}
              </select>
            </div>
            <div className="field" style={{ flex: "2 1 180px" }}>
              <label htmlFor="net-gw">
                {t("net.gateway")} <span className="req" aria-hidden="true">*</span>
              </label>
              <input
                id="net-gw"
                inputMode="decimal"
                placeholder={suggestGateway(addr) || "10.0.1.1"}
                autoComplete="off"
                value={gateway}
                aria-invalid={gatewayError ? true : undefined}
                onChange={(e) => emit("static", addr, prefix, e.target.value)}
                data-testid="net-gateway"
              />
            </div>
          </div>
          {ipError ? <span className="error-text">{ipError}</span> : null}
          {gatewayError ? <span className="error-text">{gatewayError}</span> : null}
          {dns !== null ? (
            <div className="field">
              <label htmlFor="net-dns">{t("net.dns")}</label>
              <input
                id="net-dns"
                inputMode="decimal"
                placeholder={gateway ? `${gateway}, 8.8.8.8` : "8.8.8.8, 1.1.1.1"}
                autoComplete="off"
                value={dnsV}
                aria-invalid={dnsError ? true : undefined}
                aria-describedby="net-dns-hint"
                onChange={(e) => emit("static", addr, prefix, gateway, e.target.value)}
                data-testid="net-dns"
              />
              <span id="net-dns-hint" className="hint">
                {t("net.dnsHint")}
              </span>
              {dnsError ? <span className="error-text">{dnsError}</span> : null}
            </div>
          ) : null}
        </>
      )}
    </fieldset>
  );
}

type AccessMode = "ssh" | "password";

/** Блок «Доступ»: вход по SSH-ключу или по паролю. Пароль хэшируется в браузере (SHA-512 crypt). */
function AccessInput({
  mode,
  sshKey,
  hashReady,
  sshError,
  passwordMissing,
  onMode,
  onSshKey,
  onHash,
}: {
  mode: AccessMode;
  sshKey: string;
  hashReady: boolean;
  sshError: string | null;
  passwordMissing: boolean;
  onMode: (m: AccessMode) => void;
  onSshKey: (v: string) => void;
  onHash: (hash: string) => void;
}) {
  const { t } = useI18n();
  const [pw, setPw] = useState("");
  const [pw2, setPw2] = useState("");
  const seq = useRef(0);
  const short = pw.length > 0 && pw.length < 8;
  const mismatch = pw2.length > 0 && pw !== pw2;
  const update = (a: string, b: string) => {
    const n = ++seq.current;
    onHash("");
    if (a.length < 8 || a !== b) return;
    void sha512Crypt(a).then((h) => {
      if (seq.current === n) onHash(h);
    });
  };
  return (
    <fieldset className="field" data-testid="param-access">
      <legend>{t("access.title")}</legend>
      <div className="row" style={{ gap: 16 }}>
        <label className="check">
          <input type="radio" name="access-mode" checked={mode === "ssh"} onChange={() => onMode("ssh")} data-testid="access-ssh" />
          {t("access.ssh")}
        </label>
        <label className="check">
          <input
            type="radio"
            name="access-mode"
            checked={mode === "password"}
            onChange={() => {
              setPw("");
              setPw2("");
              onMode("password");
            }}
            data-testid="access-password"
          />
          {t("access.password")}
        </label>
      </div>
      {mode === "ssh" ? (
        <div className="field">
          <textarea
            id="param-ssh_public_key"
            rows={3}
            spellCheck={false}
            placeholder="ssh-ed25519 AAAA… user@host"
            value={sshKey}
            aria-invalid={sshError ? true : undefined}
            aria-describedby="param-ssh_public_key-hint"
            onChange={(e) => onSshKey(e.target.value.trim())}
            data-testid="param-ssh_public_key"
          />
          <span id="param-ssh_public_key-hint" className="hint">
            {t("access.sshHint")}
          </span>
          {sshError ? <span className="error-text">{sshError}</span> : null}
        </div>
      ) : (
        <>
          <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
            <div className="field" style={{ flex: "1 1 180px" }}>
              <label htmlFor="access-pw">{t("access.passwordLabel")}</label>
              <input
                id="access-pw"
                type="password"
                autoComplete="new-password"
                value={pw}
                aria-invalid={short || passwordMissing ? true : undefined}
                onChange={(e) => {
                  setPw(e.target.value);
                  update(e.target.value, pw2);
                }}
                data-testid="access-pw"
              />
            </div>
            <div className="field" style={{ flex: "1 1 180px" }}>
              <label htmlFor="access-pw2">{t("access.passwordRepeat")}</label>
              <input
                id="access-pw2"
                type="password"
                autoComplete="new-password"
                value={pw2}
                aria-invalid={mismatch ? true : undefined}
                onChange={(e) => {
                  setPw2(e.target.value);
                  update(pw, e.target.value);
                }}
                data-testid="access-pw2"
              />
            </div>
          </div>
          <span className="hint">{hashReady ? t("access.passwordReady") : t("access.passwordHint")}</span>
          {short ? <span className="error-text">{t("access.passwordShort")}</span> : null}
          {mismatch ? <span className="error-text">{t("access.passwordMismatch")}</span> : null}
          {passwordMissing && !short && !mismatch ? <span className="error-text">{t("params.error.required")}</span> : null}
        </>
      )}
    </fieldset>
  );
}
