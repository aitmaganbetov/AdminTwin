"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { Icon } from "@/components/Icon";
import { ConnStateBadge } from "@/components/infra";
import { Badge, DataState, Notice, PageHeader, ProblemView, TableWrap } from "@/components/ui";
import {
  ipInCidr,
  type CatalogMethod,
  type ConnInput,
  type DiscoveryJob,
  type InfraCatalog,
  type TestResult,
} from "@/lib/api/infra";
import { isApiError, type ApiError } from "@/lib/api/problem";
import { useApi, useAuth } from "@/lib/auth/AuthProvider";
import type { MessageKey } from "@/lib/i18n/core";
import { useI18n } from "@/lib/i18n/I18nProvider";
import { can } from "@/lib/permissions";
import { useResource } from "@/lib/useResource";

export default function ConnectPage() {
  return (
    <Suspense>
      <Connect />
    </Suspense>
  );
}

const STEPS: MessageKey[] = ["wiz.step.type", "wiz.step.method", "wiz.step.params", "wiz.step.test", "wiz.step.preview", "wiz.step.confirm"];

function Connect() {
  const { t } = useI18n();
  const api = useApi();
  const { identity } = useAuth();
  const catalog = useResource(() => api.infraCatalog(), [api]);
  if (!can.runDiscovery(identity)) {
    return (
      <>
        <PageHeader back={{ href: "/infrastructure", label: t("nav.infrastructure") }} title={t("wiz.title")} />
        <Notice tone="warning" title={t("problem.forbidden")}>
          <p className="small">{t("wiz.noRights")}</p>
        </Notice>
      </>
    );
  }
  return (
    <>
      <PageHeader back={{ href: "/infrastructure", label: t("nav.infrastructure") }} title={t("wiz.title")} subtitle={t("wiz.subtitle")} />
      <DataState res={catalog} moduleName={t("wiz.title")}>
        {(c) => <Wizard catalog={c} />}
      </DataState>
    </>
  );
}

function Wizard({ catalog }: { catalog: InfraCatalog }) {
  const { t, te, fmtDate } = useI18n();
  const api = useApi();
  const search = useSearchParams();
  const editId = search.get("edit");
  const [step, setStep] = useState(0);
  const [type, setType] = useState(search.get("type") || "");
  const [methodId, setMethodId] = useState(search.get("method") || "");
  const [form, setForm] = useState<ConnInput>({ object_type: "", method: "", address: search.get("address") || "", profile_id: "", scope_id: "", name: "" });
  const [test, setTest] = useState<TestResult | null>(null);
  const [err, setErr] = useState<ApiError | null>(null);
  const [busy, setBusy] = useState(false);
  const [keyConfirmed, setKeyConfirmed] = useState(false);
  const [certConfirmed, setCertConfirmed] = useState(false);
  const [job, setJob] = useState<DiscoveryJob | null>(null);

  const objectType = catalog.object_types.find((o) => o.id === type);
  const method: CatalogMethod | undefined = objectType?.methods.find((m) => m.id === methodId);

  // Переход по ссылке «Подключить гостевую ОС» (type+method в URL) — сразу к параметрам.
  useEffect(() => {
    if (search.get("type") && search.get("method") && method?.available && !editId) {
      // eslint-disable-next-line react-hooks/set-state-in-effect -- однократная инициализация из URL
      setStep(2);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Исправление сохранённого подключения.
  useEffect(() => {
    if (!editId) return;
    void api.infraConnection(editId).then((c) => {
      setType(c.object_type);
      setMethodId(c.method);
      setForm({ object_type: c.object_type, method: c.method, address: c.address, port: c.port, profile_id: c.profile_id, scope_id: c.scope_id,
        host_key: c.host_key, tls_server_name: c.tls_server_name, tls_fingerprint: c.tls_fingerprint, name: c.name });
      setKeyConfirmed(!!c.host_key);
      setStep(2);
    });
  }, [api, editId]);

  const input = (): ConnInput => ({ ...form, object_type: type, method: methodId, port: form.port || method?.default_port });

  /** Проверка связи; over — подтверждённый ключ SSH-хоста или отпечаток TLS-сертификата. */
  const runTest = async (over?: { host_key?: string; tls_fingerprint?: string }) => {
    setErr(null);
    setBusy(true);
    try {
      const body = { ...input(), ...over };
      if (over) setForm((f) => ({ ...f, ...over }));
      setCertConfirmed(false);
      const r = await api.testConnection(body);
      setTest(r);
      if (r.status === "ok") setStep(4);
    } catch (x) {
      if (isApiError(x)) setErr(x);
      else throw x;
    } finally {
      setBusy(false);
    }
  };

  const save = async () => {
    setErr(null);
    setBusy(true);
    try {
      let j: DiscoveryJob;
      if (editId) {
        await api.updateConnection(editId, input());
        j = await api.rediscover(editId);
      } else {
        j = (await api.saveConnection(input())).job;
      }
      setJob(j);
      setStep(5);
    } catch (x) {
      if (isApiError(x)) setErr(x);
      else throw x;
    } finally {
      setBusy(false);
    }
  };

  const agentMode = method?.mode === "agent";

  return (
    <section className="card" aria-labelledby="wiz-h">
      <h2 id="wiz-h" className="visually-hidden">
        {t("wiz.title")}
      </h2>
      <ol className="wizard-steps" aria-label={t("wiz.progress")}>
        {STEPS.map((k, i) => (
          <li key={k} aria-current={i === step ? "step" : undefined} data-done={i < step ? "true" : undefined}>
            {t(agentMode && i >= 3 ? (`wiz.agentStep.${i}` as MessageKey) : k)}
          </li>
        ))}
      </ol>

      {step === 0 ? (
        <>
          <p>{t("wiz.pickType")}</p>
          <div className="choice-grid">
            {catalog.object_types.map((o) => (
              <button
                key={o.id}
                type="button"
                className="choice"
                aria-pressed={type === o.id}
                data-testid={`type-${o.id}`}
                onClick={() => {
                  setType(o.id);
                  setMethodId("");
                  setStep(1);
                }}
              >
                <strong>{te("objType", o.id)}</strong>
                <span className="small muted">{o.methods.filter((m) => m.available).map((m) => te("method", m.id)).join(", ") || t("wiz.noneAvailable")}</span>
              </button>
            ))}
          </div>
        </>
      ) : null}

      {step === 1 && objectType ? (
        <>
          <p>{t("wiz.pickMethod", { type: te("objType", objectType.id) })}</p>
          <div className="choice-grid">
            {objectType.methods.map((m) => (
              <button
                key={m.id}
                type="button"
                className="choice"
                aria-pressed={methodId === m.id}
                disabled={!m.available}
                data-testid={`method-${m.id}`}
                onClick={() => {
                  setMethodId(m.id);
                  setForm((f) => ({ ...f, port: m.default_port, profile_id: "" }));
                  setStep(2);
                }}
              >
                <strong>
                  {te("method", m.id)} <Badge tone="outline">{t(m.mode === "agent" ? "wiz.mode.agent" : "wiz.mode.credentials")}</Badge>
                </strong>
                {m.available ? (
                  <span className="small">
                    {m.requirements}
                    <br />
                    <span className="muted">{te("verification", m.verification)}</span>
                  </span>
                ) : (
                  <span className="small">
                    <Badge tone="neutral">{t("wiz.unavailable")}</Badge> {m.reason}
                  </span>
                )}
              </button>
            ))}
          </div>
          <div className="row" style={{ marginTop: 12 }}>
            <button type="button" className="btn" onClick={() => setStep(0)}>
              {t("wiz.back")}
            </button>
          </div>
        </>
      ) : null}

      {step >= 2 && method && agentMode ? <AgentEnrollment os={type === "windows_server" ? "windows" : "linux"} onBack={() => setStep(1)} step={step} setStep={setStep} /> : null}

      {step === 2 && method && !agentMode ? (
        <Params catalog={catalog} method={method} form={form} setForm={setForm} onBack={() => setStep(1)} onNext={() => { setTest(null); setStep(3); }} />
      ) : null}

      {step === 3 && method && !agentMode ? (
        <div data-testid="step-test">
          <p className="small">
            {te("method", method.id)} → <code>{form.address}:{form.port || method.default_port}</code>
          </p>
          {form.tls_fingerprint && test?.status !== "certificate_required" ? (
            <p className="small muted" data-testid="pinned-cert">
              <Icon name="lock" size={14} /> {t("wiz.certPinned")}: <code className="fingerprint">{form.tls_fingerprint}</code>{" "}
              <button type="button" className="btn btn-sm" onClick={() => { setForm((f) => ({ ...f, tls_fingerprint: "" })); setTest(null); }}>
                {t("wiz.certUnpin")}
              </button>
            </p>
          ) : null}
          {!test ? (
            <button type="button" className="btn btn-primary" onClick={() => void runTest()} disabled={busy} data-testid="run-test">
              <Icon name="plug" /> {t("wiz.runTest")}
            </button>
          ) : null}
          {busy ? (
            <p role="status" className="small muted">
              {t("wiz.testing")}
            </p>
          ) : null}
          {test?.status === "host_key_required" ? (
            <Notice tone="warning" title={t("wiz.hostKeyTitle")}>
              <p className="small">{test.hint}</p>
              <p>
                {t("wiz.fingerprint")}: <code data-testid="fingerprint">{test.fingerprint}</code>
              </p>
              <details>
                <summary className="small">{t("wiz.hostKeyFull")}</summary>
                <div className="codebox">{test.host_key}</div>
              </details>
              <label className="check" style={{ marginTop: 8 }}>
                <input type="checkbox" checked={keyConfirmed} onChange={(e) => setKeyConfirmed(e.target.checked)} data-testid="confirm-key" />
                {t("wiz.hostKeyConfirm")}
              </label>
              <button type="button" className="btn btn-primary" disabled={!keyConfirmed || busy} onClick={() => void runTest({ host_key: test.host_key })} data-testid="accept-key">
                {t("wiz.hostKeyAccept")}
              </button>
            </Notice>
          ) : null}
          {test?.status === "certificate_required" && test.certificate ? (
            <Notice tone="warning" title={t(test.pin_mismatch ? "wiz.certChanged" : "wiz.certTitle")}>
              <div data-testid="cert-required">
                <p className="small">{t(test.pin_mismatch ? "wiz.certChangedText" : "wiz.certText")}</p>
                <p>
                  {t("wiz.certFingerprint")}:
                  <br />
                  <code className="fingerprint" data-testid="cert-fingerprint">{test.certificate.fingerprint}</code>
                </p>
                <p className="small muted">{t("wiz.certWhere")}</p>
                <dl className="kv small">
                  <dt>{t("wiz.certSubject")}</dt>
                  <dd>{test.certificate.subject || "—"}</dd>
                  <dt>{t("wiz.certIssuer")}</dt>
                  <dd>
                    {test.certificate.issuer || "—"} {test.certificate.self_signed ? <Badge tone="neutral">{t("wiz.certSelfSigned")}</Badge> : null}
                  </dd>
                  <dt>{t("wiz.certValid")}</dt>
                  <dd>
                    {fmtDate(test.certificate.not_before)} — {fmtDate(test.certificate.not_after)}
                    {test.certificate.expired ? <> <Badge tone="danger">{t("wiz.certExpired")}</Badge></> : null}
                  </dd>
                  {(test.certificate.dns_names?.length || test.certificate.ip_addresses?.length) ? (
                    <>
                      <dt>{t("wiz.certNames")}</dt>
                      <dd>{[...(test.certificate.dns_names || []), ...(test.certificate.ip_addresses || [])].join(", ")}</dd>
                    </>
                  ) : null}
                </dl>
                {test.error ? <p className="small muted">{test.error}</p> : null}
                <label className="check" style={{ marginTop: 8 }}>
                  <input type="checkbox" checked={certConfirmed} onChange={(e) => setCertConfirmed(e.target.checked)} data-testid="confirm-cert" />
                  {t("wiz.certConfirm")}
                </label>
                <div className="row">
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={!certConfirmed || busy}
                    onClick={() => void runTest({ tls_fingerprint: test.certificate!.fingerprint })}
                    data-testid="accept-cert"
                  >
                    <Icon name="lock" size={14} /> {t("wiz.certAccept")}
                  </button>
                  <button type="button" className="btn" onClick={() => setStep(2)}>
                    {t("wiz.certUseCA")}
                  </button>
                </div>
              </div>
            </Notice>
          ) : null}
          {test?.status === "error" ? (
            <div role="alert" className="notice tone-danger" data-testid="test-error" data-error-class={test.error_class}>
              <Icon name="warning" />
              <div className="notice-body">
                <strong>
                  {t("wiz.testFailed")}: {te("conn", test.error_class || "error")}
                </strong>
                <p>{test.hint}</p>
                {test.error ? <p className="small muted">{test.error}</p> : null}
                <div className="row">
                  <button type="button" className="btn btn-sm" onClick={() => setStep(2)} data-testid="fix-params">
                    {t("wiz.fixParams")}
                  </button>
                  <button type="button" className="btn btn-sm" onClick={() => void runTest()} disabled={busy} data-testid="retry-test">
                    <Icon name="refresh" size={14} /> {t("wiz.retry")}
                  </button>
                </div>
              </div>
            </div>
          ) : null}
          {err ? <ProblemView error={err} onRetry={() => void runTest()} /> : null}
          <div className="row" style={{ marginTop: 12 }}>
            <button type="button" className="btn" onClick={() => setStep(2)}>
              {t("wiz.back")}
            </button>
          </div>
        </div>
      ) : null}

      {step === 4 && test && !agentMode ? (
        <div data-testid="step-preview">
          <p>
            <ConnStateBadge state="ok" /> {t("wiz.testOk", { n: test.objects, ms: test.duration_ms })}
          </p>
          <Findings findings={test.findings} />
          <div className="row" style={{ marginTop: 12 }}>
            <button type="button" className="btn" onClick={() => setStep(2)}>
              {t("wiz.back")}
            </button>
            <button type="button" className="btn btn-primary" onClick={() => setStep(5)} data-testid="to-confirm">
              {t("wiz.next")}
            </button>
          </div>
        </div>
      ) : null}

      {step === 5 && !agentMode ? (
        <div data-testid="step-confirm">
          {!job ? (
            <>
              <dl className="kv">
                <dt>{t("wiz.objectType")}</dt>
                <dd>{te("objType", type)}</dd>
                <dt>{t("infra.col.method")}</dt>
                <dd>{te("method", methodId)}</dd>
                <dt>{t("infra.col.address")}</dt>
                <dd>
                  <code>
                    {form.address}:{form.port || method?.default_port}
                  </code>
                </dd>
                <dt>{t("wiz.connName")}</dt>
                <dd>{form.name || form.address}</dd>
              </dl>
              <p className="small muted">{t("wiz.confirmHint")}</p>
              {err ? <ProblemView error={err} /> : null}
              <div className="row">
                <button type="button" className="btn" onClick={() => setStep(4)}>
                  {t("wiz.back")}
                </button>
                <button type="button" className="btn btn-primary" onClick={() => void save()} disabled={busy} data-testid="save-connection">
                  {t(editId ? "wiz.saveEdit" : "wiz.save")}
                </button>
              </div>
            </>
          ) : (
            <JobResult jobId={job.id} />
          )}
        </div>
      ) : null}
    </section>
  );
}

function Params({
  catalog,
  method,
  form,
  setForm,
  onBack,
  onNext,
}: {
  catalog: InfraCatalog;
  method: CatalogMethod;
  form: ConnInput;
  setForm: (f: (cur: ConnInput) => ConnInput) => void;
  onBack: () => void;
  onNext: () => void;
}) {
  const { t, te } = useI18n();
  const api = useApi();
  const scopes = useResource(() => api.activeScopes(), [api]);
  const profiles = useResource(() => api.accessProfiles(), [api]);
  const [mode, setMode] = useState<"existing" | "new">("existing");
  const set = (k: keyof ConnInput, v: string | number) => setForm((f) => ({ ...f, [k]: v }));
  const usable = useMemo(
    () => (scopes.data?.items || []).filter((s) => s.status === "active" && s.methods.includes(method.id)),
    [scopes.data, method.id],
  );
  const covering = usable.filter((s) => s.ranges.some((r) => ipInCidr(form.address, r)));
  const ownProfiles = (profiles.data?.items || []).filter((p) => p.method === method.id);

  // Подходящий scope и единственный профиль выбираются автоматически.
  useEffect(() => {
    const first = covering[0];
    if (!form.scope_id && first) setForm((f) => ({ ...f, scope_id: first.id }));
  }, [covering, form.scope_id, setForm]);
  // Нет сохранённых профилей для этого способа — сразу форма нового профиля.
  const pmode = profiles.data && ownProfiles.length === 0 ? "new" : mode;

  const needsTLS = ["proxmox_api", "fortigate_api", "docker_api"].includes(method.id);
  const ready = !!form.address && !!form.scope_id && !!form.profile_id;
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        if (ready) onNext();
      }}
      data-testid="step-params"
    >
      <div className="grid grid-2">
        <div>
          <div className="field">
            <label htmlFor="w-name">{t("wiz.connName")}</label>
            <input id="w-name" value={form.name || ""} onChange={(e) => set("name", e.target.value)} placeholder={t("wiz.connNameHint")} maxLength={128} />
          </div>
          <div className="field">
            <label htmlFor="w-addr">
              {t("infra.col.address")} <span className="req" aria-hidden="true">*</span>
            </label>
            <input id="w-addr" value={form.address} onChange={(e) => set("address", e.target.value.trim())} placeholder="10.0.0.21" required inputMode="decimal" aria-describedby="w-addr-h" />
            <span id="w-addr-h" className="hint">
              {t("wiz.addressHint")}
            </span>
          </div>
          <div className="field">
            <label htmlFor="w-port">{t("wiz.port")}</label>
            <input id="w-port" type="number" min={1} max={65535} value={form.port || ""} onChange={(e) => set("port", Number(e.target.value))} placeholder={String(method.default_port || "")} />
          </div>
          {needsTLS ? (
            <div className="field">
              <label htmlFor="w-tls">{t("wiz.tlsName")}</label>
              <input id="w-tls" value={form.tls_server_name || ""} onChange={(e) => set("tls_server_name", e.target.value.trim())} />
            </div>
          ) : null}
          <div className="field">
            <label htmlFor="w-scope">
              {t("wiz.scope")} <span className="req" aria-hidden="true">*</span>
            </label>
            <select id="w-scope" value={form.scope_id} onChange={(e) => set("scope_id", e.target.value)} required>
              <option value="">—</option>
              {usable.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name} ({s.ranges.join(", ")})
                </option>
              ))}
            </select>
            {form.address && covering.length === 0 && scopes.data ? <span className="hint">{t("wiz.scopeMissing")}</span> : null}
          </div>
        </div>
        <div>
          <fieldset>
            <legend>{t("wiz.profile")}</legend>
            <div className="chips">
              <label className="check">
                <input type="radio" name="pmode" checked={pmode === "existing"} onChange={() => setMode("existing")} disabled={ownProfiles.length === 0} />
                {t("wiz.profileExisting")}
              </label>
              <label className="check">
                <input type="radio" name="pmode" checked={pmode === "new"} onChange={() => setMode("new")} data-testid="profile-new" />
                {t("wiz.profileNew")}
              </label>
            </div>
            {pmode === "existing" ? (
              <div className="field">
                <label htmlFor="w-prof">{t("wiz.profile")}</label>
                <select id="w-prof" value={form.profile_id} onChange={(e) => set("profile_id", e.target.value)} data-testid="profile-select">
                  <option value="">—</option>
                  {ownProfiles.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name}
                      {p.username ? ` (${p.username})` : ""}
                    </option>
                  ))}
                </select>
              </div>
            ) : (
              <NewProfile
                catalog={catalog}
                method={method.id}
                onCreated={(id) => {
                  profiles.reload();
                  set("profile_id", id);
                  setMode("existing");
                }}
              />
            )}
          </fieldset>
          <p className="small muted">
            {t("wiz.requirements")}: {method.requirements}
          </p>
          <p className="small muted">{te("verification", method.verification)}</p>
        </div>
      </div>
      <div className="row" style={{ marginTop: 12 }}>
        <button type="button" className="btn" onClick={onBack}>
          {t("wiz.back")}
        </button>
        <button type="submit" className="btn btn-primary" disabled={!ready} data-testid="to-test">
          {t("wiz.next")}
        </button>
      </div>
    </form>
  );
}

function NewProfile({ catalog, method, onCreated }: { catalog: InfraCatalog; method: string; onCreated: (id: string) => void }) {
  const { t, te } = useI18n();
  const api = useApi();
  const kinds = catalog.profile_kinds.filter((k) => k.method === method && k.available);
  const [kind, setKind] = useState(kinds[0]?.id || "");
  const [name, setName] = useState("");
  const [execution, setExecution] = useState(false);
  // Значения полей, включая секреты, живут только в этом компоненте до отправки и очищаются после неё.
  const vals = useRef<Record<string, string>>({});
  const formRef = useRef<HTMLDivElement>(null);
  const [err, setErr] = useState<ApiError | null>(null);
  const [busy, setBusy] = useState(false);
  const spec = kinds.find((k) => k.id === kind);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    e.stopPropagation();
    if (!spec) return;
    setErr(null);
    setBusy(true);
    try {
      const p = await api.createProfile({ name: name.trim() || spec.id, kind, execution, ...vals.current });
      vals.current = {};
      formRef.current?.querySelectorAll("input,textarea").forEach((el) => {
        (el as HTMLInputElement).value = "";
      });
      onCreated(p.id);
    } catch (x) {
      if (isApiError(x)) setErr(x);
      else throw x;
    } finally {
      setBusy(false);
    }
  };
  const fieldLabel = (k: string, n: string) => {
    const specific = te("field", `${k}.${n}`);
    return specific === `${k}.${n}` ? te("field", n) : specific;
  };
  if (!spec) return <p className="muted small">{t("wiz.noneAvailable")}</p>;
  return (
    <div ref={formRef} data-testid="new-profile">
      {catalog.secret_store === "dev-memory" ? (
        <Notice tone="warning" title={t("wiz.devSecrets")}>
          <p className="small">{t("wiz.devSecretsText")}</p>
        </Notice>
      ) : catalog.secret_store === "vault" ? (
        <p className="small muted">{t("wiz.vaultText")}</p>
      ) : (
        <Notice tone="danger" title={t("wiz.noSecretStore")} />
      )}
      {kinds.length > 1 ? (
        <div className="field">
          <label htmlFor="np-kind">{t("wiz.authKind")}</label>
          <select id="np-kind" value={kind} onChange={(e) => setKind(e.target.value)}>
            {kinds.map((k) => (
              <option key={k.id} value={k.id}>
                {te("profileKind", k.id)}
              </option>
            ))}
          </select>
        </div>
      ) : null}
      <div className="field">
        <label htmlFor="np-name">{t("wiz.profileName")}</label>
        <input id="np-name" value={name} onChange={(e) => setName(e.target.value)} placeholder={te("profileKind", kind)} />
      </div>
      {spec.fields.map((f) => (
        <div className="field" key={`${kind}-${f.name}`}>
          <label htmlFor={`np-${f.name}`}>
            {fieldLabel(kind, f.name)} {f.required ? <span className="req" aria-hidden="true">*</span> : null}
          </label>
          {f.options && f.options.length > 0 ? (
            <select
              id={`np-${f.name}`}
              defaultValue={f.default || f.options[0]}
              onChange={(e) => (vals.current[f.name] = e.target.value)}
            >
              {f.options.map((o) => (
                <option key={o} value={o}>
                  {te("fieldOption", o)}
                </option>
              ))}
            </select>
          ) : f.multiline ? (
            <textarea
              id={`np-${f.name}`}
              autoComplete="off"
              spellCheck={false}
              onChange={(e) => (vals.current[f.name] = e.target.value)}
              data-secret={f.secret ? "true" : undefined}
            />
          ) : (
            <input
              id={`np-${f.name}`}
              type={f.secret ? "password" : "text"}
              autoComplete={f.secret ? "new-password" : "off"}
              spellCheck={false}
              onChange={(e) => (vals.current[f.name] = e.target.value)}
            />
          )}
        </div>
      ))}
      <label className="check">
        <input type="checkbox" checked={execution} onChange={(e) => setExecution(e.target.checked)} />
        {t("wiz.execution")}
      </label>
      {err ? <ProblemView error={err} /> : null}
      <button type="button" className="btn" onClick={(e) => void submit(e as unknown as FormEvent)} disabled={busy} data-testid="save-profile">
        <Icon name="lock" size={14} /> {t("wiz.saveProfile")}
      </button>
    </div>
  );
}

function Findings({ findings }: { findings: TestResult["findings"] }) {
  const { t, te } = useI18n();
  if (findings.length === 0) return <p className="muted small">{t("wiz.noObjects")}</p>;
  return (
    <TableWrap label={t("wiz.step.preview")}>
      <table data-testid="preview-table">
        <thead>
          <tr>
            <th scope="col">{t("infra.col.name")}</th>
            <th scope="col">{t("infra.col.type")}</th>
            <th scope="col">{t("wiz.change")}</th>
            <th scope="col">{t("infra.col.address")}</th>
            <th scope="col">{t("wiz.note")}</th>
          </tr>
        </thead>
        <tbody>
          {findings.map((f) => (
            <tr key={f.key}>
              <td>{f.name}</td>
              <td>
                <code>{f.type}</code>
              </td>
              <td>
                <Badge tone={f.change === "new" ? "info" : f.change === "changed" ? "warning" : "neutral"}>{te("findingChange", f.change)}</Badge>
              </td>
              <td>{f.address ? <code>{f.address}</code> : "—"}</td>
              <td className="small">
                {f.merged_by ? <div>{t(f.merged_by === "address" ? "wiz.mergedAddress" : "wiz.mergedName")}</div> : null}
                {f.hosted_on ? <div>{t("wiz.hostedOn", { host: f.hosted_on })}</div> : null}
                {f.attributes?.power_state ? <div>{te("power", f.attributes.power_state)}</div> : null}
                {f.needs_confirmation ? <div>{t("wiz.needsConfirmation")}</div> : null}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </TableWrap>
  );
}

function JobResult({ jobId }: { jobId: string }) {
  const { t } = useI18n();
  const api = useApi();
  const job = useResource(() => api.discoveryJob(jobId), [api, jobId], { intervalMs: 1000, poll: (d) => !d || d.status === "queued" || d.status === "running" });
  return (
    <DataState res={job} moduleName={t("wiz.title")}>
      {(j) =>
        j.status === "queued" || j.status === "running" ? (
          <p role="status">{t("wiz.discovering")}</p>
        ) : (
          <div data-testid="job-done" data-status={j.status}>
            {j.status === "completed" ? (
              <Notice tone="success" title={t("wiz.done")}>
                <p className="small">
                  {t("wiz.summary", { new: j.summary.new, changed: j.summary.changed, unchanged: j.summary.unchanged, pending: j.summary.pending_confirmation })}
                </p>
              </Notice>
            ) : (
              <Notice tone="danger" title={t("wiz.jobFailed")}>
                <p className="small">{j.results?.[0]?.hint || j.results?.[0]?.error || j.error}</p>
              </Notice>
            )}
            <ul className="small">
              {/* задача, упавшая до сбора (ошибка связи/учётки), приходит с findings: null */}
              {(j.findings || [])
                .filter((f) => f.asset_id)
                .map((f) => (
                  <li key={f.key}>
                    <Link href={`/infrastructure/${f.asset_id}`}>{f.name}</Link> <code>{f.type}</code>
                  </li>
                ))}
            </ul>
            <Link className="btn btn-primary" href="/infrastructure" data-testid="to-registry">
              {t("wiz.toRegistry")}
            </Link>
          </div>
        )
      }
    </DataState>
  );
}

function AgentEnrollment({ os, onBack, step, setStep }: { os: "linux" | "windows"; onBack: () => void; step: number; setStep: (n: number) => void }) {
  const { t, fmtDate } = useI18n();
  const api = useApi();
  const { identity } = useAuth();
  const [ttl, setTtl] = useState(60);
  const [res, setRes] = useState<Awaited<ReturnType<typeof api.createEnrollment>> | null>(null);
  const [err, setErr] = useState<ApiError | null>(null);
  const cols = useResource(() => api.collectors(), [api], { intervalMs: 3000, enabled: !!res });
  const registered = res ? (cols.data?.items || []).find((c) => c.registered_at >= res.token_info.created_at) : undefined;
  useEffect(() => {
    if (registered && step < 5) setStep(5);
  }, [registered, step, setStep]);
  if (!identity?.roles.includes("tenant_admin")) {
    return (
      <Notice tone="warning" title={t("problem.forbidden")}>
        <p className="small">{t("wiz.agentAdminOnly")}</p>
      </Notice>
    );
  }
  const issue = async () => {
    setErr(null);
    try {
      setRes(await api.createEnrollment(os, ttl));
      setStep(4);
    } catch (x) {
      if (isApiError(x)) setErr(x);
      else throw x;
    }
  };
  const origin = typeof window !== "undefined" ? window.location.origin : "https://admintwin.example";
  return (
    <div data-testid="agent-enrollment">
      {!res ? (
        <>
          <div className="field">
            <label htmlFor="ag-ttl">{t("wiz.tokenTtl")}</label>
            <select id="ag-ttl" value={ttl} onChange={(e) => setTtl(Number(e.target.value))}>
              {[15, 60, 240, 1440].map((m) => (
                <option key={m} value={m}>
                  {t("wiz.minutes", { n: m })}
                </option>
              ))}
            </select>
          </div>
          {err ? <ProblemView error={err} /> : null}
          <div className="row">
            <button type="button" className="btn" onClick={onBack}>
              {t("wiz.back")}
            </button>
            <button type="button" className="btn btn-primary" onClick={() => void issue()} data-testid="issue-token">
              {t("wiz.issueToken")}
            </button>
          </div>
        </>
      ) : (
        <>
          <Notice tone="warning" title={t("wiz.tokenOnce")}>
            <p>
              <code data-testid="enroll-token">{res.token}</code>
            </p>
            <p className="small">
              {t("wiz.tokenExpires")} {fmtDate(res.token_info.expires_at)}
            </p>
          </Notice>
          {!res.install.package_available ? <Notice tone="info" title={t("wiz.noPackage")}><p className="small">{t("wiz.noPackageText", { v: res.install.version })}</p></Notice> : null}
          <h3>{t("wiz.installSteps", { os })}</h3>
          <div className="codebox" data-testid="install-steps">
            {res.install.steps.map((s) => s.replace("{{SERVER_URL}}", origin)).join("\n")}
          </div>
          <h3 style={{ marginTop: 12 }}>{t("wiz.agentStep.4")}</h3>
          {registered ? (
            <Notice tone="success" title={t("wiz.registered")}>
              <dl className="kv small" data-testid="registered">
                <dt>{t("infra.col.host")}</dt>
                <dd>{registered.hostname}</dd>
                <dt>{t("infra.col.version")}</dt>
                <dd>{registered.version}</dd>
                <dt>{t("infra.col.lastSeen")}</dt>
                <dd>{fmtDate(registered.last_seen_at)}</dd>
              </dl>
              <Link className="btn btn-sm" href={`/infrastructure/${registered.asset_id}`}>
                {t("wiz.openObject")}
              </Link>
            </Notice>
          ) : (
            <p role="status" className="small muted">
              {t("wiz.waitingRegistration")}
            </p>
          )}
        </>
      )}
    </div>
  );
}
