"use client";

import { useEffect, useState, type FormEvent } from "react";
import { Icon } from "@/components/Icon";
import { Badge, DataState, Notice, ProblemView } from "@/components/ui";
import type { SubscriptionItem, SubscriptionKind, SubscriptionLogin, Subscriptions } from "@/lib/api/ai";
import { isApiError, type ApiError } from "@/lib/api/problem";
import { useApi, useAuth } from "@/lib/auth/AuthProvider";
import { useI18n } from "@/lib/i18n/I18nProvider";
import type { MessageKey } from "@/lib/i18n/ru";
import { can } from "@/lib/permissions";
import { useResource } from "@/lib/useResource";

const KINDS: SubscriptionKind[] = ["claude", "openai"];
const POLL_MS = 3000;

/**
 * Подписки Claude и ChatGPT/Codex, подключаемые Tenant Admin прямо из панели: «Войти» → оркестратор
 * запускает штатный вход CLI → админ входит в свой аккаунт по ссылке (Claude — вставляет показанный
 * код, Codex — вводит одноразовый код на странице) → подписка проверяется и подключается.
 */
export function AiSubscriptionCard({ onChange }: { onChange?: () => void }) {
  const { t } = useI18n();
  const api = useApi();
  const subs = useResource(() => api.aiSubscriptions(), [api]);
  const reload = () => {
    subs.reload();
    onChange?.();
  };
  return (
    <section className="card" aria-labelledby="ai-sub" data-testid="ai-subscription">
      <h2 id="ai-sub">{t("aiSub.title")}</h2>
      <DataState res={subs} moduleName={t("aiSub.title")}>
        {(d) =>
          !d.enabled ? (
            <Notice tone="warning" title={t("aiSub.disabledTitle")}>
              <p className="small">{t("aiSub.disabledText")}</p>
            </Notice>
          ) : !d.allowed ? (
            <Notice tone="warning" title={t("aiSub.forbidden")} />
          ) : (
            <>
              <p className="small">{t("aiSub.intro")}</p>
              {!d.persistent ? <p className="small muted">{t("aiSub.notPersistent")}</p> : null}
              <div className="grid grid-2">
                {KINDS.map((kind) => (
                  <SubscriptionPanel
                    key={kind}
                    kind={kind}
                    d={d}
                    item={d.items.find((i) => i.kind === kind) || { kind, connected: false }}
                    reload={reload}
                  />
                ))}
              </div>
            </>
          )
        }
      </DataState>
    </section>
  );
}

function SubscriptionPanel({ kind, d, item, reload }: { kind: SubscriptionKind; d: Subscriptions; item: SubscriptionItem; reload: () => void }) {
  const { t, fmtDate } = useI18n();
  const api = useApi();
  const { identity } = useAuth();
  const admin = can.manageAiProviders(identity);
  const pending = item.login && item.login.status === "pending" ? item.login : null;
  // undefined — следовать серверу (вход, начатый до перезагрузки страницы, продолжается); null — входа нет.
  const [local, setLogin] = useState<SubscriptionLogin | null | undefined>(undefined);
  const login = local === undefined ? pending : local;
  const [busy, setBusy] = useState<"" | "login" | "code" | "test" | "disconnect" | "manual" | "cancel">("");
  const [err, setErr] = useState<ApiError | null>(null);
  const [testMsg, setTestMsg] = useState<string | null>(null);
  const [model, setModel] = useState(item.model || "default");
  const [effort, setEffort] = useState(item.effort || "");
  const name = t(`aiSub.${kind}.name` as MessageKey);

  // Пока вход не завершён, оркестратор опрашивается: CLI завершает вход сам (Codex — после ввода
  // кода на странице; Claude — если браузер на той же машине, что и оркестратор).
  const loginStatus = login?.status;
  useEffect(() => {
    if (!admin || loginStatus !== "pending") return;
    let stop = false;
    const id = setInterval(() => {
      api
        .aiSubscriptionLogin(kind)
        .then((s) => {
          if (stop) return;
          setLogin(s);
          if (s.status === "connected") reload();
        })
        .catch(() => undefined);
    }, POLL_MS);
    return () => {
      stop = true;
      clearInterval(id);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [admin, loginStatus, kind, api]);

  const run = async (k: typeof busy, fn: () => Promise<unknown>) => {
    setErr(null);
    setTestMsg(null);
    setBusy(k);
    try {
      await fn();
      return true;
    } catch (x) {
      if (isApiError(x)) setErr(x);
      else throw x;
      return false;
    } finally {
      setBusy("");
    }
  };

  const startLogin = () =>
    run("login", async () => {
      const body = kind === "claude" ? { model, effort: effort || null } : {};
      setLogin(await api.startAiSubscriptionLogin(kind, body));
    });

  const submitCode = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const field = e.currentTarget.elements.namedItem("code") as HTMLInputElement;
    const code = field.value.trim();
    field.value = ""; // код входа не хранится в состоянии React
    await run("code", async () => {
      const s = await api.submitAiSubscriptionLoginCode(kind, code);
      setLogin(s);
      if (s.status === "connected") reload();
    });
  };

  const cancelLogin = () =>
    run("cancel", async () => {
      await api.cancelAiSubscriptionLogin(kind);
      setLogin(null);
      reload();
    });

  const connectManual = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const field = e.currentTarget.elements.namedItem("credential") as HTMLInputElement | HTMLTextAreaElement;
    const credential = field.value.trim();
    field.value = "";
    const ok = await run("manual", () => api.connectAiSubscription(kind, { credential, model: kind === "claude" ? model : "default", effort: kind === "claude" ? effort || null : null }));
    if (ok) {
      setLogin(null);
      reload();
    }
  };

  const test = () =>
    run("test", async () => {
      const r = await api.testAiSubscription(kind);
      setTestMsg(r.ok ? t("aiSub.testOk", { ms: Math.round(r.latency_ms) }) : `${t("aiSub.testFailed")}: ${r.detail}`);
      reload();
    });

  const showLogin = login && login.status !== "connected" && login.status !== "cancelled";

  return (
    <div className="card" data-testid={`sub-${kind}`}>
      <h3>{name}</h3>
      {item.connected ? (
        <dl className="kv small" data-testid="sub-status">
          <dt>{t("change.status")}</dt>
          <dd>
            <Badge tone={item.circuit === "open" ? "warning" : "success"}>{t(item.circuit === "open" ? "aiSub.circuitOpen" : "aiSub.connected")}</Badge>
            {item.limit?.status && item.limit.status !== "allowed" ? (
              <>
                {" "}
                <Badge tone="warning">{String(item.limit.status)}</Badge>
              </>
            ) : null}
          </dd>
          <dt>{t("aiSub.method")}</dt>
          <dd>{item.method === "login" ? t("aiSub.methodLogin") : <code>{item.credential_hint}</code>}</dd>
          <dt>{t("ai.model")}</dt>
          <dd>
            <code>{item.model === "default" ? t("aiSub.modelDefault") : item.model}</code>
            {item.effort ? ` · effort ${item.effort}` : ""}
          </dd>
          <dt>{t("aiSub.connectedBy")}</dt>
          <dd>
            {item.connected_by} · {item.connected_at ? fmtDate(new Date(item.connected_at * 1000).toISOString()) : "—"}
          </dd>
          <dt>{t("aiSub.lastTest")}</dt>
          <dd>
            {item.last_test ? (
              <>
                <Badge tone={item.last_test.ok ? "success" : "danger"}>{item.last_test.ok ? "ok" : t("aiSub.testFailed")}</Badge> {item.last_test.detail} ·{" "}
                {fmtDate(new Date(item.last_test.at * 1000).toISOString())}
              </>
            ) : (
              "—"
            )}
          </dd>
        </dl>
      ) : (
        <p>
          <Badge tone="neutral">{t("aiSub.notConnected")}</Badge>
        </p>
      )}
      {testMsg ? (
        <p role="status" className="small" data-testid="sub-test-result">
          {testMsg}
        </p>
      ) : null}
      {err ? <ProblemView error={err} hideHint /> : null}

      {!admin ? (
        <p className="small muted">{item.login?.status === "pending" ? t("aiSub.loginInProgress") : t("aiSub.adminOnly")}</p>
      ) : showLogin && login ? (
        <LoginBox kind={kind} login={login} busy={busy} onCode={submitCode} onCancel={() => void cancelLogin()} onRetry={() => void startLogin()} />
      ) : (
        <>
          {kind === "claude" && !item.connected ? (
            <div className="row">
              <div className="field">
                <label htmlFor={`sub-model-${kind}`}>{t("ai.model")}</label>
                <select id={`sub-model-${kind}`} value={model} onChange={(e) => setModel(e.target.value)}>
                  <option value="default">{t("aiSub.modelDefault")}</option>
                  {d.claude_models.map((m) => (
                    <option key={m} value={m}>
                      {m}
                    </option>
                  ))}
                </select>
              </div>
              <div className="field">
                <label htmlFor={`sub-effort-${kind}`}>Effort</label>
                <select id={`sub-effort-${kind}`} value={effort} onChange={(e) => setEffort(e.target.value)}>
                  <option value="">{t("aiSub.effortDefault")}</option>
                  {d.efforts.map((x) => (
                    <option key={x} value={x}>
                      {x}
                    </option>
                  ))}
                </select>
              </div>
            </div>
          ) : null}
          <div className="row">
            <button type="button" className={item.connected ? "btn" : "btn btn-primary"} onClick={() => void startLogin()} disabled={busy !== ""} data-testid={`sub-login-${kind}`}>
              <Icon name="plug" size={14} /> {busy === "login" ? t("aiSub.loginStarting") : t(item.connected ? "aiSub.reconnect" : (`aiSub.${kind}.login` as MessageKey))}
            </button>
            {item.connected ? (
              <>
                <button type="button" className="btn" onClick={() => void test()} disabled={busy !== ""} data-testid={`sub-test-${kind}`}>
                  <Icon name="refresh" size={14} /> {busy === "test" ? t("aiSub.testing") : t("aiSub.test")}
                </button>
                <button
                  type="button"
                  className="btn btn-danger"
                  onClick={() =>
                    void run("disconnect", async () => {
                      await api.disconnectAiSubscription(kind);
                      reload();
                    })
                  }
                  disabled={busy !== ""}
                >
                  {t("aiSub.disconnect")}
                </button>
              </>
            ) : null}
          </div>
          <details className="small">
            <summary>{t("aiSub.manual")}</summary>
            <form onSubmit={(e) => void connectManual(e)} data-testid={`sub-form-${kind}`} autoComplete="off">
              {kind === "claude" ? (
                <>
                  <p className="muted">{t("aiSub.step1")}</p>
                  <div className="codebox">claude setup-token</div>
                  <p className="muted">{t("aiSub.step2")}</p>
                  <div className="field">
                    <label htmlFor="sub-token-claude">{t("aiSub.token")}</label>
                    <input id="sub-token-claude" name="credential" type="password" autoComplete="new-password" spellCheck={false} required minLength={20} />
                  </div>
                </>
              ) : (
                <>
                  <p className="muted">{t("aiSub.manualCodex")}</p>
                  <div className="codebox">codex login</div>
                  <div className="field">
                    <label htmlFor="sub-token-openai">{t("aiSub.authJson")}</label>
                    <textarea id="sub-token-openai" name="credential" rows={4} spellCheck={false} required minLength={20} />
                  </div>
                </>
              )}
              <button type="submit" className="btn" disabled={busy !== ""}>
                <Icon name="lock" size={14} /> {busy === "manual" ? t("aiSub.connecting") : t("aiSub.connect")}
              </button>
            </form>
          </details>
        </>
      )}
    </div>
  );
}

function LoginBox({
  kind,
  login,
  busy,
  onCode,
  onCancel,
  onRetry,
}: {
  kind: SubscriptionKind;
  login: SubscriptionLogin;
  busy: string;
  onCode: (e: FormEvent<HTMLFormElement>) => void;
  onCancel: () => void;
  onRetry: () => void;
}) {
  const { t, fmtDate } = useI18n();
  const [copied, setCopied] = useState(false);

  if (login.status === "failed" || login.status === "expired") {
    return (
      <Notice tone="danger" title={t(login.status === "expired" ? "aiSub.loginExpired" : "aiSub.loginFailed")}>
        {login.detail ? <p className="small">{login.detail}</p> : null}
        <button type="button" className="btn btn-primary" onClick={onRetry} disabled={busy !== ""}>
          {t("aiSub.loginRetry")}
        </button>
      </Notice>
    );
  }

  const copy = (v: string) => {
    void navigator.clipboard?.writeText(v).then(() => setCopied(true));
  };

  return (
    <div data-testid={`sub-loginbox-${kind}`}>
      <ol className="small steps-list">
        <li>
          {t(kind === "claude" ? "aiSub.loginClaudeStep1" : "aiSub.loginCodexStep1")}{" "}
          {login.url ? (
            <a className="btn btn-primary" href={login.url} target="_blank" rel="noopener noreferrer" data-testid={`sub-login-url-${kind}`}>
              {t("aiSub.loginOpen")} ↗
            </a>
          ) : null}
        </li>
        {kind === "openai" ? (
          <li>
            {t("aiSub.loginCodexStep2")}
            <div className="row">
              <div className="codebox" style={{ fontSize: "1.25rem", letterSpacing: "0.1em" }} data-testid="sub-user-code">
                {login.user_code}
              </div>
              {login.user_code ? (
                <button type="button" className="btn" onClick={() => copy(login.user_code || "")}>
                  {copied ? t("aiSub.copied") : t("aiSub.copy")}
                </button>
              ) : null}
            </div>
          </li>
        ) : (
          <li>
            {t("aiSub.loginClaudeStep2")}
            <form onSubmit={onCode} className="row" autoComplete="off">
              <div className="field" style={{ flex: 1 }}>
                <label htmlFor="sub-login-code" className="visually-hidden">
                  {t("aiSub.loginCode")}
                </label>
                <input id="sub-login-code" name="code" type="password" autoComplete="off" spellCheck={false} required minLength={8} placeholder={t("aiSub.loginCode")} />
              </div>
              <button type="submit" className="btn btn-primary" disabled={busy !== ""} data-testid="sub-login-code-submit">
                {busy === "code" ? t("aiSub.connecting") : t("aiSub.loginSubmit")}
              </button>
            </form>
          </li>
        )}
      </ol>
      <p className="small muted" role="status">
        {t("aiSub.loginWaiting")} {t("aiSub.loginExpires", { time: fmtDate(new Date(login.expires_at * 1000).toISOString()) })}
      </p>
      <button type="button" className="btn" onClick={onCancel} disabled={busy !== ""}>
        {t("aiSub.loginCancel")}
      </button>
    </div>
  );
}
