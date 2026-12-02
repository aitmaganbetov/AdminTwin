"use client";

// «Окна обслуживания» (§11.4): изменения среднего риска (установка Docker, обновления пакетов, развёртывание
// проекта, очистка журналов) проходят preflight maintenance_window_ok только внутри окна tenant.
import { useState, type FormEvent } from "react";
import { Badge, DataState, Notice, ProblemView } from "@/components/ui";
import type { MaintenanceWindow, TenantPolicy } from "@/lib/api/policy";
import { isApiError, type ApiError } from "@/lib/api/problem";
import { useApi, useAuth } from "@/lib/auth/AuthProvider";
import { useI18n } from "@/lib/i18n/I18nProvider";
import { can } from "@/lib/permissions";
import { useResource } from "@/lib/useResource";

const HOUR = 3600_000;
const MAX_WINDOW = 7 * 24 * HOUR;

export function MaintenanceWindowsCard() {
  const { t, fmtDate } = useI18n();
  const api = useApi();
  const { identity } = useAuth();
  const allowed = can.manageTenantPolicy(identity);
  // момент загрузки фиксируется вне рендера: по нему помечается открытое сейчас окно
  const res = useResource(async () => ({ policy: await api.tenantPolicy(), at: Date.now() }), [api]);
  const [start, setStart] = useState("");
  const [end, setEnd] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<ApiError | null>(null);
  const [formErr, setFormErr] = useState("");

  const save = async (p: TenantPolicy, windows: MaintenanceWindow[]) => {
    setBusy(true);
    setErr(null);
    try {
      await api.saveTenantPolicy({ ...p, maintenance_windows: windows });
      res.reload();
      return true;
    } catch (e) {
      setErr(isApiError(e) ? e : null);
      return false;
    } finally {
      setBusy(false);
    }
  };

  const add = async (p: TenantPolicy, from: Date, to: Date) => {
    if (Number.isNaN(from.getTime()) || Number.isNaN(to.getTime()) || to <= from || to.getTime() - from.getTime() > MAX_WINDOW) {
      setFormErr(t("mw.invalid"));
      return;
    }
    setFormErr("");
    const windows = [...(p.maintenance_windows || []), { start: from.toISOString(), end: to.toISOString() }];
    if (await save(p, windows)) {
      setStart("");
      setEnd("");
    }
  };

  const onSubmit = (p: TenantPolicy) => (e: FormEvent) => {
    e.preventDefault();
    void add(p, new Date(start), new Date(end));
  };

  const quick = (p: TenantPolicy, hours: number) => {
    const now = new Date();
    void add(p, now, new Date(now.getTime() + hours * HOUR));
  };

  const tonight = (p: TenantPolicy) => {
    const from = new Date();
    from.setHours(22, 0, 0, 0);
    if (from.getTime() < Date.now()) from.setDate(from.getDate() + 1);
    void add(p, from, new Date(from.getTime() + 8 * HOUR));
  };

  return (
    <section className="card" aria-labelledby="set-mw" data-testid="maintenance-windows">
      <h2 id="set-mw">{t("mw.title")}</h2>
      <p className="small">{t("mw.text")}</p>
      <DataState res={res}>
        {({ policy: p, at }) => {
          const windows = p.maintenance_windows || [];
          const open = windows.some((w) => Date.parse(w.start) <= at && at < Date.parse(w.end));
          return (
            <>
              <p>
                {t("mw.now")}:{" "}
                <Badge tone={open ? "success" : "neutral"}>{open ? t("mw.open") : t("mw.closed")}</Badge>
              </p>
              {windows.length === 0 ? (
                <p className="small" data-testid="mw-empty">
                  {t("mw.none")}
                </p>
              ) : (
                <ul data-testid="mw-list" style={{ listStyle: "none", padding: 0 }}>
                  {windows.map((w, i) => {
                    const active = Date.parse(w.start) <= at && at < Date.parse(w.end);
                    const past = Date.parse(w.end) <= at;
                    return (
                      <li key={w.start + w.end + i} style={{ display: "flex", gap: 12, alignItems: "center", marginBottom: 6 }}>
                        <span>
                          {fmtDate(w.start)} — {fmtDate(w.end)}
                        </span>
                        {active ? <Badge tone="success">{t("mw.active")}</Badge> : past ? <Badge tone="neutral">{t("mw.past")}</Badge> : null}
                        {allowed ? (
                          <button
                            type="button"
                            className="btn btn-ghost btn-sm"
                            disabled={busy}
                            onClick={() => void save(p, windows.filter((_, j) => j !== i))}
                          >
                            {t("mw.remove")}
                          </button>
                        ) : null}
                      </li>
                    );
                  })}
                </ul>
              )}
              {err ? <ProblemView error={err} hideHint /> : null}
              {allowed ? (
                <form onSubmit={onSubmit(p)} className="stack" style={{ gap: 8 }}>
                  <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                    <button type="button" className="btn" disabled={busy} onClick={() => quick(p, 2)} data-testid="mw-quick-2h">
                      {t("mw.quick2h")}
                    </button>
                    <button type="button" className="btn" disabled={busy} onClick={() => tonight(p)}>
                      {t("mw.tonight")}
                    </button>
                  </div>
                  <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "flex-end" }}>
                    <div className="field">
                      <label htmlFor="mw-start">{t("mw.start")}</label>
                      <input id="mw-start" type="datetime-local" value={start} onChange={(e) => setStart(e.target.value)} required />
                    </div>
                    <div className="field">
                      <label htmlFor="mw-end">{t("mw.end")}</label>
                      <input id="mw-end" type="datetime-local" value={end} onChange={(e) => setEnd(e.target.value)} required />
                    </div>
                    <button type="submit" className="btn btn-primary" disabled={busy}>
                      {t("mw.add")}
                    </button>
                  </div>
                  {formErr ? (
                    <p role="alert" className="small">
                      {formErr}
                    </p>
                  ) : null}
                </form>
              ) : (
                <Notice tone="info" title={t("mw.readonly")}>
                  <p className="small">{t("mw.readonlyText")}</p>
                </Notice>
              )}
            </>
          );
        }}
      </DataState>
    </section>
  );
}
