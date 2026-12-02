"use client";

import Link from "next/link";
import { useState } from "react";
import { Icon } from "@/components/Icon";
import { CategoryLabel, ConnStateBadge, SourceBadges } from "@/components/infra";
import { Badge, DataState, Notice, PageHeader, ProblemView, TableWrap, Pagination, usePaged } from "@/components/ui";
import { isApiError, type ApiError } from "@/lib/api/problem";
import { useApi, useAuth } from "@/lib/auth/AuthProvider";
import { useI18n } from "@/lib/i18n/I18nProvider";
import { can } from "@/lib/permissions";
import { useResource } from "@/lib/useResource";

const CATEGORIES = ["", "physical_server", "hypervisor", "vm", "network_device"] as const;
const STATES = ["", "ok", "problem", "via_hypervisor", "not_configured"] as const;

export default function InfrastructurePage() {
  const { t, te, fmtDate } = useI18n();
  const api = useApi();
  const { identity } = useAuth();
  const [q, setQ] = useState("");
  const [category, setCategory] = useState<string>("");
  const [state, setState] = useState<string>("");
  const objects = useResource(() => api.infraObjects({ q, category, state }), [api, q, category, state], { intervalMs: 15000 });
  const connections = useResource(() => api.infraConnections(), [api], { intervalMs: 10000 });
  const collectors = useResource(() => api.collectors(), [api], { intervalMs: 15000 });
  const [err, setErr] = useState<ApiError | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const canConnect = can.runDiscovery(identity);
  const canDelete = can.deleteConnection(identity);
  const filteredOn = !!q.trim() || !!category || !!state;
  const resetFilters = () => {
    setQ("");
    setCategory("");
    setState("");
  };
  const pager = usePaged(objects.data?.items ?? []);

  const rediscover = async (id: string) => {
    setErr(null);
    setBusy(id);
    try {
      await api.rediscover(id);
      connections.reload();
    } catch (x) {
      if (isApiError(x)) setErr(x);
      else throw x;
    } finally {
      setBusy(null);
    }
  };

  const removeConnection = async (id: string, name: string) => {
    if (!window.confirm(t("infra.deleteConfirm", { name }))) return;
    setErr(null);
    setBusy(id);
    try {
      await api.deleteConnection(id);
      connections.reload();
      objects.reload();
    } catch (x) {
      if (isApiError(x)) setErr(x);
      else throw x;
    } finally {
      setBusy(null);
    }
  };

  return (
    <>
      <PageHeader
        title={t("infra.title")}
        subtitle={t("infra.subtitle")}
        actions={
          canConnect ? (
            <Link className="btn btn-primary" href="/infrastructure/connect" data-testid="add-connection">
              <Icon name="plus" /> {t("infra.addConnection")}
            </Link>
          ) : null
        }
      />

      <section className="card" aria-labelledby="inf-reg">
        <h2 id="inf-reg">{t("infra.registry")}</h2>
        <div className="toolbar" role="search">
          <div className="field">
            <label htmlFor="inf-q">{t("infra.search")}</label>
            <input id="inf-q" type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder={t("infra.searchPlaceholder")} />
          </div>
          <div className="field">
            <label htmlFor="inf-cat">{t("infra.filterType")}</label>
            <select id="inf-cat" value={category} onChange={(e) => setCategory(e.target.value)}>
              {CATEGORIES.map((c) => (
                <option key={c} value={c}>
                  {c ? te("category", c) : t("common.all")}
                </option>
              ))}
            </select>
          </div>
          <div className="field">
            <label htmlFor="inf-state">{t("infra.filterState")}</label>
            <select id="inf-state" value={state} onChange={(e) => setState(e.target.value)}>
              {STATES.map((s) => (
                <option key={s} value={s}>
                  {s ? te("conn", s) : t("common.all")}
                </option>
              ))}
            </select>
          </div>
          {filteredOn ? (
            <button type="button" className="btn btn-ghost" onClick={resetFilters}>
              {t("common.resetFilters")}
            </button>
          ) : null}
        </div>
        <DataState
          res={objects}
          moduleName={t("infra.title")}
          isEmpty={(d) => d.items.length === 0}
          emptyText={t("infra.empty")}
          filtered={filteredOn}
          onReset={resetFilters}
        >
          {() => (
            <>
            <TableWrap label={t("infra.registry")}>
              <table data-testid="infra-table">
                <thead>
                  <tr>
                    <th scope="col">{t("infra.col.name")}</th>
                    <th scope="col">{t("infra.col.type")}</th>
                    <th scope="col">{t("infra.col.address")}</th>
                    <th scope="col">{t("infra.col.source")}</th>
                    <th scope="col">{t("infra.col.state")}</th>
                    <th scope="col">{t("infra.col.lastSuccess")}</th>
                    <th scope="col">{t("infra.col.hypervisor")}</th>
                  </tr>
                </thead>
                <tbody>
                  {pager.slice.map((o) => (
                    <tr key={o.id} data-object={o.name}>
                      <td>
                        <Link href={`/infrastructure/${o.id}`}>{o.name}</Link>
                        {o.classification_incomplete ? (
                          <span className="small muted" title={t("infra.unclassifiedHint")}>
                            {" "}
                            · {t("infra.unclassified")}
                          </span>
                        ) : null}
                      </td>
                      <td>
                        <CategoryLabel category={o.category} type={o.type} />
                        {o.category === "hypervisor" && o.vm_count ? <span className="small muted"> · {t("infra.vmCount", { n: o.vm_count })}</span> : null}
                      </td>
                      <td>{o.address ? <code>{o.address}</code> : "—"}</td>
                      <td>
                        <SourceBadges sources={o.sources} />
                      </td>
                      <td>
                        <ConnStateBadge state={o.state} />
                        {o.category === "vm" && o.power_state ? <span className="small muted"> · {te("power", o.power_state)}</span> : null}
                      </td>
                      <td className="nowrap">{o.last_success_at ? fmtDate(o.last_success_at) : "—"}</td>
                      <td>{o.hypervisor ? <Link href={`/infrastructure/${o.hypervisor.id}`}>{o.hypervisor.name}</Link> : "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableWrap>
            <Pagination pager={pager} />
            </>
          )}
        </DataState>
      </section>

      <section className="card" aria-labelledby="inf-conn">
        <h2 id="inf-conn">{t("infra.connections")}</h2>
        {err ? <ProblemView error={err} /> : null}
        <DataState res={connections} moduleName={t("infra.connections")} isEmpty={(d) => d.items.length === 0} emptyText={t("infra.connectionsEmpty")}>
          {(d) => (
            <TableWrap label={t("infra.connections")}>
              <table>
                <thead>
                  <tr>
                    <th scope="col">{t("infra.col.name")}</th>
                    <th scope="col">{t("infra.col.method")}</th>
                    <th scope="col">{t("infra.col.address")}</th>
                    <th scope="col">{t("infra.col.state")}</th>
                    <th scope="col">{t("infra.col.lastSuccess")}</th>
                    <th scope="col">{t("infra.col.objects")}</th>
                    <th scope="col">
                      <span className="visually-hidden">{t("common.actions")}</span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {d.items.map((c) => (
                    <tr key={c.id}>
                      <td>{c.name}</td>
                      <td>{te("method", c.method)}</td>
                      <td>
                        <code>
                          {c.address}
                          {c.port ? `:${c.port}` : ""}
                        </code>
                      </td>
                      <td>
                        <ConnStateBadge state={c.status === "error" ? c.error_class : c.status} />
                        {c.status === "error" && c.error ? <div className="small muted">{c.error}</div> : null}
                      </td>
                      <td className="nowrap">{c.last_success_at ? fmtDate(c.last_success_at) : "—"}</td>
                      <td>{c.asset_ids.length}</td>
                      <td className="nowrap">
                        {canConnect ? (
                          <span className="row" style={{ gap: 6 }}>
                            <button type="button" className="btn btn-sm" disabled={busy === c.id} onClick={() => void rediscover(c.id)}>
                              <Icon name="refresh" size={14} /> {t("infra.rediscover")}
                            </button>
                            <Link className="btn btn-sm" href={`/infrastructure/connect?edit=${c.id}`}>
                              {t("infra.fix")}
                            </Link>
                            {canDelete ? (
                              <button
                                type="button"
                                className="btn btn-sm btn-danger"
                                disabled={busy === c.id}
                                onClick={() => void removeConnection(c.id, c.name || c.address)}
                                data-testid={`delete-connection-${c.id}`}
                              >
                                {t("infra.delete")}
                              </button>
                            ) : null}
                          </span>
                        ) : null}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableWrap>
          )}
        </DataState>
      </section>

      <section className="card" aria-labelledby="inf-col" id="collectors">
        <h2 id="inf-col">{t("infra.collectors")}</h2>
        <DataState res={collectors} moduleName={t("infra.collectors")}>
          {(d) => (
            <>
              {d.items.length === 0 ? (
                <p className="muted small">{t("infra.collectorsEmpty")}</p>
              ) : (
                <TableWrap label={t("infra.collectors")}>
                  <table data-testid="collectors-table">
                    <thead>
                      <tr>
                        <th scope="col">{t("infra.col.host")}</th>
                        <th scope="col">{t("infra.col.version")}</th>
                        <th scope="col">{t("infra.col.lastSeen")}</th>
                        <th scope="col">{t("infra.col.state")}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {d.items.map((c) => (
                        <tr key={c.id}>
                          <td>
                            <Link href={`/infrastructure/${c.asset_id}`}>{c.hostname}</Link> <span className="small muted">{c.os}/{c.arch}</span>
                          </td>
                          <td>
                            <code>{c.version}</code>
                          </td>
                          <td className="nowrap">{fmtDate(c.last_seen_at)}</td>
                          <td>
                            <ConnStateBadge state={c.status} />
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </TableWrap>
              )}
              {d.tokens && d.tokens.length > 0 ? (
                <details style={{ marginTop: 8 }}>
                  <summary className="small">{t("infra.tokens", { n: d.tokens.length })}</summary>
                  <ul className="small">
                    {d.tokens.map((tk) => (
                      <li key={tk.id}>
                        {tk.os} · {t("infra.tokenExpires")} {fmtDate(tk.expires_at)} ·{" "}
                        {tk.used_at ? <Badge tone="neutral">{t("infra.tokenUsed")}</Badge> : <Badge tone="info">{t("infra.tokenActive")}</Badge>}
                      </li>
                    ))}
                  </ul>
                </details>
              ) : null}
            </>
          )}
        </DataState>
        <Notice tone="info">
          <p className="small">{t("infra.collectorNote")}</p>
        </Notice>
      </section>
    </>
  );
}
