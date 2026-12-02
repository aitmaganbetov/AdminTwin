"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useState, type FormEvent } from "react";
import { Icon } from "@/components/Icon";
import { CategoryLabel, ConnStateBadge, SourceBadges } from "@/components/infra";
import { Badge, DataState, Notice, PageHeader, ProblemView, StatusBadge, TableWrap } from "@/components/ui";
import type { ObjectDetail } from "@/lib/api/infra";
import { isApiError, type ApiError } from "@/lib/api/problem";
import { useApi, useAuth } from "@/lib/auth/AuthProvider";
import { useI18n } from "@/lib/i18n/I18nProvider";
import { can } from "@/lib/permissions";
import { useResource } from "@/lib/useResource";

export default function ObjectPage() {
  const params = useParams<{ id: string }>();
  const id = params?.id || "";
  const { t } = useI18n();
  const api = useApi();
  const obj = useResource(() => api.infraObject(id), [api, id], { intervalMs: 15000 });
  return (
    <DataState res={obj} moduleName={t("infra.title")}>
      {(d) => <ObjectView d={d} reload={obj.reload} />}
    </DataState>
  );
}

function ObjectView({ d, reload }: { d: ObjectDetail; reload: () => void }) {
  const { t, te, fmtDate } = useI18n();
  const api = useApi();
  const { identity } = useAuth();
  const [err, setErr] = useState<ApiError | null>(null);
  const [checking, setChecking] = useState(false);
  const canConnect = can.runDiscovery(identity);
  const primary = d.agents.find((a) => a.agent_id !== "ai-commander");

  const check = async () => {
    setErr(null);
    setChecking(true);
    try {
      await api.checkObject(d.id);
      reload();
    } catch (x) {
      if (isApiError(x)) setErr(x);
      else throw x;
    } finally {
      setChecking(false);
    }
  };

  return (
    <>
      <PageHeader back={{ href: "/infrastructure", label: t("nav.infrastructure") }}
        title={d.name}
        subtitle={<CategoryLabel category={d.category} type={d.type} />}
        actions={
          <>
            {d.agents.map((a) => (
              <Link
                key={a.agent_id}
                className={`btn ${a === primary ? "btn-primary" : ""}`}
                href={a.href}
                data-testid={`open-in-${a.agent_id}`}
              >
                <Icon name="cpu" /> {t("infra.openIn", { agent: a.name })}
              </Link>
            ))}
            {canConnect && d.asset.connection ? (
              <button type="button" className="btn" onClick={() => void check()} disabled={checking} data-testid="check-object">
                <Icon name="refresh" /> {t("infra.checkNow")}
              </button>
            ) : null}
          </>
        }
      />
      {err ? <ProblemView error={err} /> : null}

      <div className="grid grid-2">
        <section className="card" aria-labelledby="obj-ov">
          <h2 id="obj-ov">{t("infra.overview")}</h2>
          <dl className="kv">
            <dt>{t("infra.col.state")}</dt>
            <dd>
              <ConnStateBadge state={d.state} />
              {d.state_detail ? <div className="small muted">{d.state_detail}</div> : null}
            </dd>
            <dt>{t("infra.col.address")}</dt>
            <dd>{d.address ? <code>{d.address}</code> : "—"}</dd>
            <dt>{t("infra.col.source")}</dt>
            <dd>
              <SourceBadges sources={d.sources} />
            </dd>
            <dt>{t("infra.lastCheck")}</dt>
            <dd>{d.last_check_at ? fmtDate(d.last_check_at) : "—"}</dd>
            <dt>{t("infra.col.lastSuccess")}</dt>
            <dd>{d.last_success_at ? fmtDate(d.last_success_at) : "—"}</dd>
            {d.hypervisor ? (
              <>
                <dt>{t("infra.col.hypervisor")}</dt>
                <dd>
                  <Link href={`/infrastructure/${d.hypervisor.id}`}>{d.hypervisor.name}</Link>
                </dd>
              </>
            ) : null}
            <dt>{t("infra.classification")}</dt>
            <dd>
              {d.classification_incomplete ? (
                <Badge tone="warning">{t("infra.unclassified")}</Badge>
              ) : (
                <span className="small">
                  {d.asset.environment} · {d.asset.criticality} · {d.asset.data_class} · {d.asset.owner}
                </span>
              )}
            </dd>
          </dl>
          {d.access.length > 0 ? (
            <>
              <h3>{t("infra.accessMethods")}</h3>
              <ul className="small">
                {d.access.map((a, i) => (
                  <li key={i}>
                    {te("method", a.method)} — <code>{a.address}{a.port ? `:${a.port}` : ""}</code>
                  </li>
                ))}
              </ul>
            </>
          ) : null}
        </section>

        {d.category === "vm" ? <VmAccess d={d} /> : <ClassificationCard d={d} reload={reload} />}
      </div>

      {d.category === "vm" ? <ClassificationCard d={d} reload={reload} /> : null}

      {d.category === "hypervisor" ? (
        <section className="card" aria-labelledby="obj-vms">
          <h2 id="obj-vms">{t("infra.vms", { n: d.vms.length })}</h2>
          {d.vms.length === 0 ? (
            <p className="muted small">—</p>
          ) : (
            <TableWrap label={t("infra.vms", { n: d.vms.length })}>
              <table>
                <thead>
                  <tr>
                    <th scope="col">{t("infra.col.name")}</th>
                    <th scope="col">{t("infra.power")}</th>
                    <th scope="col">{t("infra.guestAccess")}</th>
                    <th scope="col">{t("infra.col.address")}</th>
                  </tr>
                </thead>
                <tbody>
                  {d.vms.map((v) => (
                    <tr key={v.id}>
                      <td>
                        <Link href={`/infrastructure/${v.id}`}>{v.name}</Link>
                      </td>
                      <td>{v.power_state ? te("power", v.power_state) : "—"}</td>
                      <td>{v.guest_access ? <Badge tone="success">{t("infra.guestConfigured")}</Badge> : <Badge tone="neutral">{t("infra.guestMissing")}</Badge>}</td>
                      <td>{v.address ? <code>{v.address}</code> : "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableWrap>
          )}
        </section>
      ) : null}

      <History d={d} />
    </>
  );
}

function VmAccess({ d }: { d: ObjectDetail }) {
  const { t, te, fmtDate } = useI18n();
  const hv = d.hypervisor_access;
  const ga = d.guest_access_detail;
  const connectHref = `/infrastructure/connect?type=linux_server&method=ssh${ga?.suggested_address ? `&address=${encodeURIComponent(ga.suggested_address)}` : ""}`;
  return (
    <section className="card" aria-labelledby="obj-access">
      <h2 id="obj-access">{t("infra.vmAccess")}</h2>
      <h3>{t("infra.viaHypervisor")}</h3>
      {hv ? (
        <div data-testid="hypervisor-access">
          <p className="small">
            <Link href={`/infrastructure/${hv.hypervisor.id}`}>{hv.hypervisor.name}</Link> <ConnStateBadge state={hv.hypervisor.state} />
            {hv.access[0]?.last_success_at ? <span className="muted"> · {fmtDate(hv.access[0].last_success_at)}</span> : null}
          </p>
          <dl className="kv small">
            {Object.entries(hv.facts).map(([k, v]) => (
              <span key={k} style={{ display: "contents" }}>
                <dt>{te("fact", k)}</dt>
                <dd>{k === "power_state" ? te("power", v) : v}</dd>
              </span>
            ))}
          </dl>
          <p className="small">
            {t("infra.alreadyAvailable")}: {hv.available.map((a) => te("avail", a)).join(", ")}
          </p>
        </div>
      ) : (
        <p className="muted small">{t("infra.noHypervisor")}</p>
      )}
      <h3 style={{ marginTop: 12 }}>{t("infra.insideGuest")}</h3>
      {ga?.configured ? (
        <ul className="small" data-testid="guest-access">
          {ga.access.map((a, i) => (
            <li key={i}>
              {te("method", a.method)} — <code>{a.address}{a.port ? `:${a.port}` : ""}</code> <ConnStateBadge state={a.state} />
            </li>
          ))}
        </ul>
      ) : (
        <Notice tone="warning" title={t("infra.guestNeededTitle")}>
          <p className="small" data-testid="guest-missing">
            {t("infra.guestNeeded", { method: te("method", ga?.required || "ssh") })}
          </p>
          {ga?.suggested_address ? <p className="small">{t("infra.guestSuggested", { ip: ga.suggested_address })}</p> : null}
          <Link className="btn btn-sm" href={connectHref}>
            <Icon name="plug" size={14} /> {t("infra.connectGuest")}
          </Link>
        </Notice>
      )}
    </section>
  );
}

const ENVS = ["production", "staging", "dev", "test"];
const CRITS = ["critical", "high", "medium", "low"];
const CLASSES = ["public", "internal", "confidential", "pii", "secret"];

function ClassificationCard({ d, reload }: { d: ObjectDetail; reload: () => void }) {
  const { t } = useI18n();
  const api = useApi();
  const { identity } = useAuth();
  const [env, setEnv] = useState(d.asset.environment || "test");
  const [crit, setCrit] = useState(d.asset.criticality || "low");
  const [dc, setDc] = useState(d.asset.data_class || "internal");
  const [owner, setOwner] = useState(d.asset.owner || "");
  const [err, setErr] = useState<ApiError | null>(null);
  const [ok, setOk] = useState(false);
  if (!identity?.roles.includes("tenant_admin")) {
    return d.classification_incomplete ? (
      <section className="card">
        <Notice tone="warning" title={t("infra.unclassified")}>
          <p className="small">{t("infra.unclassifiedHint")}</p>
        </Notice>
      </section>
    ) : null;
  }
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setErr(null);
    setOk(false);
    try {
      await api.classifyObject(d.id, { environment: env, criticality: crit, data_class: dc, owner });
      setOk(true);
      reload();
    } catch (x) {
      if (isApiError(x)) setErr(x);
      else throw x;
    }
  };
  return (
    <section className="card" aria-labelledby="obj-cls">
      <h2 id="obj-cls">{t("infra.classification")}</h2>
      <p className="small muted">{t("infra.classificationHint")}</p>
      <form onSubmit={submit}>
        <div className="toolbar">
          <div className="field">
            <label htmlFor="cls-env">environment</label>
            <select id="cls-env" value={env} onChange={(e) => setEnv(e.target.value)}>
              {ENVS.map((x) => (
                <option key={x}>{x}</option>
              ))}
            </select>
          </div>
          <div className="field">
            <label htmlFor="cls-crit">criticality</label>
            <select id="cls-crit" value={crit} onChange={(e) => setCrit(e.target.value)}>
              {CRITS.map((x) => (
                <option key={x}>{x}</option>
              ))}
            </select>
          </div>
          <div className="field">
            <label htmlFor="cls-dc">data_class</label>
            <select id="cls-dc" value={dc} onChange={(e) => setDc(e.target.value)}>
              {CLASSES.map((x) => (
                <option key={x}>{x}</option>
              ))}
            </select>
          </div>
          <div className="field">
            <label htmlFor="cls-owner">owner</label>
            <input id="cls-owner" value={owner} onChange={(e) => setOwner(e.target.value)} required maxLength={128} />
          </div>
        </div>
        {err ? <ProblemView error={err} /> : null}
        {ok ? (
          <p role="status" className="small">
            {t("infra.classified")}
          </p>
        ) : null}
        <button type="submit" className="btn" disabled={!owner.trim()}>
          {t("infra.confirmObject")}
        </button>
      </form>
    </section>
  );
}

function History({ d }: { d: ObjectDetail }) {
  const { t, fmtDate } = useI18n();
  const api = useApi();
  const tasks = useResource(() => api.objectTasks(d.id), [api, d.id], { intervalMs: 5000 });
  const name = (id?: string | null) => d.agents.find((a) => a.agent_id === id)?.name || id || "—";
  return (
    <section className="card" aria-labelledby="obj-hist">
      <h2 id="obj-hist">{t("infra.history")}</h2>
      <DataState res={tasks} moduleName={t("infra.history")} isEmpty={(r) => r.items.length === 0} emptyText={t("infra.historyEmpty")}>
        {(r) => (
          <TableWrap label={t("infra.history")}>
            <table data-testid="object-history">
              <thead>
                <tr>
                  <th scope="col">{t("common.created")}</th>
                  <th scope="col">{t("agents.name")}</th>
                  <th scope="col">{t("collab.objective")}</th>
                  <th scope="col">{t("change.status")}</th>
                  <th scope="col">{t("ws.result")}</th>
                </tr>
              </thead>
              <tbody>
                {r.items.map((tk) => {
                  const agent = tk.target_agent || "ai-commander";
                  return (
                    <tr key={tk.task_id}>
                      <td className="nowrap">{fmtDate(tk.created_at)}</td>
                      <td>{name(agent)}</td>
                      <td>
                        <Link href={`/agents/${agent}?asset=${d.id}&task=${tk.task_id}`}>{tk.objective || tk.task_id}</Link>
                      </td>
                      <td>
                        <StatusBadge kind="task" value={tk.status} />
                      </td>
                      <td className="small pre-line">{tk.result?.conclusion || tk.result?.text || tk.reason || "—"}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </TableWrap>
        )}
      </DataState>
    </section>
  );
}
