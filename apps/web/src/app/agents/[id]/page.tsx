"use client";

import Link from "next/link";
import { useParams, usePathname, useRouter, useSearchParams } from "next/navigation";
import { Suspense, useCallback, useMemo, useState, type FormEvent } from "react";
import { Investigation, TaskConversation } from "@/components/agentTask";
import { Icon } from "@/components/Icon";
import { ConnStateBadge } from "@/components/infra";
import { Badge, DataState, Notice, PageHeader, ProblemView, StatusBadge, TableWrap } from "@/components/ui";
import { ACTIVE_TASK_STATUSES, type AgentWorkspace, type DeskTask, type WorkspaceObject } from "@/lib/api/infra";
import { isApiError, type ApiError } from "@/lib/api/problem";
import { TERMINAL_TASK_STATUSES } from "@/lib/api/types";
import { useApi } from "@/lib/auth/AuthProvider";
import { useI18n } from "@/lib/i18n/I18nProvider";
import { useEventStream } from "@/lib/stream";
import { useResource } from "@/lib/useResource";

export default function AgentPage() {
  return (
    <Suspense>
      <Agent />
    </Suspense>
  );
}

function Agent() {
  const { id } = useParams<{ id: string }>();
  const { t } = useI18n();
  const api = useApi();
  const search = useSearchParams();
  const router = useRouter();
  const pathname = usePathname();
  const asset = search.get("asset") || "";
  const task = search.get("task") || "";
  const agents = useResource(() => api.agents(), [api]);
  const ws = useResource(() => api.agentWorkspace(id, asset || undefined), [api, id, asset], { intervalMs: 20000 });
  const setQuery = useCallback(
    (next: { asset?: string; task?: string }) => {
      const p = new URLSearchParams();
      const a = next.asset !== undefined ? next.asset : asset;
      const tk = next.task !== undefined ? next.task : task;
      if (a) p.set("asset", a);
      if (tk) p.set("task", tk);
      const qs = p.toString();
      router.replace(qs ? `${pathname}?${qs}` : pathname, { scroll: false });
    },
    [asset, task, pathname, router],
  );
  const sorted = [...(agents.data?.items || [])].sort((a, b) =>
    a.id === "ai-commander" ? -1 : b.id === "ai-commander" ? 1 : (a.name || "").localeCompare(b.name || ""),
  );
  return (
    <>
      <nav className="tabbar" aria-label={t("nav.agents")}>
        {sorted.map((a) => (
          <Link key={a.id} href={`/agents/${a.id}${asset ? `?asset=${asset}` : ""}`} aria-current={a.id === id ? "page" : undefined} data-testid={`agent-tab-${a.id}`}>
            {a.name || a.id}
          </Link>
        ))}
      </nav>
      <DataState res={ws} moduleName={t("nav.agents")}>
        {(w) => <Workspace w={w} assetId={asset} taskId={task} setQuery={setQuery} reload={ws.reload} />}
      </DataState>
    </>
  );
}

function Workspace({ w, assetId, taskId, setQuery }: { w: AgentWorkspace; assetId: string; taskId: string; setQuery: (q: { asset?: string; task?: string }) => void; reload: () => void }) {
  const { t, te } = useI18n();
  const api = useApi();
  const agents = useResource(() => api.agents(), [api]);
  const isCommander = w.agent.id === "ai-commander";
  const [filter, setFilter] = useState("");
  const [onlySelected, setOnlySelected] = useState(true);
  const tasks = useResource(() => api.agentDeskTasks(w.agent.id, onlySelected && assetId ? assetId : undefined), [api, w.agent.id, assetId, onlySelected], {
    intervalMs: 4000,
  });
  const objByID = useMemo(() => new Map(w.objects.map((o) => [o.asset_id, o])), [w.objects]);
  const agentName = useCallback(
    (id: string | null | undefined) => (agents.data?.items || []).find((a) => a.id === id)?.name || id || "—",
    [agents.data],
  );
  const assetName = useCallback((id: string | null | undefined) => (id ? objByID.get(id)?.name || id.slice(0, 8) : "—"), [objByID]);
  const visible = w.objects.filter((o) => !filter || o.name.toLowerCase().includes(filter.toLowerCase()) || (o.address || "").includes(filter));
  const items = tasks.data?.items || [];
  const active = items.filter((x) => ACTIVE_TASK_STATUSES.includes(x.status));
  const done = items.filter((x) => !ACTIVE_TASK_STATUSES.includes(x.status));

  return (
    <>
      <PageHeader back={{ href: "/agents", label: t("nav.agents") }}
        title={w.agent.name}
        subtitle={w.agent.description}
        actions={
          <span className="row" style={{ gap: 6 }}>
            <Badge tone="outline">
              {t("ws.mode")}: {te("mode", w.mode)}
            </Badge>
            <Badge tone="outline">
              {t("agents.modelProfile")}: {w.agent.model_profile}
            </Badge>
          </span>
        }
      />
      {!w.access.can_task ? (
        <Notice tone="warning" title={t("ws.readOnly")}>
          <p className="small" data-testid="no-task-reason">
            {w.access.reason}
          </p>
        </Notice>
      ) : null}
      {!w.ai_enabled ? <Notice tone="warning" title={t("ws.aiDisabled")} /> : null}

      <div className="ws-grid">
        <div className="stack">
          <section className="card" aria-labelledby="ws-objs">
            <h2 id="ws-objs">{t("ws.objects", { n: w.objects.length })}</h2>
            <div className="field">
              <label htmlFor="ws-filter" className="visually-hidden">
                {t("infra.search")}
              </label>
              <input id="ws-filter" type="search" value={filter} onChange={(e) => setFilter(e.target.value)} placeholder={t("infra.searchPlaceholder")} />
            </div>
            {w.objects.length === 0 ? (
              <p className="muted small">{t("ws.noObjects")}</p>
            ) : (
              <ul className="obj-list" data-testid="ws-objects">
                {isCommander ? (
                  <li>
                    <button type="button" aria-pressed={!assetId} onClick={() => setQuery({ asset: "", task: "" })}>
                      <span>{t("ws.noObject")}</span>
                    </button>
                  </li>
                ) : null}
                {visible.map((o) => (
                  <li key={o.asset_id}>
                    <button type="button" aria-pressed={o.asset_id === assetId} onClick={() => setQuery({ asset: o.asset_id, task: "" })} data-object={o.name}>
                      <span>
                        {o.name}
                        <span className="small muted"> · {te("category", o.category)}</span>
                      </span>
                      <ConnStateBadge state={o.state} />
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </section>
          <section className="card" aria-labelledby="ws-ops">
            <h2 id="ws-ops">{t("ws.operations")}</h2>
            <h3>{t("ws.diagnostics")}</h3>
            <ul className="small">
              {w.tools
                .filter((x) => x.kind === "read")
                .map((x) => (
                  <li key={x.name}>
                    <code>{x.name}</code> — {x.description}
                    {x.requires ? <span className="muted"> ({t("ws.requires", { m: te("method", x.requires) })})</span> : null}
                  </li>
                ))}
            </ul>
            <h3>{t("ws.changes")}</h3>
            {w.runbooks.length === 0 ? (
              <p className="small muted">{t("ws.noRunbooks")}</p>
            ) : (
              <ul className="small">
                {w.runbooks.map((r) => (
                  <li key={r.id}>
                    <code>{r.id}</code> — {r.title} <Badge tone={r.risk === "low" ? "success" : "warning"}>{r.risk}</Badge>
                    <div className="muted">
                      {te("approval", r.approval)}; {t("ws.verifiedBy")}: {r.post_checks.join(", ") || "—"}
                    </div>
                  </li>
                ))}
              </ul>
            )}
            <p className="small muted">{t("ws.chainNote")}</p>
          </section>
        </div>

        <div className="stack">
          {w.selected ? <SelectedObject o={w.selected} agentName={w.agent.name} /> : null}
          <ChatBox w={w} assetId={assetId} onCreated={(tid) => { tasks.reload(); setQuery({ task: tid }); }} />
          {taskId ? <TaskPanel taskId={taskId} agentName={agentName} assetName={assetName} /> : null}
          <section className="card" aria-labelledby="ws-tasks">
            <div className="card-title">
              <h2 id="ws-tasks">{t("ws.tasks")}</h2>
              {assetId ? (
                <label className="check small">
                  <input type="checkbox" checked={onlySelected} onChange={(e) => setOnlySelected(e.target.checked)} />
                  {t("ws.onlySelected")}
                </label>
              ) : null}
            </div>
            <h3>{t("ws.active", { n: active.length })}</h3>
            <TaskTable items={active} assetName={assetName} onOpen={(tid) => setQuery({ task: tid })} />
            <h3 style={{ marginTop: 12 }}>{t("ws.history", { n: done.length })}</h3>
            <TaskTable items={done} assetName={assetName} onOpen={(tid) => setQuery({ task: tid })} />
          </section>
        </div>
      </div>
    </>
  );
}

function SelectedObject({ o, agentName }: { o: WorkspaceObject; agentName: string }) {
  const { t, te, fmtDate } = useI18n();
  return (
    <section className="card" aria-labelledby="ws-sel" data-testid="ws-selected">
      <div className="card-title">
        <h2 id="ws-sel">
          <Link href={`/infrastructure/${o.asset_id}`} data-testid="back-to-object">
            {o.name}
          </Link>
        </h2>
        <ConnStateBadge state={o.state} />
      </div>
      <p className="small">
        {te("category", o.category)} <code>{o.type}</code>
        {o.address ? (
          <>
            {" "}
            · <code>{o.address}</code>
          </>
        ) : null}
        {o.last_success_at ? <> · {t("infra.col.lastSuccess")}: {fmtDate(o.last_success_at)}</> : null}
      </p>
      <p className="small">
        <strong>{t("ws.allowedHere", { agent: agentName })}:</strong> {o.operations.length ? o.operations.map((x) => <code key={x}>{x} </code>) : "—"}
      </p>
      {o.runbooks.length ? (
        <p className="small">
          <strong>{t("ws.runbooksHere")}:</strong> {o.runbooks.join(", ")}
        </p>
      ) : null}
      {o.unavailable.length ? (
        <details>
          <summary className="small">{t("ws.unavailable", { n: o.unavailable.length })}</summary>
          <ul className="small" data-testid="ws-unavailable">
            {o.unavailable.map((u) => (
              <li key={u.name}>
                <code>{u.name}</code> — {u.reason}
              </li>
            ))}
          </ul>
        </details>
      ) : null}
      {o.execution_blocked && o.execution_blocked.length ? (
        <p className="small muted">{t("ws.execBlocked", { fields: o.execution_blocked.join(", ") })}</p>
      ) : null}
    </section>
  );
}

function ChatBox({ w, assetId, onCreated }: { w: AgentWorkspace; assetId: string; onCreated: (taskId: string) => void }) {
  const { t } = useI18n();
  const api = useApi();
  const [text, setText] = useState("");
  const [err, setErr] = useState<ApiError | null>(null);
  const [busy, setBusy] = useState(false);
  const isCommander = w.agent.id === "ai-commander";
  const needObject = !isCommander && !assetId;
  const disabled = !w.access.can_task || !w.ai_enabled || needObject;
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!text.trim()) return;
    setErr(null);
    setBusy(true);
    try {
      const r = await api.createDeskTask(w.agent.id, { objective: text.trim(), ...(assetId ? { asset_id: assetId } : {}) });
      setText("");
      onCreated(r.task_id);
    } catch (x) {
      if (isApiError(x)) setErr(x);
      else throw x;
    } finally {
      setBusy(false);
    }
  };
  return (
    <section className="card" aria-labelledby="ws-chat">
      <h2 id="ws-chat">{t("ws.chat")}</h2>
      <form onSubmit={submit}>
        <div className="field">
          <label htmlFor="ws-text">
            {assetId ? t("ws.taskFor", { name: w.selected?.name || assetId }) : isCommander ? t("ws.taskGeneral") : t("ws.pickObject")}
          </label>
          <textarea
            id="ws-text"
            value={text}
            onChange={(e) => setText(e.target.value)}
            maxLength={4000}
            placeholder={isCommander ? t("ws.placeholderCommander") : t("ws.placeholder")}
            disabled={disabled}
            data-testid="ws-text"
          />
          <span className="hint">{t("ws.secretsHint")}</span>
        </div>
        {err ? <ProblemView error={err} /> : null}
        <button type="submit" className="btn btn-primary" disabled={disabled || busy || !text.trim()} data-testid="ws-send">
          <Icon name="agents" /> {t("ws.send")}
        </button>
      </form>
    </section>
  );
}

function TaskPanel({ taskId, agentName, assetName }: { taskId: string; agentName: (id: string | null | undefined) => string; assetName: (id: string | null | undefined) => string }) {
  const { t } = useI18n();
  const api = useApi();
  const task = useResource(() => api.agentTask(taskId) as Promise<DeskTask>, [api, taskId], {
    intervalMs: 2000,
    poll: (d) => !d || !TERMINAL_TASK_STATUSES.includes(d.status as never),
  });
  const stream = useEventStream(api.agentTaskEventsUrl(taskId));
  const tk = task.data;
  return (
    <section className="card" aria-labelledby="ws-task" data-testid="ws-task">
      <div className="card-title">
        <h2 id="ws-task">{t("ws.progress")}</h2>
        {tk ? <StatusBadge kind="task" value={tk.status} /> : null}
      </div>
      {task.error ? <ProblemView error={task.error} /> : null}
      <TaskConversation events={stream.events} task={tk} agentName={agentName} assetName={assetName} />
      {tk && tk.scope?.asset_ids?.length ? (
        <p className="small" style={{ marginTop: 8 }}>
          {t("ws.taskObject")}:{" "}
          {tk.scope.asset_ids.map((a) => (
            <Link key={a} href={`/infrastructure/${a}`} data-testid="task-object-link">
              {assetName(a)}
            </Link>
          ))}{" "}
          · <Link href={`/collaboration?task=${taskId}`}>{t("ws.openCollab")}</Link>
        </p>
      ) : (
        <p className="small" style={{ marginTop: 8 }}>
          <Link href={`/collaboration?task=${taskId}`}>{t("ws.openCollab")}</Link>
        </p>
      )}
      {tk && TERMINAL_TASK_STATUSES.includes(tk.status as never) ? (
        <details open style={{ marginTop: 8 }}>
          <summary>{t("inv.title")}</summary>
          <Investigation task={tk} agentName={agentName} assetName={assetName} assetHref={(a) => `/infrastructure/${a}`} />
        </details>
      ) : null}
    </section>
  );
}

function TaskTable({ items, assetName, onOpen }: { items: DeskTask[]; assetName: (id: string | null | undefined) => string; onOpen: (id: string) => void }) {
  const { t, fmtDate } = useI18n();
  if (items.length === 0) return <p className="muted small">—</p>;
  return (
    <TableWrap label={t("ws.tasks")}>
      <table>
        <thead>
          <tr>
            <th scope="col">{t("common.created")}</th>
            <th scope="col">{t("collab.objective")}</th>
            <th scope="col">{t("ws.taskObject")}</th>
            <th scope="col">{t("change.status")}</th>
            <th scope="col">{t("ws.result")}</th>
          </tr>
        </thead>
        <tbody>
          {items.map((x) => (
            <tr key={x.task_id}>
              <td className="nowrap">{fmtDate(x.created_at)}</td>
              <td>
                <button type="button" className="btn btn-ghost btn-sm" onClick={() => onOpen(x.task_id || "")}>
                  {x.objective || x.task_id}
                </button>
              </td>
              <td>
                {(x.scope?.asset_ids || []).map((a) => (
                  <Link key={a} href={`/infrastructure/${a}`}>
                    {assetName(a)}
                  </Link>
                ))}
              </td>
              <td>
                <StatusBadge kind="task" value={x.status} />
              </td>
              <td className="small pre-line">{x.result?.conclusion || x.result?.text || x.reason || "—"}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </TableWrap>
  );
}
