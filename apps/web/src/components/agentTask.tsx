"use client";

import Link from "next/link";
import { useMemo, type ReactNode } from "react";
import { Badge, ConfidenceBar, StatusBadge, TableWrap } from "@/components/ui";
import type { DeskTask } from "@/lib/api/infra";
import type { StreamEvent } from "@/lib/api/types";
import { useI18n } from "@/lib/i18n/I18nProvider";

export type NameMap = (id: string | null | undefined) => string;

function d(e: StreamEvent): Record<string, unknown> {
  return e.data && typeof e.data === "object" ? (e.data as Record<string, unknown>) : {};
}

/** Лента хода задачи из SSE реального процесса оркестратора (без вымышленных сообщений). */
export function TaskConversation({ events, task, agentName, assetName }: { events: StreamEvent[]; task?: DeskTask; agentName: NameMap; assetName: NameMap }) {
  const { t, te } = useI18n();
  const items = useMemo(() => {
    const out: { key: string; cls: string; node: ReactNode }[] = [];
    events.forEach((e, i) => {
      const x = d(e);
      const key = `${e.id ?? ""}-${i}`;
      const who = agentName(String(x.agent ?? ""));
      switch (e.event) {
        case "task.progress":
          if (x.event === "agents.selected" && Array.isArray(x.agents)) {
            out.push({ key, cls: "", node: <>{t("ws.ev.dispatched", { agents: (x.agents as string[]).map((a) => agentName(a)).join(", ") })}</> });
          } else if (x.event === "separating_check") {
            out.push({ key, cls: "", node: <>{t("ws.ev.check", { tool: String(x.tool ?? ""), who: agentName(String(x.executor ?? "")) })}</> });
          } else if (x.event === "user.message") {
            out.push({ key, cls: "msg-user", node: <>{String(x.text ?? "")}</> });
          }
          break;
        case "tool_call":
          out.push({
            key,
            cls: "msg-tool",
            node: (
              <>
                <strong>{who}</strong> → <code>{String(x.tool ?? "")}</code>
                {x.asset_id ? <> · {assetName(String(x.asset_id))}</> : null}{" "}
                <Badge tone={x.status === "ok" ? "success" : "warning"}>{String(x.status ?? "")}</Badge>
                {x.reason ? <span className="small muted"> {String(x.reason)}</span> : null}
              </>
            ),
          });
          break;
        case "fact":
          out.push({ key, cls: "", node: <><strong>{x.agent ? who : t("ws.ev.fact")}</strong>: {String(x.statement ?? "")}</> });
          break;
        case "hypothesis":
          out.push({
            key,
            cls: "",
            node: (
              <>
                <strong>{who}</strong>: {t("ws.ev.hypothesis")} <code>{String(x.cause ?? "")}</code> — {Math.round(Number(x.confidence ?? 0) * 100)}%
              </>
            ),
          });
          break;
        case "change.proposed":
          out.push({
            key,
            cls: "",
            node: (
              <>
                <strong>{who}</strong>: {t("ws.ev.proposed", { runbook: String(x.runbook_id ?? "") })}{" "}
                {x.change_id ? <Link href={`/changes/${String(x.change_id)}`}>{t("ws.ev.openChange")}</Link> : null}
              </>
            ),
          });
          break;
        case "task.failed":
        case "task.blocked":
        case "task.cancelled":
          if (!x.agent || x.task_id === task?.task_id) out.push({ key, cls: "", node: <>{te("st.task", String(x.state ?? e.event.split(".")[1]))}: {String(x.reason ?? "")}</> });
          break;
        default:
      }
    });
    return out;
  }, [events, agentName, assetName, t, te, task?.task_id]);
  const result = task?.result;
  return (
    <ol className="chat-log" aria-live="polite" aria-relevant="additions" data-testid="task-log">
      {task?.objective ? <li className="msg-user">{task.objective}</li> : null}
      {items.map((it) => (
        <li key={it.key} className={it.cls}>
          {it.node}
        </li>
      ))}
      {result && (result.conclusion || result.text) ? (
        <li className="msg-result" data-testid="task-result">
          <strong>{t("ws.result")}:</strong> <span className="pre-line">{result.conclusion || result.text}</span>
        </li>
      ) : null}
    </ol>
  );
}

/** «Совместная работа агентов»: подзадачи, проверенные объекты, находки и итог Commander. */
export function Investigation({ task, agentName, assetName, assetHref }: { task: DeskTask; agentName: NameMap; assetName: NameMap; assetHref: (id: string) => string }) {
  const { t, te } = useI18n();
  const children = (task.children || []) as DeskTask[];
  const facts = (task.facts || []) as { agent?: string; statement?: string; evidence_id?: string }[];
  const ctxAssets = [...new Set((task.checks || []).map((c) => c.asset_id).filter(Boolean) as string[])];
  const result = task.result;
  return (
    <div data-testid="investigation">
      {ctxAssets.length > 0 ? (
        <p className="small">
          {t("inv.context")}:{" "}
          {ctxAssets.map((a, i) => (
            <span key={a}>
              {i > 0 ? ", " : ""}
              <Link href={assetHref(a)}>{assetName(a)}</Link>
            </span>
          ))}
        </p>
      ) : null}
      {children.length === 0 ? (
        <p className="muted small">{t("inv.noSubtasks")}</p>
      ) : (
        <TableWrap label={t("inv.title")}>
          <table data-testid="subtasks">
            <thead>
              <tr>
                <th scope="col">{t("inv.agent")}</th>
                <th scope="col">{t("change.status")}</th>
                <th scope="col">{t("inv.checked")}</th>
                <th scope="col">{t("inv.found")}</th>
              </tr>
            </thead>
            <tbody>
              {children.map((c) => {
                const agent = c.agent_id || "";
                const checks = c.checks || [];
                const assets = [...new Set(checks.map((x) => x.asset_id).filter(Boolean) as string[])];
                const own = facts.filter((f) => f.agent === agent);
                return (
                  <tr key={c.task_id} data-agent={agent}>
                    <td>
                      <strong>{agentName(agent)}</strong>
                    </td>
                    <td>
                      <StatusBadge kind="task" value={c.status} />
                      {c.reason && c.status !== "completed" ? <div className="small muted">{c.reason}</div> : null}
                    </td>
                    <td className="small">
                      {assets.length === 0
                        ? "—"
                        : assets.map((a, i) => (
                            <span key={a}>
                              {i > 0 ? ", " : ""}
                              <Link href={assetHref(a)}>{assetName(a)}</Link>
                            </span>
                          ))}
                      {checks.length > 0 ? (
                        <div className="muted">
                          {t("inv.tools", { n: checks.length })}: {[...new Set(checks.map((x) => x.tool))].join(", ")}
                        </div>
                      ) : null}
                    </td>
                    <td className="small">
                      {own.length === 0 ? "—" : (
                        <ul>
                          {own.slice(0, 4).map((f, i) => (
                            <li key={i}>{f.statement}</li>
                          ))}
                        </ul>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </TableWrap>
      )}
      <h3 style={{ marginTop: 12 }}>{t("inv.summary")}</h3>
      {result && (result.conclusion || result.text) ? (
        <div data-testid="commander-summary">
          <p className="pre-line">{result.conclusion || result.text}</p>
          {result.intent !== "report" && result.intent !== "change" && (result.hypotheses || []).length > 0 ? (
            <TableWrap label={t("inv.hypotheses")}>
              <table>
                <thead>
                  <tr>
                    <th scope="col">{t("inv.cause")}</th>
                    <th scope="col">{t("inv.confidence")}</th>
                    <th scope="col">{t("inv.evidence")}</th>
                  </tr>
                </thead>
                <tbody>
                  {(result.hypotheses || []).map((h) => (
                    <tr key={h.cause}>
                      <td>
                        <code>{h.cause}</code>
                      </td>
                      <td style={{ minWidth: 140 }}>
                        <ConfidenceBar value={h.confidence} label={h.cause} />
                      </td>
                      <td className="small">
                        {(h.supporting || []).slice(0, 3).map((s, i) => (
                          <div key={i}>
                            {s.fact} <code>{s.evidence_id}</code>
                          </div>
                        ))}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableWrap>
          ) : null}
          {result.uncertainty_check ? (
            <p className="small">
              {t("inv.uncertainty")}: {result.uncertainty_check}
            </p>
          ) : null}
          {(result.proposed_changes || []).length > 0 ? (
            <p className="small">
              {t("inv.proposed")}:{" "}
              {(result.proposed_changes || []).map((id) => (
                <Link key={id} href={`/changes/${id}`}>
                  {id.slice(0, 8)}
                </Link>
              ))}
            </p>
          ) : null}
          {result.status ? <p className="small muted">{te("rcaStatus", result.status)}</p> : null}
        </div>
      ) : (
        <p className="muted small">{task.reason || t("inv.pending")}</p>
      )}
    </div>
  );
}
