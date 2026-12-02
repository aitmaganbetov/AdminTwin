"use client";

import Link from "next/link";
import { Icon } from "@/components/Icon";
import { DataState, PageHeader } from "@/components/ui";
import { useApi } from "@/lib/auth/AuthProvider";
import { useI18n } from "@/lib/i18n/I18nProvider";
import { useResource } from "@/lib/useResource";

/** Раздел «ИИ-агенты»: у каждого агента своя ссылка /agents/<id>. */
export default function AgentsPage() {
  const { t } = useI18n();
  const api = useApi();
  const agents = useResource(() => api.agents(), [api]);
  return (
    <>
      <PageHeader title={t("nav.agents")} subtitle={t("ws.subtitle")} />
      <DataState res={agents} moduleName={t("nav.agents")} isEmpty={(d) => (d.items || []).length === 0}>
        {(d) => (
          <div className="choice-grid">
            {[...(d.items || [])]
              .sort((a, b) => (a.id === "ai-commander" ? -1 : b.id === "ai-commander" ? 1 : (a.name || "").localeCompare(b.name || "")))
              .map((a) => (
                <Link key={a.id} className="choice" href={`/agents/${a.id}`} data-testid={`agent-card-${a.id}`}>
                  <strong>
                    <Icon name="cpu" /> {a.name || a.id}
                  </strong>
                  <span className="small muted">{(a as { description?: string }).description || a.id}</span>
                </Link>
              ))}
          </div>
        )}
      </DataState>
    </>
  );
}
