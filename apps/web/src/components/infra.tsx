"use client";

import { Badge, type Tone } from "@/components/ui";
import type { MessageKey } from "@/lib/i18n/core";
import { useI18n } from "@/lib/i18n/I18nProvider";

const STATE_TONE: Record<string, Tone> = {
  ok: "success",
  network_error: "danger",
  auth_failed: "danger",
  permission_denied: "warning",
  host_key_mismatch: "danger",
  tls_error: "danger",
  error: "danger",
  via_hypervisor: "info",
  not_configured: "neutral",
  unknown: "neutral",
  pending: "info",
  online: "success",
  stale: "warning",
};

/** Состояние связи объекта / подключения / агента сбора. */
export function ConnStateBadge({ state }: { state: string | undefined | null }) {
  const { te } = useI18n();
  const s = state || "unknown";
  return (
    <span data-testid="conn-state" data-state={s}>
      <Badge tone={STATE_TONE[s] ?? "neutral"}>{te("conn", s)}</Badge>
    </span>
  );
}

export function SourceBadges({ sources }: { sources: string[] | undefined }) {
  const { te } = useI18n();
  if (!sources || sources.length === 0) return <>—</>;
  return (
    <span className="row" style={{ gap: 4 }}>
      {sources.map((s) => (
        <Badge key={s} tone="outline">
          {te("method", s)}
        </Badge>
      ))}
    </span>
  );
}

export function CategoryLabel({ category, type }: { category: string; type?: string }) {
  const { te } = useI18n();
  return (
    <>
      {te("category", category)}
      {type ? (
        <>
          {" "}
          <code className="small">{type}</code>
        </>
      ) : null}
    </>
  );
}

/** Текст ошибки класса связи — подсказка администратору. */
export function errorClassKey(c: string | undefined): MessageKey {
  return `connHint.${c || "error"}` as MessageKey;
}
