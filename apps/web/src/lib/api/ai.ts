// «AI-провайдеры и бюджеты»: подписка Claude / ChatGPT, подключаемая Tenant Admin (§6.2 b, §6.7, §6.8).
// Учётные данные подписки уходят только в теле PUT и никогда не возвращаются API (только подсказка «…abcd»).
import type { ApiClient } from "./client";

export type SubscriptionKind = "claude" | "openai";

export interface SubscriptionTest {
  ok: boolean;
  detail: string;
  at: number;
  latency_ms: number;
}

export interface SubscriptionItem {
  kind: SubscriptionKind;
  connected: boolean;
  model?: string;
  effort?: string | null;
  connected_by?: string;
  connected_at?: number;
  credential_hint?: string;
  last_test?: SubscriptionTest | null;
  profile?: string;
  circuit?: string;
  limit?: { status?: string; resets_at?: number | null; [k: string]: unknown } | null;
  /** token — вставленные учётные данные; login — вход CLI из панели */
  method?: "token" | "login";
  login?: SubscriptionLogin | null;
}

/** Вход в подписку штатным CLI на стороне оркестратора (ссылка/код — только для Tenant Admin). */
export interface SubscriptionLogin {
  kind: SubscriptionKind;
  status: "pending" | "connected" | "failed" | "cancelled" | "expired";
  url: string | null;
  user_code: string | null;
  needs_code: boolean;
  started_by: string;
  started_at: number;
  expires_at: number;
  detail: string;
}

export interface Subscriptions {
  enabled: boolean;
  allowed: boolean;
  persistent: boolean;
  claude_models: string[];
  efforts: string[];
  items: SubscriptionItem[];
}

export interface SubscriptionConnect {
  credential: string;
  model?: string;
  effort?: string | null;
}

export function aiEndpoints(c: ApiClient) {
  const enc = encodeURIComponent;
  return {
    aiSubscriptions: () => c.get<Subscriptions>("/api/v1/ai/subscriptions"),
    connectAiSubscription: (kind: SubscriptionKind, body: SubscriptionConnect) =>
      c.request<Subscriptions>("PUT", `/api/v1/ai/subscriptions/${enc(kind)}`, { body }).then((r) => r.data),
    testAiSubscription: (kind: SubscriptionKind) =>
      c.post<SubscriptionTest & { kind: string }>(`/api/v1/ai/subscriptions/${enc(kind)}/test`, {}),
    startAiSubscriptionLogin: (kind: SubscriptionKind, body: { model?: string; effort?: string | null }) =>
      c.post<SubscriptionLogin>(`/api/v1/ai/subscriptions/${enc(kind)}/login`, body),
    aiSubscriptionLogin: (kind: SubscriptionKind) => c.get<SubscriptionLogin>(`/api/v1/ai/subscriptions/${enc(kind)}/login`),
    submitAiSubscriptionLoginCode: (kind: SubscriptionKind, code: string) =>
      c.post<SubscriptionLogin>(`/api/v1/ai/subscriptions/${enc(kind)}/login/code`, { code }),
    cancelAiSubscriptionLogin: (kind: SubscriptionKind) =>
      c.request<Subscriptions>("DELETE", `/api/v1/ai/subscriptions/${enc(kind)}/login`).then((r) => r.data),
    disconnectAiSubscription: (kind: SubscriptionKind) =>
      c.request<Subscriptions>("DELETE", `/api/v1/ai/subscriptions/${enc(kind)}`).then((r) => r.data),
  };
}
