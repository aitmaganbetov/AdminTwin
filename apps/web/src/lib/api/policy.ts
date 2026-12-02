// Политика tenant (§11.4): режим автономности и maintenance windows. Изменение — только Tenant Admin с MFA.
import type { ApiClient } from "./client";

export interface MaintenanceWindow {
  start: string; // RFC 3339
  end: string;
}

export interface TenantPolicy {
  id: string;
  tenant_id: string;
  mode: "observer" | "advisor" | "operator" | "autonomous";
  autonomous_medium_runbooks?: string[] | null;
  denied_runbooks_by_environment?: Record<string, string[]> | null;
  maintenance_windows?: MaintenanceWindow[] | null;
}

export function policyEndpoints(c: ApiClient) {
  return {
    tenantPolicy: () => c.get<TenantPolicy>("/api/v1/tenant/policy"),
    /** PUT заменяет политику целиком: передаём текущие значения и новый список окон. */
    saveTenantPolicy: (p: TenantPolicy) =>
      c
        .request<TenantPolicy>("PUT", "/api/v1/tenant/policy", {
          body: {
            mode: p.mode,
            autonomous_medium_runbooks: p.autonomous_medium_runbooks || [],
            denied_runbooks_by_environment: p.denied_runbooks_by_environment || {},
            maintenance_windows: p.maintenance_windows || [],
          },
        })
        .then((r) => r.data),
  };
}
