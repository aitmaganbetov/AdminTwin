-- Модуль «Оборудование и ВМ» (services/infra): профили доступа, подключения мастера, токены и агенты сбора
-- переживают рестарт ядра. Секреты здесь НЕ хранятся: профиль содержит только ссылку на секрет в Vault
-- (secret_ref), для токенов и агентов сбора — только хэш (secret_hash), сам токен/секрет не сохраняется.
BEGIN;
CREATE TABLE infra_state (
  kind        text NOT NULL CHECK (kind IN ('profile', 'connection', 'token', 'collector')),
  id          text NOT NULL CHECK (length(id) BETWEEN 1 AND 128),
  tenant_id   uuid NOT NULL REFERENCES tenants(id),
  doc         jsonb NOT NULL,
  secret_hash text NOT NULL DEFAULT '',
  updated_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (kind, id)
);
CREATE INDEX infra_state_tenant ON infra_state (tenant_id, kind);
ALTER TABLE infra_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE infra_state FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON infra_state USING (tenant_id = admintwin_current_tenant())
  WITH CHECK (tenant_id = admintwin_current_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON infra_state TO admintwin_app;
COMMIT;
