# Матрица поддерживаемых версий (ТЗ §14, ADR-010)

Статусы:
- **проверено** — интеграционный тест на реальном экземпляре;
- **эмуляция** — тест против эмулятора протокола в репозитории (httptest / in-process SSH-сервер / UDP-агент SNMPv3);
- **заявлено** — по документации вендора, тестом не подтверждено.

Перед пилотом каждую строку «эмуляция» нужно перевести в «проверено» на стенде заказчика (§19 Compatibility).

| Интеграция (MVP) | Интерфейс | Версии | Статус | Тест |
|---|---|---|---|---|
| Linux / Ubuntu (SSH) | OpenSSH, systemd (`systemctl show`, `journalctl`), `df -P`, `/proc` | Ubuntu 20.04 / 22.04 / 24.04 LTS, systemd ≥ 245 (NRestarts ≥ 235) | эмуляция | `connectors/linux` (in-process SSH-сервер, точные строки команд, host key pinning) |
| Docker Engine API | REST, unix socket или TCP+mTLS | API v1.41 (Docker Engine ≥ 20.10) | эмуляция | `connectors/docker` (httptest + unix socket, mTLS) |
| FortiGate (read-only) | FortiOS REST API v2 (`/api/v2/cmdb`, `/api/v2/monitor`), API-токен | FortiOS 7.0 / 7.2 / 7.4 | эмуляция | `connectors/network` (фейковый FortiOS; тест запрещает методы записи) |
| PostgreSQL (read-only) | pgx, `pg_stat_activity`, `pg_stat_replication`, `SET TRANSACTION READ ONLY` | 16 | **проверено** | `connectors/db` `TestIntegrationPostgres` (PostgreSQL 16.15) |
| PostgreSQL (read-only) | то же | 13–15 | заявлено | — |
| Vault / OpenBao | HTTP API, KV v2 (чтение и запись секретов мастера подключения), dynamic `database/creds`, AppRole | Vault 1.15+, OpenBao 2.x | эмуляция | `services/execution-gateway/vault` (фейковый TLS-Vault, `TestPutSecretRoundTrip`) |
| Proxmox VE (read-only) | REST `/api2/json` (`/version`, `/nodes`, `/cluster/status`, `/cluster/resources?type=vm`, qemu-guest-agent `network-get-interfaces`), API-токен PVEAuditor | Proxmox VE 8.x | эмуляция | `connectors/hypervisor` (`pvelab`: HTTPS с собственным CA, токены с правами и без), `tests/e2e/infra_test.go` |
| Агент сбора AdminTwin | HTTPS: `/api/v1/collectors/register` (одноразовый токен), `/heartbeat` (учётка агента), метрики в формате telemetry samples | `cmd/admintwin-collector` 0.1.0 (Linux, Windows) | **проверено** на узле Windows разработчика (регистрация, heartbeat; метрики ОС — только Linux, не проверены) | `tests/e2e` `TestCollectorEnrollmentTokenIsSingleUse`, `apps/web/scripts/infra-e2e.cjs` |
| Сетевое оборудование по SNMPv3 (read-only) | SNMPv3 USM authPriv (SHA, SHA-256/384/512; AES-128/192/256, вкл. вариант Cisco), UDP/161, только GET/GETNEXT/GETBULK; SNMPv2-MIB system, IF-MIB ifTable/ifXTable, ENTITY-MIB (шасси), HUAWEI-ENTITY-EXTENT-MIB (CPU/память) | Huawei VRP V200R0xx (S-серия), прочие вендоры — по стандартным MIB | эмуляция (на реальном Huawei не проверено) | `connectors/snmp` (`snmplab`: агент SNMPv3 поверх UDP с USM authPriv и отчётами usmStats*; неверные пароли/пользователь/протоколы, таймаут, отказ SET), `tests/e2e/infra_snmp_test.go` |
| Proxmox VE — создание ВМ (runbook `proxmox.vm.create`, движок `proxmox_api`) | REST `/api2/json`: `/cluster/nextid`, `POST /nodes/{node}/qemu/{template}/clone` (full=1), задачи UPID `/nodes/{node}/tasks/{upid}/status`, `POST .../config` (cores, memory, net0, ipconfig0, ciuser, sshkeys URL-кодированные), `PUT .../resize`, `POST .../status/start`, компенсация `POST .../status/stop` + `DELETE ...?purge=1&destroy-unreferenced-disks=1`; проверки: `/nodes/{node}/status`, `/nodes/{node}/storage/{id}/status`, `/nodes/{node}/network` | Proxmox VE 8.x | эмуляция (**проверено на эмуляторе, на реальном Proxmox не проверено**) | `connectors/hypervisor/provision_test.go` (`pvelab`: клон асинхронной задачей, отказы clone/start, CSRF для входа по паролю), `connectors/proxmox_runbook_test.go` (Policy → согласование → Gateway → post_check), `tests/e2e/proxmox_runbook_test.go` |
| VMware vSphere, Hyper-V, Windows/WinRM | — | — | **нет в сборке** (мастер показывает способ недоступным) | — |

| Компонент платформы | Версии | Статус |
|---|---|---|
| PostgreSQL (хранилище ядра, RLS) | 16 | **проверено** (`tests/security`, `tests/e2e` `TestPostgresStore`, `services/incidents`) |
| NATS JetStream (шина агентов) | nats-server 2.10.22 | **проверено** (`ai/tests/test_bus_nats.py` с реальным сервером) |
| VictoriaMetrics / Loki | VM 1.106, Loki 3.3 | эмуляция (`services/telemetry`, httptest) |
| Kubernetes (манифесты) | 1.30 | схемы проверены `kubeconform -strict`; на кластере не разворачивалось |
| Go / Python / Node.js | Go 1.24, Python 3.13, Node.js 22 | **проверено** (CI) |
| Браузеры UI | Chromium (Playwright) | **проверено** (`apps/web/scripts/smoke.cjs`, `apps/web/scripts/infra-e2e.cjs`) |

## Создание ВМ в Proxmox VE (runbook `proxmox.vm.create`)

**Статус: проверено на эмуляторе, на реальном Proxmox не проверено.**

- Только Proxmox VE: полный клон существующего шаблона (`template=1`) с диском cloud-init и настройкой через cloud-init. VMware, Hyper-V и физические серверы — вне области.
- Всегда согласование человеком: `risk: medium`, `change_type_default: normal`, `modes_allowed: [operator]` (без `autonomous`), поэтому Policy Engine не одобряет его автоматически, а tenant не может внести его в `autonomous_medium_runbooks`. Preflight включает `maintenance_window_ok`.
- Перед любой записью (и в dry-run) движок проверяет: шаблон существует и это шаблон, есть диск cloud-init, имя ВМ свободно в кластере, узел в сети и у него достаточно свободной памяти (при `start=true`), в хранилище достаточно места, мост существует, диск только увеличивается. Dry-run ничего не записывает и возвращает план.
- Если после создания клона этим запуском шаг завершился ошибкой, движок удаляет именно этот клон (`purge`); принадлежность подтверждается по vmid и имени, другие ВМ не изменяются.
- Права учётной записи Proxmox (сверх PVEAuditor для discovery): `VM.Clone` (шаблон), `VM.Allocate`, `VM.Config.CPU`, `VM.Config.Memory`, `VM.Config.Network`, `VM.Config.Cloudinit`, `VM.Config.Disk`, `VM.PowerMgmt` (новая ВМ), `Datastore.AllocateSpace` и `Datastore.Audit` (хранилище), `SDN.Use` (мост, PVE 8), `Sys.Audit` (узел); для IP гостевой ОС — `VM.Monitor` (PVE 8) / `VM.GuestAgent.Audit` (PVE 9). `Sys.Modify` не требуется. Перечень составлен по документации Proxmox и на реальном кластере не проверялся.
