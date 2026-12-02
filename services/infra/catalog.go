// Package infra — «Инфраструктура → Оборудование и ВМ»: профили доступа (секреты — только в Vault/OpenBao),
// подключения объектов (мастер: тип → способ → параметры → проверка связи → предпросмотр → подтверждение),
// реестр физических серверов, гипервизоров, ВМ и сетевых устройств, регистрация агентов сбора.
//
// Проверка связи и обнаружение идут через discovery (Scope Document обязателен, §8.1) и реальные
// коннекторы. В базе приложения хранится только ссылка на секрет; пароли, ключи и токены не попадают
// в ответы API, журналы, аудит, чат и контекст LLM (агенты получают только данные read tools).
package infra

// Field — поле профиля доступа в мастере.
type Field struct {
	Name      string `json:"name"`
	Secret    bool   `json:"secret"`
	Required  bool   `json:"required"`
	Multiline bool   `json:"multiline,omitempty"`
	// Options — допустимые значения несекретного поля-списка (мастер показывает выбор); Default — значение
	// по умолчанию, если поле не заполнено.
	Options []string `json:"options,omitempty"`
	Default string   `json:"default,omitempty"`
}

// ProfileKind — вид профиля доступа (способ аутентификации коннектора).
type ProfileKind struct {
	ID        string  `json:"id"`
	Method    string  `json:"method"`
	Fields    []Field `json:"fields"`
	Available bool    `json:"available"`
}

// ProfileKinds — поддерживаемые варианты аутентификации коннекторов проекта.
var ProfileKinds = []ProfileKind{
	{ID: "ssh_password", Method: "ssh", Available: true, Fields: []Field{{Name: "username", Required: true}, {Name: "password", Secret: true, Required: true}}},
	{ID: "ssh_key", Method: "ssh", Available: true, Fields: []Field{{Name: "username", Required: true}, {Name: "private_key", Secret: true, Required: true, Multiline: true}, {Name: "passphrase", Secret: true}}},
	{ID: "proxmox_token", Method: "proxmox_api", Available: true, Fields: []Field{{Name: "username", Required: true}, {Name: "token", Secret: true, Required: true}, {Name: "ca_cert", Multiline: true}}},
	{ID: "proxmox_password", Method: "proxmox_api", Available: true, Fields: []Field{{Name: "username", Required: true}, {Name: "password", Secret: true, Required: true}, {Name: "ca_cert", Multiline: true}}},
	{ID: "fortigate_token", Method: "fortigate_api", Available: true, Fields: []Field{{Name: "token", Secret: true, Required: true}, {Name: "ca_cert", Multiline: true}}},
	{ID: "postgres_password", Method: "postgres", Available: true, Fields: []Field{{Name: "username", Required: true}, {Name: "password", Secret: true, Required: true}, {Name: "ca_cert", Multiline: true}}},
	{ID: "docker_tls", Method: "docker_api", Available: true, Fields: []Field{{Name: "ca_cert", Required: true, Multiline: true}, {Name: "client_cert", Required: true, Multiline: true}, {Name: "client_key", Secret: true, Required: true, Multiline: true}}},
	{ID: "winrm_password", Method: "winrm", Available: false, Fields: []Field{{Name: "username", Required: true}, {Name: "password", Secret: true, Required: true}}},
	// SNMPv3 — только USM authPriv (без v1/v2c и noAuth). MD5 и DES не предлагаются: устаревшие алгоритмы.
	{ID: "snmpv3_usm", Method: "snmpv3", Available: true, Fields: []Field{
		{Name: "username", Required: true},
		{Name: "auth_protocol", Required: true, Options: SNMPAuthProtocols, Default: "SHA-256"},
		{Name: "auth_password", Secret: true, Required: true},
		{Name: "priv_protocol", Required: true, Options: SNMPPrivProtocols, Default: "AES-128"},
		{Name: "priv_password", Secret: true, Required: true},
		{Name: "context_name"},
	}},
}

// Алгоритмы SNMPv3 USM, которые поддерживает коннектор (connectors/snmp).
var (
	SNMPAuthProtocols = []string{"SHA", "SHA-256", "SHA-384", "SHA-512"}
	// AES-192/AES-256 — расширение ключа по Blumenthal (draft-blumenthal-aes-usm, Net-SNMP и большинство
	// вендоров); AES-192-C/AES-256-C — по Reeder (Cisco).
	SNMPPrivProtocols = []string{"AES-128", "AES-192", "AES-256", "AES-192-C", "AES-256-C"}
)

func profileKind(id string) (ProfileKind, bool) {
	for _, k := range ProfileKinds {
		if k.ID == id {
			return k, true
		}
	}
	return ProfileKind{}, false
}

// Method — способ подключения объекта.
type Method struct {
	ID string `json:"id"`
	// Mode — credentials (безагентно, по учётным данным) | agent (установленный агент сбора).
	Mode        string   `json:"mode"`
	Available   bool     `json:"available"`
	DefaultPort int      `json:"default_port,omitempty"`
	Kinds       []string `json:"profile_kinds,omitempty"`
	// Requirements — минимальные права учётной записи (подсказка мастера).
	Requirements string `json:"requirements"`
	// Verification — как коннектор проверен в этой сборке.
	Verification string `json:"verification"`
	Reason       string `json:"reason,omitempty"`
}

// ObjectType — тип объекта (шаг 1 мастера).
type ObjectType struct {
	ID      string   `json:"id"`
	Methods []Method `json:"methods"`
}

const (
	verEmulator = "emulator"     // проверен на эмуляторе за реальным протоколом (тесты и стенд)
	verIntegr   = "integration"  // интеграционные тесты (реальный сервис в CI)
	verNone     = "not_in_build" // коннектора нет в сборке
)

var (
	mSSH = Method{ID: "ssh", Mode: "credentials", Available: true, DefaultPort: 22, Kinds: []string{"ssh_password", "ssh_key"}, Verification: verEmulator,
		Requirements: "Read-only учётная запись: чтение /etc/os-release, /proc, systemctl, journalctl (группы adm, systemd-journal). Ключ хоста подтверждается по отпечатку."}
	mAgentLinux = Method{ID: "collector", Mode: "agent", Available: true, Verification: verEmulator,
		Requirements: "Исходящий HTTPS от узла к AdminTwin. Агент сообщает имя узла, версию, адреса и базовые метрики; команды не выполняет."}
	mAgentWindows = Method{ID: "collector", Mode: "agent", Available: true, Verification: verEmulator,
		Requirements: "Исходящий HTTPS от узла к AdminTwin. На Windows агент передаёт только сведения об узле и связь (метрики ОС — в следующих версиях)."}
	mWinRM = Method{ID: "winrm", Mode: "credentials", Available: false, DefaultPort: 5986, Kinds: []string{"winrm_password"}, Verification: verNone,
		Requirements: "WinRM (Kerberos; NTLM — только с флагом).", Reason: "Коннектор Windows/WinRM — тир P1a (ТЗ §14 п.7), в этой сборке его нет"}
	mProxmox = Method{ID: "proxmox_api", Mode: "credentials", Available: true, DefaultPort: 8006, Kinds: []string{"proxmox_token", "proxmox_password"}, Verification: verEmulator,
		Requirements: "API-токен или пользователь Proxmox VE (user@realm, без 2FA) с ролью PVEAuditor (Sys.Audit, VM.Audit) на «/». CA-сертификат узла — если сертификат самоподписанный. " +
			"Для runbook proxmox.vm.create (создание ВМ из шаблона или с ISO, всегда с согласованием) та же учётка дополнительно требует: VM.Clone (шаблон), VM.Allocate, " +
			"VM.Config.CPU/Memory/Network/Cloudinit/Disk, VM.PowerMgmt, Datastore.AllocateSpace и Datastore.Audit (хранилище), SDN.Use (мост); для ISO — также VM.Config.CDROM/Options/HWType и Datastore.Audit на хранилище с ISO; проверено только на эмуляторе."}
	mVMware = Method{ID: "vmware_api", Mode: "credentials", Available: false, Verification: verNone, Reason: "Коннектор VMware vSphere в этой сборке отсутствует"}
	mHyperV = Method{ID: "hyperv_winrm", Mode: "credentials", Available: false, Verification: verNone, Reason: "Коннектор Hyper-V (через WinRM) в этой сборке отсутствует"}
	mForti  = Method{ID: "fortigate_api", Mode: "credentials", Available: true, DefaultPort: 443, Kinds: []string{"fortigate_token"}, Verification: verEmulator,
		Requirements: "REST API-администратор FortiOS с профилем read-only, доверенный хост — адрес AdminTwin."}
	mSNMP = Method{ID: "snmpv3", Mode: "credentials", Available: true, DefaultPort: 161, Kinds: []string{"snmpv3_usm"}, Verification: verEmulator,
		Requirements: "SNMPv3 USM в режиме authPriv (SHA/SHA-2 + AES), пользователь с read-only view на ветки system, interfaces/ifMIB и entityMIB (у Huawei — также hwEntityExtentMIB); ACL агента SNMP разрешает адрес AdminTwin; доступен UDP/161. Только чтение: AdminTwin не выполняет SET."}
	mPG = Method{ID: "postgres", Mode: "credentials", Available: true, DefaultPort: 5432, Kinds: []string{"postgres_password"}, Verification: verIntegr,
		Requirements: "Роль с pg_monitor (read-only), TLS."}
	mDocker = Method{ID: "docker_api", Mode: "credentials", Available: true, DefaultPort: 2376, Kinds: []string{"docker_tls"}, Verification: verEmulator,
		Requirements: "Docker Engine API по mTLS (клиентский сертификат)."}
)

// Catalog — типы объектов и способы подключения с честной пометкой доступности в этой сборке.
var Catalog = []ObjectType{
	{ID: "linux_server", Methods: []Method{mSSH, mAgentLinux}},
	{ID: "windows_server", Methods: []Method{mWinRM, mAgentWindows}},
	{ID: "hypervisor", Methods: []Method{mProxmox, mVMware, mHyperV}},
	{ID: "network_device", Methods: []Method{mForti, mSNMP}},
	{ID: "database", Methods: []Method{mPG}},
	{ID: "docker_host", Methods: []Method{mDocker}},
}

func catalogMethod(objectType, method string) (Method, bool) {
	for _, ot := range Catalog {
		if ot.ID != objectType {
			continue
		}
		for _, m := range ot.Methods {
			if m.ID == method {
				return m, true
			}
		}
	}
	return Method{}, false
}
