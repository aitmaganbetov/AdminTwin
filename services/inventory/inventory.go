// Package inventory — минимальный CMDB (M04): активы с обязательными атрибутами
// классификации (§8.3), связи с confidence и blast radius (§8.4). Хранилище tenant-scoped.
package inventory

import (
	"fmt"
	"os"
	"slices"
	"sort"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

// Asset — объект инфраструктуры.
type Asset struct {
	ID           string `yaml:"id" json:"id"`
	TenantID     string `yaml:"tenant_id" json:"tenant_id"`
	Name         string `yaml:"name" json:"name"`
	Type         string `yaml:"type" json:"type"` // docker_host, linux_host, firewall, database ...
	Environment  string `yaml:"environment" json:"environment"`
	Ring         string `yaml:"ring,omitempty" json:"ring,omitempty"`
	ServiceTier  *int   `yaml:"service_tier,omitempty" json:"service_tier,omitempty"`
	Criticality  string `yaml:"criticality" json:"criticality"`
	DataClass    string `yaml:"data_class" json:"data_class"`
	LegalHold    bool   `yaml:"legal_hold" json:"legal_hold"`
	Owner        string `yaml:"owner" json:"owner"`
	Verified     bool   `yaml:"verified" json:"verified"`
	Reachability string `yaml:"reachability,omitempty" json:"reachability,omitempty"` // reachable | unreachable
	// ActiveInvestigation — открыт forensic/security case по активу (блокирует очистки).
	ActiveInvestigation bool `yaml:"active_investigation" json:"active_investigation"`
	// HealthEndpoint — опциональная проверка здоровья для post_check.
	HealthEndpoint string `yaml:"health_endpoint,omitempty" json:"health_endpoint,omitempty"`
	// Objects — дочерние объекты по видам: container, systemd_unit, log_directory.
	Objects map[string][]string `yaml:"objects,omitempty" json:"objects,omitempty"`
	// Protected — объекты, которые нельзя трогать автоматикой.
	Protected []string `yaml:"protected,omitempty" json:"protected,omitempty"`
	// Connection — как коннекторы достигают актива. Секретов не содержит: только ссылка на Vault.
	Connection *Connection `yaml:"connection,omitempty" json:"connection,omitempty"`
	// Access — дополнительные способы доступа к тому же объекту другими методами (например, у узла
	// гипервизора основной — proxmox_api, дополнительный — ssh к его ОС). Не более одного на метод.
	Access []Connection `yaml:"access,omitempty" json:"access,omitempty"`
	// Source — происхождение записи: discovery | user | import.
	Source string `yaml:"source,omitempty" json:"source,omitempty"`
	// Attributes — несекретные сведения от источника: для ВМ — vmid, узел гипервизора, состояние питания,
	// vCPU, память, гостевая ОС и IP (от гостевого агента); для узлов — версия ПО. Данные, не инструкции.
	Attributes map[string]string `yaml:"attributes,omitempty" json:"attributes,omitempty"`
	// Sources — все источники, через которые объект обнаружен (один сервер может прийти из гипервизора,
	// SSH и агента сбора одновременно); запись в CMDB при этом одна.
	Sources []SourceRef `yaml:"sources,omitempty" json:"sources,omitempty"`
	// Health — состояние связи с объектом по его основному подключению.
	Health *ConnHealth `yaml:"health,omitempty" json:"health,omitempty"`
}

// SourceRef — источник обнаружения объекта.
type SourceRef struct {
	// Method — ssh | docker_api | postgres | fortigate_api | proxmox_api | collector | user | import.
	Method string `yaml:"method" json:"method"`
	// Via — через что найден: адрес цели discovery или id агента сбора.
	Via string `yaml:"via,omitempty" json:"via,omitempty"`
	// ConnectionID — подключение (services/infra), через которое объект найден.
	ConnectionID string    `yaml:"connection_id,omitempty" json:"connection_id,omitempty"`
	SeenAt       time.Time `yaml:"seen_at" json:"seen_at"`
}

// Состояния связи (ConnHealth.State).
const (
	ConnOK            = "ok"
	ConnNetwork       = "network_error"
	ConnAuth          = "auth_failed"
	ConnPermission    = "permission_denied"
	ConnHostKey       = "host_key_mismatch"
	ConnTLS           = "tls_error"
	ConnError         = "error"
	ConnNotConfigured = "not_configured"
)

// ConnHealth — итог последней проверки связи.
type ConnHealth struct {
	State         string     `yaml:"state" json:"state"`
	Detail        string     `yaml:"detail,omitempty" json:"detail,omitempty"`
	LastCheckAt   *time.Time `yaml:"last_check_at,omitempty" json:"last_check_at,omitempty"`
	LastSuccessAt *time.Time `yaml:"last_success_at,omitempty" json:"last_success_at,omitempty"`
}

// AddSource добавляет или обновляет источник (по method+via) — повторное обнаружение не плодит записи.
func (a *Asset) AddSource(s SourceRef) {
	for i := range a.Sources {
		if a.Sources[i].Method == s.Method && a.Sources[i].Via == s.Via {
			a.Sources[i].SeenAt = s.SeenAt
			if s.ConnectionID != "" {
				a.Sources[i].ConnectionID = s.ConnectionID
			}
			return
		}
	}
	a.Sources = append(a.Sources, s)
	sort.Slice(a.Sources, func(i, j int) bool {
		if a.Sources[i].Method != a.Sources[j].Method {
			return a.Sources[i].Method < a.Sources[j].Method
		}
		return a.Sources[i].Via < a.Sources[j].Via
	})
}

// ConnectionFor — подключение заданного метода: основное или дополнительное (nil — нет такого).
func (a *Asset) ConnectionFor(method string) *Connection {
	if a.Connection != nil && a.Connection.Method == method {
		return a.Connection
	}
	for i := range a.Access {
		if a.Access[i].Method == method {
			return &a.Access[i]
		}
	}
	return nil
}

// Connections — все подключения актива (основное первым).
func (a *Asset) Connections() []Connection {
	var out []Connection
	if a.Connection != nil {
		out = append(out, *a.Connection)
	}
	return append(out, a.Access...)
}

// SetAccess добавляет или заменяет дополнительный способ доступа (по методу).
func (a *Asset) SetAccess(c Connection) {
	for i := range a.Access {
		if a.Access[i].Method == c.Method {
			a.Access[i] = c
			return
		}
	}
	a.Access = append(a.Access, c)
}

// MarkCheck фиксирует результат проверки связи.
func (a *Asset) MarkCheck(state, detail string, at time.Time) {
	h := ConnHealth{State: state, Detail: detail}
	if a.Health != nil {
		h.LastSuccessAt = a.Health.LastSuccessAt
	}
	t := at.UTC()
	h.LastCheckAt = &t
	if state == ConnOK {
		h.LastSuccessAt = &t
		h.Detail = ""
	}
	a.Health = &h
}

// Категории объектов реестра «Оборудование и ВМ».
const (
	CategoryServer     = "physical_server"
	CategoryHypervisor = "hypervisor"
	CategoryVM         = "vm"
	CategoryNetwork    = "network_device"
	CategoryOther      = "other"
)

// Category — категория актива для реестра оборудования (по типу CMDB).
func (a Asset) Category() string {
	switch a.Type {
	case "server", "physical_server", "linux_host", "windows_host", "docker_host":
		return CategoryServer
	case "hypervisor":
		return CategoryHypervisor
	case "vm", "container_vm":
		return CategoryVM
	case "firewall", "fortigate", "switch", "router", "load_balancer", "access_point", "network_device":
		return CategoryNetwork
	}
	return CategoryOther
}

// HostLike — типы, которые могут описывать одну и ту же машину с разных сторон (гипервизор видит ВМ,
// SSH — Linux-хост, агент сбора — узел). Используется сверкой discovery, чтобы не плодить дубли.
func HostLike(t string) bool {
	switch t {
	case "vm", "linux_host", "windows_host", "server", "physical_server", "docker_host", "hypervisor":
		return true
	}
	return false
}

// RelationRunsOn — ребро «ВМ работает на гипервизоре» (source = ВМ, target = гипервизор).
const RelationRunsOn = "runs_on"

// Connection — параметры доступа к активу для коннекторов и сборщиков.
type Connection struct {
	// Method — ssh | docker_api | postgres | fortigate_api | snmpv3 | winrm.
	Method  string `yaml:"method" json:"method"`
	Address string `yaml:"address" json:"address"`
	Port    int    `yaml:"port,omitempty" json:"port,omitempty"`
	// CredentialRef — путь в Vault (например, "kv/data/tenants/<tid>/assets/<id>/ssh"). Агентам не выдаётся.
	CredentialRef string `yaml:"credential_ref,omitempty" json:"credential_ref,omitempty"`
	// TLS — для docker_api/fortigate_api: проверка сертификата обязательна, если не указано иное.
	TLSServerName string `yaml:"tls_server_name,omitempty" json:"tls_server_name,omitempty"`
	TLSSkipVerify bool   `yaml:"tls_skip_verify,omitempty" json:"tls_skip_verify,omitempty"`
	// HostKey — ожидаемый SSH host key (authorized_keys формат); без него SSH-подключение отклоняется.
	HostKey string `yaml:"host_key,omitempty" json:"host_key,omitempty"`
	// TLSFingerprint — закреплённый SHA-256 отпечаток сертификата сервера, подтверждённый администратором
	// в мастере подключения: вместо проверки цепочки CA принимается только сертификат с этим отпечатком.
	TLSFingerprint string `yaml:"tls_fingerprint,omitempty" json:"tls_fingerprint,omitempty"`
}

// Repository — хранилище CMDB (in-memory Store или PostgreSQL). Все методы tenant-scoped.
type Repository interface {
	Put(a Asset) error
	Get(tenantID, id string) (*Asset, bool)
	List(tenantID string) []Asset
	SetLegalHold(tenantID, id string, hold bool) bool
	AddDependency(d Dependency) error
	Dependencies(tenantID string) []Dependency
	BlastRadius(tenantID, assetID string, maxDepth int) ([]Impacted, error)
}

var _ Repository = (*Store)(nil)

// HasObject — существует ли дочерний объект данного вида.
func (a *Asset) HasObject(kind, value string) bool {
	return slices.Contains(a.Objects[kind], value)
}

// IsProtected — объект в защищённом списке.
func (a *Asset) IsProtected(value string) bool { return slices.Contains(a.Protected, value) }

// ClassificationComplete — есть ли атрибуты, обязательные для execution (§8.3).
func (a *Asset) ClassificationComplete() []string {
	var missing []string
	if a.Environment == "" {
		missing = append(missing, "environment")
	}
	if a.Criticality == "" {
		missing = append(missing, "criticality")
	}
	if a.DataClass == "" {
		missing = append(missing, "data_class")
	}
	if a.Owner == "" {
		missing = append(missing, "owner")
	}
	return missing
}

// Dependency — ребро графа: Source зависит от Target.
type Dependency struct {
	TenantID     string    `yaml:"tenant_id" json:"tenant_id"`
	Source       string    `yaml:"source" json:"source"`
	Target       string    `yaml:"target" json:"target"`
	RelationType string    `yaml:"relation_type" json:"relation_type"`
	Confidence   float64   `yaml:"confidence" json:"confidence"`
	VerifiedBy   string    `yaml:"verified_by" json:"verified_by"` // discovery | user | agent
	DiscoveredAt time.Time `yaml:"discovered_at" json:"discovered_at"`
}

// Impacted — элемент blast radius.
type Impacted struct {
	AssetID     string  `json:"asset_id"`
	Name        string  `json:"name"`
	Depth       int     `json:"depth"`
	Confidence  float64 `json:"confidence"`
	ServiceTier *int    `json:"service_tier,omitempty"`
	Criticality string  `json:"criticality"`
}

// Store — in-memory CMDB. Все операции требуют tenant_id.
type Store struct {
	mu     sync.RWMutex
	assets map[string]*Asset // id -> asset
	deps   []Dependency
}

// NewStore создаёт пустое хранилище.
func NewStore() *Store { return &Store{assets: map[string]*Asset{}} }

// Put добавляет или заменяет актив.
func (s *Store) Put(a Asset) error {
	if a.TenantID == "" || a.ID == "" {
		return fmt.Errorf("asset requires id and tenant_id")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if cur, ok := s.assets[a.ID]; ok && cur.TenantID != a.TenantID {
		return fmt.Errorf("asset %s belongs to another tenant", a.ID)
	}
	cp := a.Clone()
	s.assets[a.ID] = &cp
	return nil
}

// Clone — копия актива без общих срезов/карт с оригиналом.
func (a Asset) Clone() Asset {
	cp := a
	if a.Attributes != nil {
		cp.Attributes = make(map[string]string, len(a.Attributes))
		for k, v := range a.Attributes {
			cp.Attributes[k] = v
		}
	}
	if a.Sources != nil {
		cp.Sources = append([]SourceRef(nil), a.Sources...)
	}
	if a.Health != nil {
		h := *a.Health
		cp.Health = &h
	}
	if a.Connection != nil {
		c := *a.Connection
		cp.Connection = &c
	}
	if a.Access != nil {
		cp.Access = append([]Connection(nil), a.Access...)
	}
	if a.Objects != nil {
		cp.Objects = make(map[string][]string, len(a.Objects))
		for k, v := range a.Objects {
			cp.Objects[k] = append([]string(nil), v...)
		}
	}
	return cp
}

// AddDependency добавляет ребро (оба конца — в том же tenant).
func (s *Store) AddDependency(d Dependency) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, id := range []string{d.Source, d.Target} {
		a, ok := s.assets[id]
		if !ok || a.TenantID != d.TenantID {
			return fmt.Errorf("dependency endpoint %s not found in tenant", id)
		}
	}
	s.deps = append(s.deps, d)
	return nil
}

// Get возвращает копию актива tenant; актив другого tenant неотличим от отсутствующего.
func (s *Store) Get(tenantID, id string) (*Asset, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, ok := s.assets[id]
	if !ok || a.TenantID != tenantID {
		return nil, false
	}
	cp := a.Clone()
	return &cp, true
}

// SetLegalHold меняет флаг legal hold.
func (s *Store) SetLegalHold(tenantID, id string, hold bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.assets[id]
	if !ok || a.TenantID != tenantID {
		return false
	}
	a.LegalHold = hold
	return true
}

// List — активы tenant, по имени.
func (s *Store) List(tenantID string) []Asset {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []Asset
	for _, a := range s.assets {
		if a.TenantID == tenantID {
			out = append(out, a.Clone())
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Dependencies — рёбра tenant.
func (s *Store) Dependencies(tenantID string) []Dependency {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []Dependency
	for _, d := range s.deps {
		if d.TenantID == tenantID {
			out = append(out, d)
		}
	}
	return out
}

// BlastRadius — транзитивно зависимые от актива объекты с весами confidence (§8.4).
// Confidence пути — произведение confidence рёбер; для узла берётся максимум по путям.
func (s *Store) BlastRadius(tenantID, assetID string, maxDepth int) ([]Impacted, error) {
	if maxDepth <= 0 || maxDepth > 5 {
		maxDepth = 5
	}
	if _, ok := s.Get(tenantID, assetID); !ok {
		return nil, fmt.Errorf("asset not found")
	}
	dependents := map[string][]Dependency{} // target -> edges pointing to it
	for _, d := range s.Dependencies(tenantID) {
		dependents[d.Target] = append(dependents[d.Target], d)
	}
	type node struct {
		id    string
		depth int
		conf  float64
	}
	best := map[string]node{}
	queue := []node{{assetID, 0, 1}}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if cur.depth >= maxDepth {
			continue
		}
		for _, e := range dependents[cur.id] {
			n := node{e.Source, cur.depth + 1, cur.conf * e.Confidence}
			if n.id == assetID {
				continue
			}
			if prev, ok := best[n.id]; ok && prev.conf >= n.conf {
				continue
			}
			best[n.id] = n
			queue = append(queue, n)
		}
	}
	out := make([]Impacted, 0, len(best))
	for id, n := range best {
		a, _ := s.Get(tenantID, id)
		out = append(out, Impacted{AssetID: id, Name: a.Name, Depth: n.depth, Confidence: round(n.conf), ServiceTier: a.ServiceTier, Criticality: a.Criticality})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Depth != out[j].Depth {
			return out[i].Depth < out[j].Depth
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func round(f float64) float64 { return float64(int(f*1000+0.5)) / 1000 }

// Fixture — формат файла демо-данных.
type Fixture struct {
	Assets       []Asset      `yaml:"assets"`
	Dependencies []Dependency `yaml:"dependencies"`
}

// LoadFixture загружает демо-инвентарь (dev/test). В production данные приходят из discovery.
func (s *Store) LoadFixture(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var f Fixture
	if err := yaml.Unmarshal(data, &f); err != nil {
		return fmt.Errorf("parse fixture: %w", err)
	}
	for _, a := range f.Assets {
		if err := s.Put(a); err != nil {
			return err
		}
	}
	for _, d := range f.Dependencies {
		if d.DiscoveredAt.IsZero() {
			d.DiscoveredAt = time.Now().UTC()
		}
		if err := s.AddDependency(d); err != nil {
			return err
		}
	}
	return nil
}
