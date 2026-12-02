package discovery

import (
	"encoding/json"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/aitmaganbetov/admintwin/services/inventory"
)

// Limits — лимиты нагрузки Scope Document (§8.1).
type Limits struct {
	MaxSessions int `json:"max_sessions"` // одновременных сессий сбора
	PPS         int `json:"pps"`          // начал сбора в секунду (верхняя граница темпа)
}

// Scope — Scope Document tenant: разрешённые диапазоны, методы, лимиты, ответственный, срок действия.
type Scope struct {
	ID       string   `json:"id"`
	TenantID string   `json:"tenant_id"`
	Name     string   `json:"name"`
	Ranges   []string `json:"ranges"`
	Methods  []string `json:"methods"`
	// CredentialRefs — ссылки Vault, которые разрешено использовать в заданиях этого scope (утверждаются
	// вместе с диапазонами: учётные данные нельзя направить на произвольный хост).
	CredentialRefs []string   `json:"credential_refs"`
	Limits         Limits     `json:"limits"`
	Responsible    string     `json:"responsible"`
	ValidUntil     time.Time  `json:"valid_until"`
	CreatedBy      string     `json:"created_by"`
	CreatedAt      time.Time  `json:"created_at"`
	ApprovedBy     string     `json:"approved_by,omitempty"`
	ApprovedAt     *time.Time `json:"approved_at"`
	Status         string     `json:"status"` // draft | active | expired (вычисляется)
	prefixes       []netip.Prefix
}

// Active — утверждён и в пределах срока действия.
func (s *Scope) Active(now time.Time) bool {
	return s.ApprovedAt != nil && now.Before(s.ValidUntil)
}

func (s *Scope) computeStatus(now time.Time) {
	switch {
	case s.ApprovedAt == nil:
		s.Status = "draft"
	case !now.Before(s.ValidUntil):
		s.Status = "expired"
	default:
		s.Status = "active"
	}
}

// Contains — адрес входит в один из диапазонов scope.
func (s *Scope) Contains(ip netip.Addr) bool {
	ip = ip.Unmap()
	for _, p := range s.prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// AllowsMethod — метод разрешён scope.
func (s *Scope) AllowsMethod(m string) bool { return slices.Contains(s.Methods, m) }

// TargetInput — цель задания (тело POST /jobs).
type TargetInput struct {
	Address       string `json:"address"`
	Method        string `json:"method"`
	Port          int    `json:"port,omitempty"`
	CredentialRef string `json:"credential_ref"`
	HostKey       string `json:"host_key,omitempty"`
	TLSServerName string `json:"tls_server_name,omitempty"`
	// TLSFingerprint — закреплённый SHA-256 отпечаток сертификата сервера.
	TLSFingerprint string `json:"tls_fingerprint,omitempty"`
}

// Статусы задания (C.9).
const (
	JobQueued    = "queued"
	JobRunning   = "running"
	JobCompleted = "completed"
	JobFailed    = "failed"
)

// Состояния находки.
const (
	FindingNew       = "new"
	FindingChanged   = "changed"
	FindingMissing   = "missing"
	FindingUnchanged = "unchanged"
)

// Finding — результат reconciliation одного объекта.
type Finding struct {
	Key        string   `json:"key"`    // type|name — стабильный ключ для подтверждения
	Change     string   `json:"change"` // new | changed | missing | unchanged
	AssetID    string   `json:"asset_id,omitempty"`
	Name       string   `json:"name"`
	Type       string   `json:"type"`
	Address    string   `json:"address,omitempty"`
	Method     string   `json:"method,omitempty"`
	Confidence float64  `json:"confidence"`
	Diff       []string `json:"diff,omitempty"`
	// NeedsConfirmation — confidence ниже порога: в CMDB только после подтверждения человеком.
	NeedsConfirmation bool `json:"needs_confirmation"`
	// ConnectionChange — у существующего актива изменились бы параметры подключения (адрес, порт, host key,
	// ссылка на учётные данные, TLS-имя) или актив сопоставлен только по имени, сообщённому самим хостом.
	// Такие находки применяет только Tenant Admin, не создавший задание (RequiresAdmin).
	ConnectionChange bool   `json:"connection_change,omitempty"`
	RequiresAdmin    bool   `json:"requires_admin,omitempty"`
	Applied          bool   `json:"applied"`
	ConfirmedBy      string `json:"confirmed_by,omitempty"`
	// MergedInto — объект сопоставлен с записью CMDB другого типа (ВМ из гипервизора ↔ хост по SSH):
	// дубль не создаётся, источник добавляется к существующей записи. Значение — правило сопоставления.
	MergedInto string `json:"merged_by,omitempty"`
	// HostedOn — имя гипервизора, на котором размещена ВМ (по данным источника).
	HostedOn   string            `json:"hosted_on,omitempty"`
	Attributes map[string]string `json:"attributes,omitempty"`
	// ClassificationIncomplete — environment/criticality/owner/data_class не заданы: execution заблокировано
	// до классификации человеком (§8.3). Discovery эти атрибуты никогда не выставляет.
	ClassificationIncomplete bool     `json:"classification_incomplete"`
	Warnings                 []string `json:"warnings,omitempty"`

	observed inventory.Asset
	deps     []ObservedDependency
	// mergeType — итоговый тип при сопоставлении разных типов (vm/hypervisor точнее linux_host).
	mergeType string
	// primary — основной объект цели (получает подключение из задания и состояние связи).
	primary bool
	via     string
	rawName string // имя, сообщённое источником (до объединения с существующей записью)
}

// TargetResult — итог по цели.
type TargetResult struct {
	Address string `json:"address"`
	Method  string `json:"method"`
	Status  string `json:"status"` // ok | error
	Error   string `json:"error,omitempty"`
	// ErrorClass — network_error | auth_failed | permission_denied | host_key_mismatch | tls_error | error.
	ErrorClass string  `json:"error_class,omitempty"`
	Hint       string  `json:"hint,omitempty"`
	Confidence float64 `json:"confidence"`
	Objects    int     `json:"objects"`
}

// Summary — сводка задания.
type Summary struct {
	New                 int `json:"new"`
	Changed             int `json:"changed"`
	Missing             int `json:"missing"`
	Unchanged           int `json:"unchanged"`
	PendingConfirmation int `json:"pending_confirmation"`
	Applied             int `json:"applied"`
}

// Job — discovery job (C.9).
type Job struct {
	ID       string `json:"id"`
	TenantID string `json:"tenant_id"`
	ScopeID  string `json:"scope_id"`
	// ConnectionID — подключение (services/infra), от имени которого запущено задание.
	ConnectionID string         `json:"connection_id,omitempty"`
	Status       string         `json:"status"`
	Targets      []TargetInput  `json:"targets"`
	Results      []TargetResult `json:"results"`
	Findings     []Finding      `json:"findings"`
	Summary      Summary        `json:"summary"`
	CreatedBy    string         `json:"created_by"`
	CreatedAt    time.Time      `json:"created_at"`
	StartedAt    *time.Time     `json:"started_at"`
	FinishedAt   *time.Time     `json:"finished_at"`
	EvidenceID   string         `json:"evidence_id,omitempty"`
	Digest       string         `json:"evidence_digest,omitempty"`
	Error        string         `json:"error,omitempty"`
}

func (j *Job) clone() *Job {
	cp := *j
	cp.Targets = append([]TargetInput(nil), j.Targets...)
	cp.Results = append([]TargetResult(nil), j.Results...)
	cp.Findings = append([]Finding(nil), j.Findings...)
	return &cp
}

// Repository — хранилище scope и заданий (in-memory; PostgreSQL — таблицы discovery_scopes/jobs/findings 0003).
type Repository interface {
	PutScope(s Scope) error
	GetScope(tenantID, id string) (*Scope, bool)
	ListScopes(tenantID string) []Scope
	PutJob(j *Job) error
	GetJob(tenantID, id string) (*Job, bool)
}

// MemoryRepo — in-memory Repository.
type MemoryRepo struct {
	mu     sync.RWMutex
	scopes map[string]Scope
	jobs   map[string]*Job
}

// NewMemoryRepo создаёт хранилище.
func NewMemoryRepo() *MemoryRepo {
	return &MemoryRepo{scopes: map[string]Scope{}, jobs: map[string]*Job{}}
}

// PutScope сохраняет scope.
func (m *MemoryRepo) PutScope(s Scope) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.scopes[s.ID] = s
	return nil
}

// GetScope — scope tenant.
func (m *MemoryRepo) GetScope(tenantID, id string) (*Scope, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s, ok := m.scopes[id]
	if !ok || s.TenantID != tenantID {
		return nil, false
	}
	return &s, true
}

// ListScopes — scope tenant.
func (m *MemoryRepo) ListScopes(tenantID string) []Scope {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []Scope
	for _, s := range m.scopes {
		if s.TenantID == tenantID {
			out = append(out, s)
		}
	}
	slices.SortFunc(out, func(a, b Scope) int { return a.CreatedAt.Compare(b.CreatedAt) })
	return out
}

// PutJob сохраняет задание.
func (m *MemoryRepo) PutJob(j *Job) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.jobs[j.ID] = j.clone()
	return nil
}

// GetJob — задание tenant.
func (m *MemoryRepo) GetJob(tenantID, id string) (*Job, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	j, ok := m.jobs[id]
	if !ok || j.TenantID != tenantID {
		return nil, false
	}
	return j.clone(), true
}

// MarshalJSON отдаёт пустые списки вместо null: задание, упавшее до сбора (ошибка связи или
// учётки), не имеет результатов и находок, а клиенты перебирают их без проверок на null.
func (j Job) MarshalJSON() ([]byte, error) {
	type plain Job
	p := plain(j)
	if p.Targets == nil {
		p.Targets = []TargetInput{}
	}
	if p.Results == nil {
		p.Results = []TargetResult{}
	}
	if p.Findings == nil {
		p.Findings = []Finding{}
	}
	return json.Marshal(p)
}
