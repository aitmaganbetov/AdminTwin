package infra

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"sync"
	"time"
)

// Profile — профиль доступа. Секрет хранится только в Vault/OpenBao по SecretRef; здесь — метаданные.
type Profile struct {
	ID       string `json:"id"`
	TenantID string `json:"tenant_id"`
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Method   string `json:"method"`
	// Username — несекретный идентификатор (логин, id токена) — для отображения.
	Username string `json:"username,omitempty"`
	// SecretRef — путь секрета в Vault (KV v2). Не секрет, но и не нужен UI — отдаётся для аудита.
	SecretRef string `json:"secret_ref"`
	// Execution — учётка годится и для исполнения согласованных runbook (иначе — только read-only).
	Execution bool `json:"execution"`
	HasCACert bool `json:"has_ca_cert"`
	// Params — несекретные параметры профиля (протоколы SNMPv3, имя контекста) — для отображения.
	Params    map[string]string `json:"params,omitempty"`
	CreatedBy string            `json:"created_by"`
	CreatedAt time.Time         `json:"created_at"`
}

// Connection — подключение объекта, созданное мастером.
type Connection struct {
	ID            string `json:"id"`
	TenantID      string `json:"tenant_id"`
	Name          string `json:"name"`
	ObjectType    string `json:"object_type"`
	Method        string `json:"method"`
	Address       string `json:"address"`
	Port          int    `json:"port,omitempty"`
	ProfileID     string `json:"profile_id"`
	CredentialRef string `json:"credential_ref"`
	ScopeID       string `json:"scope_id"`
	HostKey       string `json:"host_key,omitempty"`
	TLSServerName string `json:"tls_server_name,omitempty"`
	// TLSFingerprint — подтверждённый администратором SHA-256 отпечаток сертификата сервера.
	TLSFingerprint string     `json:"tls_fingerprint,omitempty"`
	Status         string     `json:"status"` // pending | ok | error
	ErrorClass     string     `json:"error_class,omitempty"`
	Error          string     `json:"error,omitempty"`
	Hint           string     `json:"hint,omitempty"`
	LastCheckAt    *time.Time `json:"last_check_at,omitempty"`
	LastSuccessAt  *time.Time `json:"last_success_at,omitempty"`
	LastJobID      string     `json:"last_job_id,omitempty"`
	AssetIDs       []string   `json:"asset_ids"`
	CreatedBy      string     `json:"created_by"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// EnrollToken — одноразовый регистрационный токен агента сбора (хранится только хеш).
type EnrollToken struct {
	ID          string     `json:"id"`
	TenantID    string     `json:"tenant_id"`
	OS          string     `json:"os"`
	Hash        string     `json:"-"`
	CreatedBy   string     `json:"created_by"`
	CreatedAt   time.Time  `json:"created_at"`
	ExpiresAt   time.Time  `json:"expires_at"`
	UsedAt      *time.Time `json:"used_at,omitempty"`
	CollectorID string     `json:"collector_id,omitempty"`
}

// Collector — зарегистрированный агент сбора.
type Collector struct {
	ID           string    `json:"id"`
	TenantID     string    `json:"tenant_id"`
	Hostname     string    `json:"hostname"`
	OS           string    `json:"os"`
	Arch         string    `json:"arch"`
	Version      string    `json:"version"`
	IPs          []string  `json:"ips"`
	AssetID      string    `json:"asset_id"`
	TokenID      string    `json:"token_id"`
	SecretHash   string    `json:"-"`
	RegisteredAt time.Time `json:"registered_at"`
	LastSeenAt   time.Time `json:"last_seen_at"`
	Status       string    `json:"status"` // online | stale (вычисляется)
}

// Repo — хранилище модуля: данные в памяти, при подключённой БД — сквозная запись в PostgreSQL
// (таблица infra_state, см. Store/PGStore). Без БД (dev, тесты) — только память.
type Repo struct {
	mu         sync.RWMutex
	profiles   map[string]Profile
	conns      map[string]Connection
	tokens     map[string]*EnrollToken // id → токен
	byHash     map[string]string       // hash → id токена
	collectors map[string]*Collector
	store      Store
}

// Виды записей хранилища (infra_state.kind).
const (
	KindProfile    = "profile"
	KindConnection = "connection"
	KindToken      = "token"
	KindCollector  = "collector"
)

// StoredItem — запись хранилища: JSON документа и (для токена/агента сбора) хэш секрета — сам секрет
// не сохраняется; у профиля в документе только ссылка на секрет в Vault.
type StoredItem struct {
	Kind, TenantID, ID string
	Doc                []byte
	SecretHash         string
}

// Store — постоянное хранилище записей модуля.
type Store interface {
	Save(it StoredItem) error
	Delete(kind, tenantID, id string) error
}

// Attach загружает сохранённые записи и включает сквозную запись. Вызывается при старте до приёма запросов.
func (r *Repo) Attach(store Store, items []StoredItem) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, it := range items {
		switch it.Kind {
		case KindProfile:
			var p Profile
			if err := json.Unmarshal(it.Doc, &p); err != nil {
				return fmt.Errorf("infra: profile %s: %w", it.ID, err)
			}
			r.profiles[p.ID] = p
		case KindConnection:
			var c Connection
			if err := json.Unmarshal(it.Doc, &c); err != nil {
				return fmt.Errorf("infra: connection %s: %w", it.ID, err)
			}
			r.conns[c.ID] = c
		case KindToken:
			var t EnrollToken
			if err := json.Unmarshal(it.Doc, &t); err != nil {
				return fmt.Errorf("infra: token %s: %w", it.ID, err)
			}
			t.Hash = it.SecretHash
			r.tokens[t.ID] = &t
			if t.Hash != "" {
				r.byHash[t.Hash] = t.ID
			}
		case KindCollector:
			var c Collector
			if err := json.Unmarshal(it.Doc, &c); err != nil {
				return fmt.Errorf("infra: collector %s: %w", it.ID, err)
			}
			c.SecretHash = it.SecretHash
			r.collectors[c.ID] = &c
		}
	}
	r.store = store
	return nil
}

// persist — сквозная запись (вызывается под r.mu). Ошибка БД не откатывает изменение в памяти:
// запись остаётся до рестарта, ошибка журналируется (без содержимого документа).
func (r *Repo) persist(kind, tenantID, id string, doc any, secretHash string) {
	if r.store == nil {
		return
	}
	b, err := json.Marshal(doc)
	if err == nil {
		err = r.store.Save(StoredItem{Kind: kind, TenantID: tenantID, ID: id, Doc: b, SecretHash: secretHash})
	}
	if err != nil {
		slog.Warn("infra: persist failed", "kind", kind, "tenant_id", tenantID, "id", id, "error", err)
	}
}

func (r *Repo) unpersist(kind, tenantID, id string) {
	if r.store == nil {
		return
	}
	if err := r.store.Delete(kind, tenantID, id); err != nil {
		slog.Warn("infra: delete failed", "kind", kind, "tenant_id", tenantID, "id", id, "error", err)
	}
}

// NewRepo создаёт хранилище.
func NewRepo() *Repo {
	return &Repo{profiles: map[string]Profile{}, conns: map[string]Connection{}, tokens: map[string]*EnrollToken{},
		byHash: map[string]string{}, collectors: map[string]*Collector{}}
}

func (r *Repo) putProfile(p Profile) {
	r.mu.Lock()
	r.profiles[p.ID] = p
	r.persist(KindProfile, p.TenantID, p.ID, p, "")
	r.mu.Unlock()
}

func (r *Repo) profile(tenantID, id string) (Profile, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.profiles[id]
	return p, ok && p.TenantID == tenantID
}

func (r *Repo) deleteProfile(id string) {
	r.mu.Lock()
	if p, ok := r.profiles[id]; ok {
		delete(r.profiles, id)
		r.unpersist(KindProfile, p.TenantID, id)
	}
	r.mu.Unlock()
}

func (r *Repo) listProfiles(tenantID string) []Profile {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := []Profile{}
	for _, p := range r.profiles {
		if p.TenantID == tenantID {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

func (r *Repo) profileByRef(tenantID, ref string) (Profile, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, p := range r.profiles {
		if p.TenantID == tenantID && p.SecretRef == ref {
			return p, true
		}
	}
	return Profile{}, false
}

func (r *Repo) putConn(c Connection) {
	r.mu.Lock()
	c.AssetIDs = append([]string{}, c.AssetIDs...)
	r.conns[c.ID] = c
	r.persist(KindConnection, c.TenantID, c.ID, c, "")
	r.mu.Unlock()
}

// mutateConn — атомарное изменение записи подключения (задание discovery завершается асинхронно).
func (r *Repo) mutateConn(tenantID, id string, fn func(c *Connection)) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.conns[id]
	if !ok || c.TenantID != tenantID {
		return false
	}
	fn(&c)
	r.conns[id] = c
	r.persist(KindConnection, c.TenantID, c.ID, c, "")
	return true
}

func (r *Repo) conn(tenantID, id string) (Connection, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	c, ok := r.conns[id]
	return c, ok && c.TenantID == tenantID
}

func (r *Repo) listConns(tenantID string) []Connection {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := []Connection{}
	for _, c := range r.conns {
		if c.TenantID == tenantID {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

func (r *Repo) connsForAsset(tenantID, assetID string) []Connection {
	out := []Connection{}
	for _, c := range r.listConns(tenantID) {
		if slices.Contains(c.AssetIDs, assetID) {
			out = append(out, c)
		}
	}
	return out
}

// useToken атомарно находит неиспользованный и неистёкший токен по хешу и помечает его использованным.
func (r *Repo) useToken(hash string, now time.Time, collectorID string) (*EnrollToken, string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	id, ok := r.byHash[hash]
	if !ok {
		return nil, "unknown"
	}
	t := r.tokens[id]
	if t.UsedAt != nil {
		return nil, "already_used"
	}
	if !now.Before(t.ExpiresAt) {
		return nil, "expired"
	}
	u := now
	t.UsedAt, t.CollectorID = &u, collectorID
	r.persist(KindToken, t.TenantID, t.ID, t, t.Hash)
	cp := *t
	return &cp, ""
}

// tokenByHash — токен по хешу (для журнала отказов).
func (r *Repo) tokenByHash(hash string) (EnrollToken, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	id, ok := r.byHash[hash]
	if !ok {
		return EnrollToken{}, false
	}
	return *r.tokens[id], true
}

func (r *Repo) putToken(t *EnrollToken) {
	r.mu.Lock()
	r.tokens[t.ID] = t
	r.byHash[t.Hash] = t.ID
	r.persist(KindToken, t.TenantID, t.ID, t, t.Hash)
	r.mu.Unlock()
}

func (r *Repo) listTokens(tenantID string) []EnrollToken {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := []EnrollToken{}
	for _, t := range r.tokens {
		if t.TenantID == tenantID {
			out = append(out, *t)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

func (r *Repo) putCollector(c *Collector) {
	r.mu.Lock()
	cp := *c
	r.collectors[c.ID] = &cp
	r.persist(KindCollector, c.TenantID, c.ID, c, c.SecretHash)
	r.mu.Unlock()
}

func (r *Repo) collector(id string) (Collector, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	c, ok := r.collectors[id]
	if !ok {
		return Collector{}, false
	}
	return *c, true
}

func (r *Repo) listCollectors(tenantID string) []Collector {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := []Collector{}
	for _, c := range r.collectors {
		if c.TenantID == tenantID {
			out = append(out, *c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RegisteredAt.Before(out[j].RegisteredAt) })
	return out
}

func (r *Repo) deleteConn(tenantID, id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if c, ok := r.conns[id]; ok && c.TenantID == tenantID {
		delete(r.conns, id)
		r.unpersist(KindConnection, tenantID, id)
	}
}
