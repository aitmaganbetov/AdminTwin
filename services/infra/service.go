package infra

import (
	"context"
	"crypto/rand"
	"fmt"
	"log/slog"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aitmaganbetov/admintwin/pkg/httpapi"
	"github.com/aitmaganbetov/admintwin/pkg/identity"
	"github.com/aitmaganbetov/admintwin/pkg/problem"
	"github.com/aitmaganbetov/admintwin/services/agentdesk"
	"github.com/aitmaganbetov/admintwin/services/audit"
	"github.com/aitmaganbetov/admintwin/services/discovery"
	"github.com/aitmaganbetov/admintwin/services/inventory"
	"github.com/aitmaganbetov/admintwin/services/telemetry"
)

// SecretStore — запись секретов (vault.Broker; в dev без Vault — vault.DevStore).
type SecretStore interface {
	PutSecret(ctx context.Context, tenantID, ref string, data map[string]any) error
	DeleteSecret(ctx context.Context, tenantID, ref string) error
	Kind() string
}

// Discovery — нужные мастеру операции discovery.
type Discovery interface {
	Authorize(a identity.Actor, scopeID string, t discovery.TargetInput) (discovery.TargetInput, error)
	Preview(ctx context.Context, a identity.Actor, scopeID string, t discovery.TargetInput) (*discovery.PreviewResult, error)
	CreateJob(ctx context.Context, a identity.Actor, in discovery.JobInput) (*discovery.Job, error)
	CreateScheduledJob(ctx context.Context, tenantID, owner string, in discovery.JobInput) (*discovery.Job, error)
	Collector(method string) (discovery.Collector, bool)
	Credentials() discovery.CredentialSource
}

// HostKeyScanner — чтение ключа SSH-хоста без аутентификации.
type HostKeyScanner func(ctx context.Context, address string, port int) (key, fingerprint string, err error)

// CertScanner — чтение TLS-сертификата сервера без проверки цепочки и без учётных данных.
type CertScanner func(ctx context.Context, address string, port int, serverName string) (*discovery.TLSCertificate, error)

// tlsPinMethods — HTTPS-коннекторы, для которых мастер предлагает подтвердить сертификат по отпечатку.
var tlsPinMethods = map[string]bool{"proxmox_api": true, "fortigate_api": true}

// Service — модуль «Оборудование и ВМ».
type Service struct {
	repo    *Repo
	inv     inventory.Repository
	disc    Discovery
	secrets SecretStore
	scan    HostKeyScanner
	audit   *audit.Log
	desk    *agentdesk.Desk
	// Ingest — приём метрик агентов сбора в существующий конвейер телеметрии (telemetry.IngestSamples).
	Ingest func(ctx context.Context, tenantID string, s []telemetry.Sample) (int, []string, error)
	// OnCMDBChange — сброс кэшей резолвера (новый объект от агента сбора).
	OnCMDBChange func()
	// ScanCert — чтение сертификата сервера для подтверждения по отпечатку (nil — только CA из профиля).
	ScanCert CertScanner
	now      func() time.Time
	// rescanTried — время последней попытки планового повторного обнаружения по id подключения.
	rescanTried sync.Map
}

// New создаёт модуль. secrets может быть nil — тогда профили доступа создать нельзя (fail closed).
func New(repo *Repo, inv inventory.Repository, disc Discovery, secrets SecretStore, scan HostKeyScanner, al *audit.Log, desk *agentdesk.Desk) *Service {
	return &Service{repo: repo, inv: inv, disc: disc, secrets: secrets, scan: scan, audit: al, desk: desk, now: time.Now}
}

// SetClock подменяет часы (тесты).
func (s *Service) SetClock(f func() time.Time) { s.now = f }

// Repo — хранилище (тесты, приложение).
func (s *Service) Repo() *Repo { return s.repo }

func newID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func (s *Service) auditLog(tenantID, actor, action, typ, id string, data map[string]any) {
	if s.audit == nil {
		return
	}
	if _, err := s.audit.Append(audit.Record{TenantID: tenantID, Actor: actor, Action: action, ObjectType: typ, ObjectID: id, Data: data}); err != nil {
		slog.Error("infra: audit append failed", "error", err)
	}
}

func invalid(field, format string, args ...any) error {
	p := problem.New(problem.InvalidParams, "invalid request")
	p.Errors = []problem.FieldError{{Field: field, Reason: fmt.Sprintf(format, args...)}}
	return p
}

// connectRoles — подключение объектов и запуск discovery (§2.2: Tenant Admin, Engineer в своей области).
func requireConnect(a identity.Actor) error {
	if err := httpapi.RequireHuman(a); err != nil {
		return err
	}
	return httpapi.RequireAny(a, identity.RoleTenantAdmin, identity.RoleEngineer)
}

var nameRe = regexp.MustCompile(`^[\p{L}\p{N}][\p{L}\p{N} ._:@()-]{0,127}$`)

// ------------------------------------------------------------------ профили доступа

// ProfileInput — тело POST /profiles. Секретные поля принимаются только здесь и сразу уходят в хранилище.
type ProfileInput struct {
	Name       string `json:"name"`
	Kind       string `json:"kind"`
	Username   string `json:"username"`
	Password   string `json:"password"`
	PrivateKey string `json:"private_key"`
	Passphrase string `json:"passphrase"`
	Token      string `json:"token"`
	CACert     string `json:"ca_cert"`
	ClientCert string `json:"client_cert"`
	ClientKey  string `json:"client_key"`
	// SNMPv3 USM: пароли — секреты; протоколы и имя контекста — несекретные параметры.
	AuthPassword string `json:"auth_password"`
	PrivPassword string `json:"priv_password"`
	AuthProtocol string `json:"auth_protocol"`
	PrivProtocol string `json:"priv_protocol"`
	ContextName  string `json:"context_name"`
	// Execution — та же учётка годится для исполнения согласованных runbook (по умолчанию — только чтение).
	Execution bool `json:"execution"`
}

// String не раскрывает секреты (защита от случайного форматирования в журнал).
func (ProfileInput) String() string { return "ProfileInput{[REDACTED]}" }

// CreateProfile — секрет записывается в Vault (KV v2, tenant-scoped путь); в ответе и в хранилище
// приложения — только ссылка и несекретные метаданные.
func (s *Service) CreateProfile(ctx context.Context, a identity.Actor, in ProfileInput) (*Profile, error) {
	if err := requireConnect(a); err != nil {
		return nil, err
	}
	if s.secrets == nil {
		return nil, problem.New(problem.Conflict, "secret store (Vault/OpenBao) is not configured: access profiles cannot be created")
	}
	k, ok := profileKind(in.Kind)
	if !ok {
		return nil, invalid("kind", "unknown profile kind")
	}
	if !k.Available {
		return nil, problem.New(problem.Conflict, "connector for %s is not available in this build", k.Method)
	}
	if !nameRe.MatchString(in.Name) {
		return nil, invalid("name", "1..128 characters")
	}
	vals := map[string]string{"username": strings.TrimSpace(in.Username), "password": in.Password, "private_key": in.PrivateKey,
		"passphrase": in.Passphrase, "token": in.Token, "ca_cert": in.CACert, "client_cert": in.ClientCert, "client_key": in.ClientKey,
		"auth_password": in.AuthPassword, "priv_password": in.PrivPassword, "auth_protocol": strings.TrimSpace(in.AuthProtocol),
		"priv_protocol": strings.TrimSpace(in.PrivProtocol), "context_name": strings.TrimSpace(in.ContextName)}
	params := map[string]string{}
	for _, f := range k.Fields {
		if len(f.Options) > 0 {
			if vals[f.Name] == "" {
				vals[f.Name] = f.Default
			}
			if !slices.Contains(f.Options, vals[f.Name]) {
				return nil, invalid(f.Name, "must be one of %s", strings.Join(f.Options, ", "))
			}
		}
		if !f.Secret && f.Name != "username" && !f.Multiline && vals[f.Name] != "" {
			if len(vals[f.Name]) > 64 || strings.ContainsAny(vals[f.Name], "\r\n\t") {
				return nil, invalid(f.Name, "invalid")
			}
			params[f.Name] = vals[f.Name]
		}
		if f.Required && strings.TrimSpace(vals[f.Name]) == "" {
			return nil, invalid(f.Name, "is required")
		}
		if len(vals[f.Name]) > 16<<10 {
			return nil, invalid(f.Name, "too long")
		}
	}
	if len(vals["username"]) > 256 || strings.ContainsAny(vals["username"], "\r\n\t") {
		return nil, invalid("username", "invalid")
	}
	if k.Method == "snmpv3" {
		// RFC 3414 (§11.2): пароль USM — не короче 8 символов; агенты (Net-SNMP, Huawei VRP) короче не принимают.
		for _, n := range []string{"auth_password", "priv_password"} {
			if len(vals[n]) < 8 {
				return nil, invalid(n, "must be at least 8 characters (RFC 3414)")
			}
		}
		if len(vals["username"]) > 32 {
			return nil, invalid("username", "SNMPv3 user name is at most 32 characters")
		}
	}
	cred := map[string]any{}
	for _, f := range k.Fields {
		v := vals[f.Name]
		if v == "" {
			continue
		}
		key := f.Name
		if f.Name == "passphrase" {
			key = "password" // ssh: пароль ключа хранится как password (connectors/linux)
		}
		cred[key] = v
	}
	id := newID()
	ref := "kv/data/tenants/" + a.TenantID + "/profiles/" + id
	data := map[string]any{"readonly": cred}
	if in.Execution {
		for k, v := range cred {
			data[k] = v
		}
	}
	if err := s.secrets.PutSecret(ctx, a.TenantID, ref, data); err != nil {
		// Текст ошибки хранилища не содержит секретов (vault: классы ошибок).
		return nil, problem.New(problem.Conflict, "secret store rejected the credential: %s", err.Error())
	}
	p := Profile{ID: id, TenantID: a.TenantID, Name: strings.TrimSpace(in.Name), Kind: k.ID, Method: k.Method, Username: vals["username"],
		SecretRef: ref, Execution: in.Execution, HasCACert: in.CACert != "", CreatedBy: a.Ref(), CreatedAt: s.now().UTC()}
	if len(params) > 0 {
		p.Params = params
	}
	s.repo.putProfile(p)
	s.auditLog(a.TenantID, a.Ref(), "infra.profile_created", "access_profile", id, map[string]any{"kind": k.ID, "secret_ref": ref, "execution": in.Execution, "store": s.secrets.Kind()})
	return &p, nil
}

// ListProfiles — профили tenant (без секретов).
func (s *Service) ListProfiles(a identity.Actor) ([]Profile, error) {
	if err := requireConnect(a); err != nil {
		return nil, err
	}
	return s.repo.listProfiles(a.TenantID), nil
}

// DeleteProfile — удаление профиля и секрета (подключения со ссылкой на него перестанут работать).
func (s *Service) DeleteProfile(ctx context.Context, a identity.Actor, id string) error {
	if err := requireConnect(a); err != nil {
		return err
	}
	p, ok := s.repo.profile(a.TenantID, id)
	if !ok {
		return problem.New(problem.NotFound, "profile not found")
	}
	if p.CreatedBy != a.Ref() && !a.Has(identity.RoleTenantAdmin) {
		return problem.New(problem.Forbidden, "only the author or a Tenant Admin can delete an access profile")
	}
	if s.secrets != nil {
		if err := s.secrets.DeleteSecret(ctx, a.TenantID, p.SecretRef); err != nil {
			return problem.New(problem.Conflict, "secret store: %s", err.Error())
		}
	}
	s.repo.deleteProfile(id)
	s.auditLog(a.TenantID, a.Ref(), "infra.profile_deleted", "access_profile", id, map[string]any{"secret_ref": p.SecretRef})
	return nil
}

// CredentialAllowed — правило discovery: свой профиль инициатор может направить на цель в пределах scope.
func (s *Service) CredentialAllowed(tenantID, actorRef, ref string) bool {
	p, ok := s.repo.profileByRef(tenantID, ref)
	return ok && p.CreatedBy == actorRef
}

// ------------------------------------------------------------------ подключения

// ConnInput — параметры подключения (шаг 3 мастера).
type ConnInput struct {
	Name          string `json:"name"`
	ObjectType    string `json:"object_type"`
	Method        string `json:"method"`
	Address       string `json:"address"`
	Port          int    `json:"port"`
	ProfileID     string `json:"profile_id"`
	ScopeID       string `json:"scope_id"`
	HostKey       string `json:"host_key"`
	TLSServerName string `json:"tls_server_name"`
	// TLSFingerprint — отпечаток сертификата, которому администратор доверил подключение (вместо CA).
	TLSFingerprint string `json:"tls_fingerprint"`
}

// TestResult — проверка связи и предварительный список объектов (шаги 4–5).
type TestResult struct {
	// Status — ok | error | host_key_required | certificate_required.
	Status      string `json:"status"`
	ErrorClass  string `json:"error_class,omitempty"`
	Error       string `json:"error,omitempty"`
	Hint        string `json:"hint,omitempty"`
	HostKey     string `json:"host_key,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	// Certificate — сертификат сервера, не прошедший проверку (status=certificate_required).
	Certificate *discovery.TLSCertificate `json:"certificate,omitempty"`
	// PinMismatch — сертификат изменился с момента подтверждения.
	PinMismatch bool                  `json:"pin_mismatch,omitempty"`
	Objects     int                   `json:"objects"`
	Findings    []discovery.Finding   `json:"findings"`
	Summary     discovery.Summary     `json:"summary"`
	Target      discovery.TargetInput `json:"target"`
	DurationMS  int64                 `json:"duration_ms"`
}

// target — проверка входа и сборка цели discovery (без записи).
func (s *Service) target(a identity.Actor, in ConnInput) (discovery.TargetInput, Profile, error) {
	m, ok := catalogMethod(in.ObjectType, in.Method)
	if !ok {
		return discovery.TargetInput{}, Profile{}, invalid("method", "unknown object type or method")
	}
	if !m.Available || m.Mode != "credentials" {
		return discovery.TargetInput{}, Profile{}, problem.New(problem.Conflict, "connection method %s is not available in this build: %s", m.ID, m.Reason)
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(in.Address))
	if err != nil {
		return discovery.TargetInput{}, Profile{}, invalid("address", "must be an IP address (scope ranges are checked by IP)")
	}
	if in.Port == 0 {
		in.Port = m.DefaultPort
	}
	if in.Port < 1 || in.Port > 65535 {
		return discovery.TargetInput{}, Profile{}, invalid("port", "must be 1..65535")
	}
	p, ok := s.repo.profile(a.TenantID, in.ProfileID)
	if !ok {
		return discovery.TargetInput{}, Profile{}, invalid("profile_id", "access profile not found")
	}
	if p.Method != in.Method {
		return discovery.TargetInput{}, Profile{}, invalid("profile_id", "profile %s is for %s, not %s", p.Name, p.Method, in.Method)
	}
	t := discovery.TargetInput{Address: ip.Unmap().String(), Method: in.Method, Port: in.Port, CredentialRef: p.SecretRef,
		HostKey: strings.TrimSpace(in.HostKey), TLSServerName: strings.TrimSpace(in.TLSServerName), TLSFingerprint: strings.TrimSpace(in.TLSFingerprint)}
	t, err = s.disc.Authorize(a, in.ScopeID, t)
	return t, p, err
}

// Test — реальный запрос выбранного коннектора. Для SSH без подтверждённого ключа хоста сначала
// возвращается ключ и отпечаток (администратор сверяет и подтверждает), учётные данные не отправляются.
func (s *Service) Test(ctx context.Context, a identity.Actor, in ConnInput) (*TestResult, error) {
	if err := requireConnect(a); err != nil {
		return nil, err
	}
	t, _, err := s.target(a, in)
	if err != nil {
		return nil, err
	}
	start := s.now()
	res := &TestResult{Target: t, Findings: []discovery.Finding{}}
	if t.Method == "ssh" && t.HostKey == "" {
		if s.scan == nil {
			return nil, problem.New(problem.Conflict, "host key scanning is not available")
		}
		key, fp, err := s.scan(ctx, t.Address, t.Port)
		res.DurationMS = s.now().Sub(start).Milliseconds()
		if err != nil {
			class := discovery.Classify(err)
			res.Status, res.ErrorClass, res.Error, res.Hint = "error", class, truncate(err.Error(), 300), discovery.ClassHint(class)
			return res, nil
		}
		res.Status, res.HostKey, res.Fingerprint = "host_key_required", key, fp
		res.Hint = "Сверьте отпечаток ключа с консолью сервера (ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub) и подтвердите его."
		return res, nil
	}
	pr, err := s.disc.Preview(ctx, a, in.ScopeID, t)
	if err != nil {
		return nil, err
	}
	res.DurationMS = s.now().Sub(start).Milliseconds()
	res.Status, res.ErrorClass, res.Error, res.Hint = pr.Result.Status, pr.Result.ErrorClass, pr.Result.Error, pr.Result.Hint
	res.Objects, res.Findings, res.Summary = pr.Result.Objects, pr.Findings, pr.Summary
	if res.ErrorClass == inventory.ConnTLS && tlsPinMethods[t.Method] && s.ScanCert != nil {
		// Сертификат не подписан доверенным CA (обычно — самоподписанный Proxmox/FortiGate) или изменился:
		// показываем его администратору для сверки отпечатка. Учётные данные при чтении не передаются.
		sn := t.TLSServerName
		if sn == "" {
			sn = t.Address
		}
		if cert, err := s.ScanCert(ctx, t.Address, t.Port, sn); err == nil {
			res.Status, res.Certificate = "certificate_required", cert
			res.PinMismatch = t.TLSFingerprint != ""
			res.Hint = "Сверьте SHA-256 отпечаток с сертификатом на сервере (Proxmox: узел → System → Certificates → Fingerprint) и подтвердите его — или укажите CA-сертификат в профиле доступа."
		}
	}
	return res, nil
}

// Save — подтверждение мастера: запись подключения и запуск discovery (в CMDB попадают объекты
// с достаточным confidence; остальные ждут подтверждения в задании discovery).
func (s *Service) Save(ctx context.Context, a identity.Actor, in ConnInput) (*Connection, *discovery.Job, error) {
	if err := requireConnect(a); err != nil {
		return nil, nil, err
	}
	t, p, err := s.target(a, in)
	if err != nil {
		return nil, nil, err
	}
	if t.Method == "ssh" && t.HostKey == "" {
		return nil, nil, invalid("host_key", "confirm the SSH host key first")
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = t.Address
	}
	if !nameRe.MatchString(name) {
		return nil, nil, invalid("name", "1..128 characters")
	}
	now := s.now().UTC()
	c := Connection{ID: newID(), TenantID: a.TenantID, Name: name, ObjectType: in.ObjectType, Method: t.Method, Address: t.Address, Port: t.Port,
		ProfileID: p.ID, CredentialRef: p.SecretRef, ScopeID: in.ScopeID, HostKey: t.HostKey, TLSServerName: t.TLSServerName,
		TLSFingerprint: t.TLSFingerprint, Status: "pending", AssetIDs: []string{}, CreatedBy: a.Ref(), CreatedAt: now, UpdatedAt: now}
	s.repo.putConn(c)
	job, err := s.run(ctx, a, &c)
	if err != nil {
		return nil, nil, err
	}
	s.auditLog(a.TenantID, a.Ref(), "infra.connection_created", "infra_connection", c.ID, map[string]any{
		"object_type": c.ObjectType, "method": c.Method, "address": c.Address, "profile_id": c.ProfileID, "job_id": job.ID})
	c, _ = s.repo.conn(a.TenantID, c.ID)
	return &c, job, nil
}

func (s *Service) run(ctx context.Context, a identity.Actor, c *Connection) (*discovery.Job, error) {
	job, err := s.disc.CreateJob(ctx, a, discovery.JobInput{ScopeID: c.ScopeID, ConnectionID: c.ID, Targets: []discovery.TargetInput{{
		Address: c.Address, Method: c.Method, Port: c.Port, CredentialRef: c.CredentialRef, HostKey: c.HostKey, TLSServerName: c.TLSServerName, TLSFingerprint: c.TLSFingerprint}}})
	if err != nil {
		return nil, err
	}
	s.repo.mutateConn(c.TenantID, c.ID, func(cur *Connection) {
		if cur.LastJobID != job.ID && (cur.LastCheckAt == nil || cur.LastCheckAt.Before(job.CreatedAt)) {
			// Задание ещё не завершилось (OnJobDone не отработал): подключение ждёт результата.
			cur.LastJobID, cur.Status, cur.UpdatedAt = job.ID, "pending", s.now().UTC()
		}
	})
	return job, nil
}

// Update — исправление параметров сохранённого подключения (адрес, порт, профиль, ключ хоста, TLS).
func (s *Service) Update(a identity.Actor, id string, in ConnInput) (*Connection, error) {
	if err := requireConnect(a); err != nil {
		return nil, err
	}
	c, ok := s.repo.conn(a.TenantID, id)
	if !ok {
		return nil, problem.New(problem.NotFound, "connection not found")
	}
	in.ObjectType, in.Method = c.ObjectType, c.Method
	if in.ScopeID == "" {
		in.ScopeID = c.ScopeID
	}
	t, p, err := s.target(a, in)
	if err != nil {
		return nil, err
	}
	c.Address, c.Port, c.ProfileID, c.CredentialRef, c.ScopeID = t.Address, t.Port, p.ID, p.SecretRef, in.ScopeID
	c.HostKey, c.TLSServerName, c.TLSFingerprint, c.UpdatedAt = t.HostKey, t.TLSServerName, t.TLSFingerprint, s.now().UTC()
	if n := strings.TrimSpace(in.Name); n != "" && nameRe.MatchString(n) {
		c.Name = n
	}
	s.repo.putConn(c)
	s.auditLog(a.TenantID, a.Ref(), "infra.connection_updated", "infra_connection", c.ID, map[string]any{"address": c.Address, "port": c.Port, "profile_id": c.ProfileID})
	return &c, nil
}

// Rediscover — повторное обнаружение: обновляет существующие записи и их связи (дубли не создаются).
func (s *Service) Rediscover(ctx context.Context, a identity.Actor, id string) (*discovery.Job, error) {
	if err := requireConnect(a); err != nil {
		return nil, err
	}
	c, ok := s.repo.conn(a.TenantID, id)
	if !ok {
		return nil, problem.New(problem.NotFound, "connection not found")
	}
	return s.run(ctx, a, &c)
}

// RescanDue — плановое повторное обнаружение (только чтение) подключений tenant, последняя проверка
// которых старше every; подключения, ждущие результата задания, пропускаются. Возвращает число запусков.
// Отказ одного подключения (scope истёк, профиль удалён) не мешает остальным.
func (s *Service) RescanDue(ctx context.Context, tenantID string, every time.Duration) int {
	now := s.now().UTC()
	started := 0
	for _, c := range s.repo.listConns(tenantID) {
		if c.Status == "pending" && c.UpdatedAt.After(now.Add(-every)) {
			continue
		}
		if c.LastCheckAt != nil && now.Sub(*c.LastCheckAt) < every {
			continue
		}
		if t, ok := s.rescanTried.Load(c.ID); ok && now.Sub(t.(time.Time)) < every {
			continue
		}
		s.rescanTried.Store(c.ID, now)
		job, err := s.disc.CreateScheduledJob(ctx, tenantID, c.CreatedBy, discovery.JobInput{ScopeID: c.ScopeID, ConnectionID: c.ID, Targets: []discovery.TargetInput{{
			Address: c.Address, Method: c.Method, Port: c.Port, CredentialRef: c.CredentialRef, HostKey: c.HostKey, TLSServerName: c.TLSServerName, TLSFingerprint: c.TLSFingerprint}}})
		if err != nil {
			// Следующая попытка — через every (rescanTried), а не каждый тик.
			slog.Warn("infra: scheduled rediscovery not started", "tenant", tenantID, "connection", c.ID, "error", err)
			continue
		}
		s.repo.mutateConn(tenantID, c.ID, func(cur *Connection) {
			if cur.LastJobID != job.ID && (cur.LastCheckAt == nil || cur.LastCheckAt.Before(job.CreatedAt)) {
				cur.LastJobID, cur.Status, cur.UpdatedAt = job.ID, "pending", now
			}
		})
		started++
	}
	return started
}

// ListConnections — подключения tenant.
func (s *Service) ListConnections(a identity.Actor) ([]Connection, error) {
	if err := requireView(a); err != nil {
		return nil, err
	}
	return s.repo.listConns(a.TenantID), nil
}

// GetConnection — подключение tenant.
func (s *Service) GetConnection(a identity.Actor, id string) (*Connection, error) {
	if err := requireView(a); err != nil {
		return nil, err
	}
	c, ok := s.repo.conn(a.TenantID, id)
	if !ok {
		return nil, problem.New(problem.NotFound, "connection not found")
	}
	return &c, nil
}

// OnJobDone — итог задания discovery в записи подключения.
func (s *Service) OnJobDone(job *discovery.Job) {
	if job.ConnectionID == "" {
		return
	}
	now := s.now().UTC()
	s.repo.mutateConn(job.TenantID, job.ConnectionID, func(c *Connection) {
		c.LastCheckAt, c.LastJobID, c.UpdatedAt = &now, job.ID, now
		c.Status, c.ErrorClass, c.Error, c.Hint = "ok", "", "", ""
		for _, r := range job.Results {
			if r.Status != "ok" {
				c.Status, c.ErrorClass, c.Error, c.Hint = "error", r.ErrorClass, r.Error, r.Hint
			}
		}
		if c.Status == "ok" {
			c.LastSuccessAt = &now
		}
		seen := map[string]bool{}
		for _, id := range c.AssetIDs {
			seen[id] = true
		}
		for _, f := range job.Findings {
			if f.AssetID != "" && f.Change != discovery.FindingMissing && (f.Applied || f.Change == discovery.FindingUnchanged) && !seen[f.AssetID] {
				c.AssetIDs = append(c.AssetIDs, f.AssetID)
				seen[f.AssetID] = true
			}
		}
	})
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// DeleteConnection удаляет подключение (только Tenant Admin). Найденные через него объекты остаются в
// реестре, но теряют учётку: у актива снимается ссылка на секрет (основное подключение или
// дополнительный доступ того же метода и адреса), адрес и способ доступа сохраняются — по ним
// повторное подключение сопоставит тот же актив (не по имени, которое сообщает сам хост) и задаст
// учётку как при первом обнаружении. Профиль доступа и его секрет не удаляются — у них своё удаление.
func (s *Service) DeleteConnection(a identity.Actor, id string) error {
	if err := requireConnect(a); err != nil {
		return err
	}
	if !a.Has(identity.RoleTenantAdmin) {
		return problem.New(problem.Forbidden, "only a Tenant Admin can delete a connection")
	}
	c, ok := s.repo.conn(a.TenantID, id)
	if !ok {
		return problem.New(problem.NotFound, "connection not found")
	}
	same := func(x *inventory.Connection) bool {
		return x != nil && x.Method == c.Method && x.Address == c.Address
	}
	detached := 0
	for _, assetID := range c.AssetIDs {
		cur, ok := s.inv.Get(a.TenantID, assetID)
		if !ok {
			continue
		}
		upd := cur.Clone()
		changed := false
		if same(upd.Connection) && upd.Connection.CredentialRef != "" {
			upd.Connection.CredentialRef, changed = "", true
		}
		for i := range upd.Access {
			if same(&upd.Access[i]) && upd.Access[i].CredentialRef != "" {
				upd.Access[i].CredentialRef, changed = "", true
			}
		}
		if !changed {
			continue
		}
		if err := s.inv.Put(upd); err != nil {
			return problem.New(problem.Conflict, "asset %s: %s", assetID, err.Error())
		}
		detached++
	}
	s.repo.deleteConn(a.TenantID, id)
	s.auditLog(a.TenantID, a.Ref(), "infra.connection_deleted", "infra_connection", id, map[string]any{
		"address": c.Address, "port": c.Port, "method": c.Method, "profile_id": c.ProfileID, "assets_detached": detached})
	return nil
}
