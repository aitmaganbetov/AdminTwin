package infra

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/aitmaganbetov/admintwin/pkg/httpapi"
	"github.com/aitmaganbetov/admintwin/pkg/identity"
	"github.com/aitmaganbetov/admintwin/pkg/problem"
	"github.com/aitmaganbetov/admintwin/services/inventory"
	"github.com/aitmaganbetov/admintwin/services/telemetry"
)

// Агент сбора (агентная модель §8.2): узел регистрируется одноразовым токеном с ограниченным сроком,
// получает собственную учётку (секрет хранится только как SHA-256), шлёт heartbeat и метрики своего узла
// по исходящему HTTPS. Команды агент не выполняет. Пакеты ОС (deb/rpm/msi), подпись бинарника, mTLS и
// автообновление из §8.2 в этой сборке не реализованы — UI показывает это явно.

const (
	tokenPrefix      = "atw_enr_"
	secretPrefix     = "atw_col_"
	defaultTokenTTL  = time.Hour
	maxTokenTTL      = 24 * time.Hour
	heartbeatEvery   = 30 * time.Second
	staleAfter       = 3 * heartbeatEvery
	maxSamplesPerReq = 200
	// CollectorVersion — версия агента в репозитории (cmd/admintwin-collector).
	CollectorVersion = "0.1.0"
)

var (
	hostRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$`)
	verRe  = regexp.MustCompile(`^[0-9A-Za-z.+-]{1,32}$`)
	osRe   = regexp.MustCompile(`^(linux|windows)$`)
	archRe = regexp.MustCompile(`^[a-z0-9_]{1,16}$`)
	// Метрики, которые агент может передавать (имена — как у безагентного сборщика SSH).
	collectorMetrics = []string{"node_cpu_usage_percent", "node_memory_used_percent", "node_disk_used_percent", "node_load1"}
)

func hashSecret(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func randomSecret(prefix string) string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return prefix + base64.RawURLEncoding.EncodeToString(b)
}

// EnrollInput — тело POST /collectors/enrollment-tokens.
type EnrollInput struct {
	OS         string `json:"os"`
	TTLMinutes int    `json:"ttl_minutes"`
}

// Install — инструкция установки для выбранной ОС.
type Install struct {
	OS string `json:"os"`
	// PackageAvailable — выпускается ли пакет ОС; false — сборка из исходников репозитория.
	PackageAvailable bool     `json:"package_available"`
	Steps            []string `json:"steps"`
	Version          string   `json:"version"`
}

// EnrollResult — токен (показывается один раз) и инструкция.
type EnrollResult struct {
	Token     string      `json:"token"`
	TokenInfo EnrollToken `json:"token_info"`
	Install   Install     `json:"install"`
}

// installSteps — команды, соответствующие реальному артефакту проекта (cmd/admintwin-collector).
// {{SERVER_URL}} подставляет UI (адрес, по которому узел достигает AdminTwin).
func installSteps(os, token string) Install {
	in := Install{OS: os, Version: CollectorVersion}
	if os == "windows" {
		in.Steps = []string{
			"git clone https://github.com/aitmaganbetov/AdminTwin.git; cd AdminTwin",
			"go build -o admintwin-collector.exe ./cmd/admintwin-collector",
			`.\admintwin-collector.exe enroll --server {{SERVER_URL}} --token ` + token,
			`.\admintwin-collector.exe run`,
		}
		return in
	}
	in.Steps = []string{
		"git clone https://github.com/aitmaganbetov/AdminTwin.git && cd AdminTwin",
		"go build -o admintwin-collector ./cmd/admintwin-collector",
		"./admintwin-collector enroll --server {{SERVER_URL}} --token " + token,
		"./admintwin-collector run",
	}
	return in
}

// CreateEnrollment — Tenant Admin выпускает одноразовый токен (по умолчанию 60 минут, не более 24 часов).
func (s *Service) CreateEnrollment(a identity.Actor, in EnrollInput) (*EnrollResult, error) {
	if err := httpapi.RequireHuman(a); err != nil {
		return nil, err
	}
	if err := httpapi.RequireAny(a, identity.RoleTenantAdmin); err != nil {
		return nil, err
	}
	if !osRe.MatchString(in.OS) {
		return nil, invalid("os", "linux or windows")
	}
	ttl := time.Duration(in.TTLMinutes) * time.Minute
	if in.TTLMinutes == 0 {
		ttl = defaultTokenTTL
	}
	if ttl < 5*time.Minute || ttl > maxTokenTTL {
		return nil, invalid("ttl_minutes", "5..1440")
	}
	tok := randomSecret(tokenPrefix)
	now := s.now().UTC()
	t := &EnrollToken{ID: newID(), TenantID: a.TenantID, OS: in.OS, Hash: hashSecret(tok), CreatedBy: a.Ref(), CreatedAt: now, ExpiresAt: now.Add(ttl)}
	s.repo.putToken(t)
	s.auditLog(a.TenantID, a.Ref(), "infra.enrollment_token_created", "enrollment_token", t.ID, map[string]any{"os": in.OS, "expires_at": t.ExpiresAt})
	return &EnrollResult{Token: tok, TokenInfo: *t, Install: installSteps(in.OS, tok)}, nil
}

// RegisterInput — тело POST /api/v1/collectors/register (публичный маршрут: аутентификация — токеном).
type RegisterInput struct {
	Token    string   `json:"token"`
	Hostname string   `json:"hostname"`
	OS       string   `json:"os"`
	Arch     string   `json:"arch"`
	Version  string   `json:"version"`
	IPs      []string `json:"ips"`
}

// RegisterResult — учётка агента (секрет показывается один раз).
type RegisterResult struct {
	CollectorID string `json:"collector_id"`
	Secret      string `json:"collector_secret"`
	TenantID    string `json:"tenant_id"`
	AssetID     string `json:"asset_id"`
	Heartbeat   int    `json:"heartbeat_interval_s"`
}

var errBadToken = &problem.Problem{Type: "https://errors.admintwin.io/unauthenticated", Title: "Unauthenticated", Status: http.StatusUnauthorized,
	Detail: "enrollment token is invalid, expired or already used"}

func cleanIPs(in []string) []string {
	var out []string
	for _, s := range in {
		ip, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
			continue
		}
		if v := ip.Unmap().String(); !slices.Contains(out, v) {
			out = append(out, v)
		}
		if len(out) >= 16 {
			break
		}
	}
	return out
}

// Register — регистрация агента: токен проверяется по хешу и гасится атомарно (повторное использование
// отклоняется), узел сопоставляется с CMDB (имя/адрес — без дублей) или создаётся.
func (s *Service) Register(in RegisterInput) (*RegisterResult, error) {
	if !strings.HasPrefix(in.Token, tokenPrefix) || len(in.Token) > 128 {
		return nil, errBadToken
	}
	if !hostRe.MatchString(in.Hostname) || !osRe.MatchString(in.OS) || !archRe.MatchString(in.Arch) || !verRe.MatchString(in.Version) {
		return nil, invalid("hostname", "hostname/os/arch/version are invalid")
	}
	now := s.now().UTC()
	colID := newID()
	hash := hashSecret(in.Token)
	t, reason := s.repo.useToken(hash, now, colID)
	if t == nil {
		if known, ok := s.repo.tokenByHash(hash); ok {
			s.auditLog(known.TenantID, "collector:"+in.Hostname, "infra.collector_register_rejected", "enrollment_token", known.ID, map[string]any{"reason": reason, "hostname": in.Hostname})
		}
		return nil, errBadToken
	}
	secret := randomSecret(secretPrefix)
	c := &Collector{ID: colID, TenantID: t.TenantID, Hostname: in.Hostname, OS: in.OS, Arch: in.Arch, Version: in.Version, IPs: cleanIPs(in.IPs),
		TokenID: t.ID, SecretHash: hashSecret(secret), RegisteredAt: now, LastSeenAt: now}
	c.AssetID = s.attachAsset(c, now)
	s.repo.putCollector(c)
	s.auditLog(t.TenantID, "collector:"+c.ID, "infra.collector_registered", "collector", c.ID, map[string]any{"hostname": c.Hostname, "version": c.Version, "asset_id": c.AssetID, "token_id": t.ID})
	return &RegisterResult{CollectorID: c.ID, Secret: secret, TenantID: c.TenantID, AssetID: c.AssetID, Heartbeat: int(heartbeatEvery / time.Second)}, nil
}

func shortName(n string) string {
	n = strings.ToLower(strings.TrimSpace(n))
	if i := strings.IndexByte(n, '.'); i > 0 {
		if _, err := netip.ParseAddr(n); err != nil {
			n = n[:i]
		}
	}
	return n
}

// attachAsset — запись CMDB узла: существующая (по адресу, затем по единственному совпадению имени
// среди серверов/ВМ) или новая. Атрибуты классификации не выставляются (§8.3).
func (s *Service) attachAsset(c *Collector, now time.Time) string {
	var byAddr, byName []inventory.Asset
	for _, a := range s.inv.List(c.TenantID) {
		if !inventory.HostLike(a.Type) {
			continue
		}
		addrs := []string{}
		for _, cn := range a.Connections() {
			addrs = append(addrs, cn.Address)
		}
		addrs = append(addrs, strings.Split(a.Attributes["guest_ip"], ",")...)
		hit := false
		for _, ip := range c.IPs {
			if slices.Contains(addrs, ip) {
				hit = true
			}
		}
		if hit {
			byAddr = append(byAddr, a)
		} else if shortName(a.Name) == shortName(c.Hostname) {
			byName = append(byName, a)
		}
	}
	var cur inventory.Asset
	switch {
	case len(byAddr) == 1:
		cur = byAddr[0]
	case len(byAddr) == 0 && len(byName) == 1:
		cur = byName[0]
	default:
		typ := "linux_host"
		if c.OS == "windows" {
			typ = "windows_host"
		}
		cur = inventory.Asset{ID: newID(), TenantID: c.TenantID, Name: c.Hostname, Type: typ, Source: "collector", Reachability: "reachable"}
	}
	if cur.Attributes == nil {
		cur.Attributes = map[string]string{}
	}
	cur.Attributes["os_family"] = c.OS
	cur.Attributes["collector_version"] = c.Version
	cur.AddSource(inventory.SourceRef{Method: "collector", Via: c.ID, SeenAt: now})
	if cur.Health == nil || cur.Connection == nil {
		// Без прямого подключения состояние связи объекта — по агенту.
		cur.MarkCheck(inventory.ConnOK, "", now)
	}
	_ = s.inv.Put(cur)
	if s.OnCMDBChange != nil {
		s.OnCMDBChange()
	}
	return cur.ID
}

// authCollector — учётка агента из заголовков (constant-time сравнение хеша).
func (s *Service) authCollector(r *http.Request) (Collector, error) {
	id := r.Header.Get("X-AdminTwin-Collector-ID")
	sec := r.Header.Get("X-AdminTwin-Collector-Secret")
	c, ok := s.repo.collector(id)
	if !ok || !strings.HasPrefix(sec, secretPrefix) || subtle.ConstantTimeCompare([]byte(hashSecret(sec)), []byte(c.SecretHash)) != 1 {
		return Collector{}, &problem.Problem{Type: "https://errors.admintwin.io/unauthenticated", Title: "Unauthenticated", Status: http.StatusUnauthorized,
			Detail: "invalid collector credentials"}
	}
	return c, nil
}

// HeartbeatInput — тело heartbeat.
type HeartbeatInput struct {
	Hostname string             `json:"hostname"`
	Version  string             `json:"version"`
	IPs      []string           `json:"ips"`
	Samples  []telemetry.Sample `json:"samples"`
}

// Heartbeat — связь агента: время последней связи, версия, адреса; метрики — только своего узла.
func (s *Service) Heartbeat(ctx context.Context, c Collector, in HeartbeatInput) (map[string]any, error) {
	now := s.now().UTC()
	if in.Hostname != "" && hostRe.MatchString(in.Hostname) {
		c.Hostname = in.Hostname
	}
	if in.Version != "" && verRe.MatchString(in.Version) {
		c.Version = in.Version
	}
	if len(in.IPs) > 0 {
		c.IPs = cleanIPs(in.IPs)
	}
	c.LastSeenAt = now
	s.repo.putCollector(&c)
	if a, ok := s.inv.Get(c.TenantID, c.AssetID); ok {
		a.AddSource(inventory.SourceRef{Method: "collector", Via: c.ID, SeenAt: now})
		if a.Connection == nil {
			a.MarkCheck(inventory.ConnOK, "", now)
		}
		if a.Attributes == nil {
			a.Attributes = map[string]string{}
		}
		a.Attributes["collector_version"] = c.Version
		_ = s.inv.Put(*a)
	}
	accepted := 0
	if len(in.Samples) > 0 && s.Ingest != nil {
		if len(in.Samples) > maxSamplesPerReq {
			return nil, invalid("samples", "at most %d samples per heartbeat", maxSamplesPerReq)
		}
		samples := make([]telemetry.Sample, 0, len(in.Samples))
		for _, smp := range in.Samples {
			if !slices.Contains(collectorMetrics, smp.Metric) {
				continue
			}
			// Агент пишет только метрики своего узла: tenant и объект задаёт сервер, не агент.
			smp.TenantID, smp.AssetID = c.TenantID, c.AssetID
			if smp.At.IsZero() || smp.At.After(now.Add(time.Minute)) {
				smp.At = now
			}
			samples = append(samples, smp)
		}
		n, _, err := s.Ingest(ctx, c.TenantID, samples)
		if err != nil {
			return nil, err
		}
		accepted = n
	}
	return map[string]any{"status": "ok", "accepted": accepted, "heartbeat_interval_s": int(heartbeatEvery / time.Second)}, nil
}

func (s *Service) withStatus(c Collector) Collector {
	c.Status = "online"
	if s.now().Sub(c.LastSeenAt) > staleAfter {
		c.Status = "stale"
	}
	return c
}

// Collectors — агенты сбора и токены tenant.
func (s *Service) Collectors(a identity.Actor) (map[string]any, error) {
	if err := requireView(a); err != nil {
		return nil, err
	}
	cols := []Collector{}
	for _, c := range s.repo.listCollectors(a.TenantID) {
		as, ok := s.inv.Get(a.TenantID, c.AssetID)
		if ok && !inventory.VisibleTo(a, as) {
			continue
		}
		cols = append(cols, s.withStatus(c))
	}
	out := map[string]any{"items": cols, "version": CollectorVersion}
	if a.Has(identity.RoleTenantAdmin) {
		out["tokens"] = s.repo.listTokens(a.TenantID)
	}
	return out, nil
}
