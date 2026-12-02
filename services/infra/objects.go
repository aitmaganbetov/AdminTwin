package infra

import (
	"context"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/aitmaganbetov/admintwin/pkg/httpapi"
	"github.com/aitmaganbetov/admintwin/pkg/identity"
	"github.com/aitmaganbetov/admintwin/pkg/problem"
	"github.com/aitmaganbetov/admintwin/services/agentdesk"
	"github.com/aitmaganbetov/admintwin/services/discovery"
	"github.com/aitmaganbetov/admintwin/services/inventory"
)

func requireView(a identity.Actor) error {
	if err := httpapi.RequireHuman(a); err != nil {
		return err
	}
	return httpapi.RequireAny(a, identity.RoleTenantAdmin, identity.RoleITManager, identity.RoleEngineer, identity.RoleOperator,
		identity.RoleComplianceManager, identity.RoleAuditor, identity.RoleViewer)
}

// Ref — ссылка на объект.
type Ref struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	State string `json:"state,omitempty"`
}

// ObjectSummary — строка реестра «Оборудование и ВМ».
type ObjectSummary struct {
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	Type          string     `json:"type"`
	Category      string     `json:"category"`
	Address       string     `json:"address,omitempty"`
	Sources       []string   `json:"sources"`
	State         string     `json:"state"`
	StateDetail   string     `json:"state_detail,omitempty"`
	LastCheckAt   *time.Time `json:"last_check_at,omitempty"`
	LastSuccessAt *time.Time `json:"last_success_at,omitempty"`
	Hypervisor    *Ref       `json:"hypervisor,omitempty"`
	VMCount       int        `json:"vm_count,omitempty"`
	PowerState    string     `json:"power_state,omitempty"`
	GuestAccess   bool       `json:"guest_access"`
	// ClassificationIncomplete — environment/criticality/owner/data_class не заданы: исполнение заблокировано (§8.3).
	ClassificationIncomplete bool `json:"classification_incomplete"`
}

type graph struct {
	assets map[string]inventory.Asset
	host   map[string]string   // vm → гипервизор
	guests map[string][]string // гипервизор → ВМ
}

func (s *Service) graph(tenantID string) graph {
	g := graph{assets: map[string]inventory.Asset{}, host: map[string]string{}, guests: map[string][]string{}}
	for _, a := range s.inv.List(tenantID) {
		g.assets[a.ID] = a
	}
	for _, d := range s.inv.Dependencies(tenantID) {
		if d.RelationType == inventory.RelationRunsOn && g.assets[d.Target].Category() == inventory.CategoryHypervisor {
			g.host[d.Source] = d.Target
			g.guests[d.Target] = append(g.guests[d.Target], d.Source)
		}
	}
	return g
}

func (s *Service) summary(g graph, a inventory.Asset) ObjectSummary {
	st, last := agentdesk.State(&a)
	o := ObjectSummary{ID: a.ID, Name: a.Name, Type: a.Type, Category: a.Category(), Address: agentdesk.Address(&a), Sources: []string{},
		State: st, LastSuccessAt: last, VMCount: len(g.guests[a.ID]), PowerState: a.Attributes["power_state"],
		GuestAccess:              a.Type == "vm" && (a.ConnectionFor("ssh") != nil || a.ConnectionFor("winrm") != nil),
		ClassificationIncomplete: len(a.ClassificationComplete()) > 0}
	if a.Health != nil {
		o.LastCheckAt, o.StateDetail = a.Health.LastCheckAt, a.Health.Detail
	}
	for _, src := range a.Sources {
		if !slices.Contains(o.Sources, src.Method) {
			o.Sources = append(o.Sources, src.Method)
		}
	}
	if len(o.Sources) == 0 && a.Source != "" {
		o.Sources = append(o.Sources, a.Source) // запись до появления источников (фикстура, ручной ввод)
	}
	if h, ok := g.host[a.ID]; ok {
		ha := g.assets[h]
		hs, _ := agentdesk.State(&ha)
		o.Hypervisor = &Ref{ID: h, Name: ha.Name, State: hs}
		if o.State == "via_hypervisor" {
			o.State, o.LastSuccessAt = "via_hypervisor", nil
			if ha.Health != nil {
				o.LastSuccessAt = ha.Health.LastSuccessAt
			}
		}
	}
	return o
}

// ObjectFilter — фильтры реестра.
type ObjectFilter struct {
	Category string
	State    string
	Query    string
	// All — включить прочие объекты CMDB (приложения, БД); по умолчанию — только оборудование и ВМ.
	All bool
}

// Objects — реестр физических серверов, гипервизоров, ВМ и сетевых устройств, видимых пользователю.
func (s *Service) Objects(a identity.Actor, f ObjectFilter) ([]ObjectSummary, error) {
	if err := requireView(a); err != nil {
		return nil, err
	}
	g := s.graph(a.TenantID)
	q := strings.ToLower(strings.TrimSpace(f.Query))
	out := []ObjectSummary{}
	for _, as := range g.assets {
		if !inventory.VisibleTo(a, &as) {
			continue
		}
		o := s.summary(g, as)
		if o.Category == inventory.CategoryOther && !f.All && f.Category != inventory.CategoryOther {
			continue
		}
		if f.Category != "" && o.Category != f.Category {
			continue
		}
		if f.State != "" && o.State != f.State && !(f.State == "problem" && isProblem(o.State)) {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(o.Name), q) && !strings.Contains(o.Address, q) &&
			!strings.Contains(strings.ToLower(o.Type), q) && (o.Hypervisor == nil || !strings.Contains(strings.ToLower(o.Hypervisor.Name), q)) {
			continue
		}
		out = append(out, o)
	}
	order := map[string]int{inventory.CategoryHypervisor: 0, inventory.CategoryServer: 1, inventory.CategoryVM: 2, inventory.CategoryNetwork: 3, inventory.CategoryOther: 4}
	sort.Slice(out, func(i, j int) bool {
		if order[out[i].Category] != order[out[j].Category] {
			return order[out[i].Category] < order[out[j].Category]
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func isProblem(state string) bool {
	switch state {
	case inventory.ConnNetwork, inventory.ConnAuth, inventory.ConnPermission, inventory.ConnHostKey, inventory.ConnTLS, inventory.ConnError:
		return true
	}
	return false
}

// AccessView — доступ к объекту одним способом.
type AccessView struct {
	Method        string     `json:"method"`
	Address       string     `json:"address,omitempty"`
	Port          int        `json:"port,omitempty"`
	State         string     `json:"state,omitempty"`
	LastSuccessAt *time.Time `json:"last_success_at,omitempty"`
}

// HypervisorAccess — что о ВМ известно через гипервизор.
type HypervisorAccess struct {
	Hypervisor Ref               `json:"hypervisor"`
	Access     []AccessView      `json:"access"`
	Facts      map[string]string `json:"facts"`
	// Available — сведения, уже доступные без входа в ОС.
	Available []string `json:"available"`
}

// GuestAccess — доступ внутрь гостевой ОС.
type GuestAccess struct {
	Configured bool         `json:"configured"`
	Access     []AccessView `json:"access"`
	// Required — какое подключение нужно для диагностики служб внутри ОС.
	Required string `json:"required"`
	// SuggestedAddress — адрес для мастера подключения (IP от гостевого агента).
	SuggestedAddress string `json:"suggested_address,omitempty"`
}

// ObjectDetail — карточка объекта.
type ObjectDetail struct {
	ObjectSummary
	Asset            inventory.Asset       `json:"asset"`
	Access           []AccessView          `json:"access"`
	HypervisorAccess *HypervisorAccess     `json:"hypervisor_access,omitempty"`
	GuestAccess      *GuestAccess          `json:"guest_access_detail,omitempty"`
	VMs              []ObjectSummary       `json:"vms"`
	Connections      []Connection          `json:"connections"`
	Agents           []agentdesk.AgentLink `json:"agents"`
	Collectors       []Collector           `json:"collectors"`
}

// Object — карточка. Объект другого tenant или вне области пользователя неотличим от отсутствующего.
func (s *Service) Object(a identity.Actor, id string) (*ObjectDetail, error) {
	if err := requireView(a); err != nil {
		return nil, err
	}
	g := s.graph(a.TenantID)
	as, ok := g.assets[id]
	if !ok || !inventory.VisibleTo(a, &as) {
		return nil, problem.New(problem.NotFound, "object not found")
	}
	d := &ObjectDetail{ObjectSummary: s.summary(g, as), Asset: as, Access: []AccessView{}, VMs: []ObjectSummary{},
		Connections: s.repo.connsForAsset(a.TenantID, id), Agents: []agentdesk.AgentLink{}, Collectors: []Collector{}}
	for _, c := range as.Connections() {
		av := AccessView{Method: c.Method, Address: c.Address, Port: c.Port}
		if as.Connection != nil && c.Method == as.Connection.Method && as.Health != nil {
			av.State, av.LastSuccessAt = as.Health.State, as.Health.LastSuccessAt
		}
		d.Access = append(d.Access, av)
	}
	for _, vid := range g.guests[id] {
		v := g.assets[vid]
		if inventory.VisibleTo(a, &v) {
			d.VMs = append(d.VMs, s.summary(g, v))
		}
	}
	sort.Slice(d.VMs, func(i, j int) bool { return d.VMs[i].Name < d.VMs[j].Name })
	if as.Type == "vm" {
		if h, ok := g.host[id]; ok {
			ha := g.assets[h]
			hs, _ := agentdesk.State(&ha)
			hv := &HypervisorAccess{Hypervisor: Ref{ID: h, Name: ha.Name, State: hs}, Access: []AccessView{}, Facts: map[string]string{}, Available: []string{}}
			for _, c := range ha.Connections() {
				av := AccessView{Method: c.Method, Address: c.Address, Port: c.Port}
				if ha.Health != nil {
					av.State, av.LastSuccessAt = ha.Health.State, ha.Health.LastSuccessAt
				}
				hv.Access = append(hv.Access, av)
			}
			for _, k := range []string{"platform", "vmid", "node", "kind", "power_state", "cpus", "memory_mb", "disk_gb", "guest_agent", "guest_ip"} {
				if v := as.Attributes[k]; v != "" {
					hv.Facts[k] = v
				}
			}
			hv.Available = []string{"inventory", "power_state", "resources"}
			if as.Attributes["guest_ip"] != "" {
				hv.Available = append(hv.Available, "guest_ip")
			}
			d.HypervisorAccess = hv
		}
		ga := &GuestAccess{Access: []AccessView{}, Required: "ssh"}
		if strings.Contains(strings.ToLower(as.Attributes["os_family"]+as.Attributes["guest_os"]), "win") {
			ga.Required = "winrm"
		}
		for _, m := range []string{"ssh", "winrm"} {
			if c := as.ConnectionFor(m); c != nil {
				av := AccessView{Method: m, Address: c.Address, Port: c.Port}
				if as.Connection != nil && as.Connection.Method == m && as.Health != nil {
					av.State, av.LastSuccessAt = as.Health.State, as.Health.LastSuccessAt
				}
				ga.Access = append(ga.Access, av)
				ga.Configured = true
			}
		}
		if ip := strings.TrimSpace(strings.Split(as.Attributes["guest_ip"], ",")[0]); ip != "" {
			ga.SuggestedAddress = ip
		}
		d.GuestAccess = ga
	}
	if s.desk != nil {
		d.Agents = s.desk.AgentsFor(a, &as)
	}
	for _, c := range s.repo.listCollectors(a.TenantID) {
		if c.AssetID == id {
			d.Collectors = append(d.Collectors, s.withStatus(c))
		}
	}
	return d, nil
}

// Check — проверка связи зарегистрированного объекта реальным запросом коннектора по его основному
// подключению (адрес уже утверждён при подключении через scope). Обновляет состояние связи объекта.
func (s *Service) Check(ctx context.Context, a identity.Actor, id string) (*ObjectSummary, error) {
	if err := requireConnect(a); err != nil {
		return nil, err
	}
	as, ok := s.inv.Get(a.TenantID, id)
	if !ok || !inventory.VisibleTo(a, as) {
		return nil, problem.New(problem.NotFound, "object not found")
	}
	if as.Connection == nil {
		return nil, problem.New(problem.Conflict, "object has no direct connection: connect it (or its guest OS) first")
	}
	c := *as.Connection
	coll, ok := s.disc.Collector(c.Method)
	if !ok {
		return nil, problem.New(problem.Conflict, "no connector for method %s in this build", c.Method)
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var err error
	if creds := s.disc.Credentials(); creds == nil {
		err = discoveryErr("credential source is not configured")
	} else if cred, cerr := creds.ReadOnly(cctx, a.TenantID, c.CredentialRef); cerr != nil {
		err = discoveryErr("credential unavailable")
	} else {
		_, err = coll.Collect(cctx, discovery.Target{TenantID: a.TenantID, Address: c.Address, Port: c.Port, Method: c.Method,
			CredentialRef: c.CredentialRef, HostKey: c.HostKey, TLSServerName: c.TLSServerName, TLSFingerprint: c.TLSFingerprint}, cred)
	}
	cur, ok := s.inv.Get(a.TenantID, id)
	if !ok {
		return nil, problem.New(problem.NotFound, "object not found")
	}
	state, detail := inventory.ConnOK, ""
	if err != nil {
		state, detail = discovery.Classify(err), truncate(err.Error(), 300)
	}
	cur.MarkCheck(state, detail, s.now())
	if err := s.inv.Put(*cur); err != nil {
		return nil, err
	}
	s.auditLog(a.TenantID, a.Ref(), "infra.object_checked", "asset", id, map[string]any{"method": c.Method, "state": state})
	o := s.summary(s.graph(a.TenantID), *cur)
	return &o, nil
}

type discoveryErr string

func (e discoveryErr) Error() string { return string(e) }

// ClassificationInput — подтверждение объекта человеком (§8.3, онбординг §16 «подтверждение активов»).
type ClassificationInput struct {
	Environment string `json:"environment"`
	Criticality string `json:"criticality"`
	DataClass   string `json:"data_class"`
	Owner       string `json:"owner"`
}

var (
	environments = []string{"production", "staging", "dev", "test"}
	criticality  = []string{"critical", "high", "medium", "low"}
	dataClasses  = []string{"public", "internal", "confidential", "pii", "secret"}
)

// Classify — Tenant Admin задаёт атрибуты классификации, обязательные для исполнения, и подтверждает
// объект (verified). Discovery эти атрибуты не выставляет никогда.
func (s *Service) Classify(a identity.Actor, id string, in ClassificationInput) (*ObjectSummary, error) {
	if err := httpapi.RequireHuman(a); err != nil {
		return nil, err
	}
	if err := httpapi.RequireAny(a, identity.RoleTenantAdmin); err != nil {
		return nil, err
	}
	as, ok := s.inv.Get(a.TenantID, id)
	if !ok || !inventory.VisibleTo(a, as) {
		return nil, problem.New(problem.NotFound, "object not found")
	}
	switch {
	case !slices.Contains(environments, in.Environment):
		return nil, invalid("environment", "one of %v", environments)
	case !slices.Contains(criticality, in.Criticality):
		return nil, invalid("criticality", "one of %v", criticality)
	case !slices.Contains(dataClasses, in.DataClass):
		return nil, invalid("data_class", "one of %v", dataClasses)
	case !nameRe.MatchString(strings.TrimSpace(in.Owner)):
		return nil, invalid("owner", "is required")
	}
	before := map[string]any{"environment": as.Environment, "criticality": as.Criticality, "data_class": as.DataClass, "owner": as.Owner, "verified": as.Verified}
	as.Environment, as.Criticality, as.DataClass, as.Owner, as.Verified = in.Environment, in.Criticality, in.DataClass, strings.TrimSpace(in.Owner), true
	if err := s.inv.Put(*as); err != nil {
		return nil, err
	}
	s.auditLog(a.TenantID, a.Ref(), "infra.object_classified", "asset", id, map[string]any{"before": before,
		"after": map[string]any{"environment": as.Environment, "criticality": as.Criticality, "data_class": as.DataClass, "owner": as.Owner, "verified": true}})
	o := s.summary(s.graph(a.TenantID), *as)
	return &o, nil
}
