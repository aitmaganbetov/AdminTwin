// Package agentdesk — рабочие вкладки ИИ-агентов (раздел «ИИ-агенты», §16 AI Agents).
//
// Для каждого агента реестра (ai/agents/*.yaml) backend вычисляет: назначение, объекты инфраструктуры,
// с которыми агент может работать для данного пользователя, и разрешённые операции по каждому объекту.
// Список — пересечение трёх условий:
//   - права пользователя: роль, область Engineer/Operator (inventory.VisibleTo) и соответствие агента
//     области Engineer (Linux Admin — sysadmin, Network Engineer — network, ...);
//   - область агента: routing.asset_types реестра (Commander — все объекты);
//   - возможности коннектора: read tool требует подключения нужного метода (linux.* — SSH в ОС,
//     docker.* — Docker API, ...), runbook — типа актива из scope runbook и подключения его движка.
//
// Задача агенту создаётся только здесь (POST /api/v1/agents/{id}/tasks): объект проверяется на backend,
// в оркестратор уходит задача kind=agent с agent_id и asset_ids (контекст содержит идентификатор объекта).
// Изменения агент только предлагает (change.propose → ChangeRequest → Policy → Approval → Gateway).
package agentdesk

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/aitmaganbetov/admintwin/pkg/identity"
	"github.com/aitmaganbetov/admintwin/pkg/problem"
	"github.com/aitmaganbetov/admintwin/services/audit"
	"github.com/aitmaganbetov/admintwin/services/execution-gateway/runbook"
	"github.com/aitmaganbetov/admintwin/services/inventory"
	"github.com/aitmaganbetov/admintwin/services/policy"
)

// CommanderID — координатор (§5.3).
const CommanderID = "ai-commander"

// Agent — запись реестра агентов (подмножество полей, нужное вкладкам).
type Agent struct {
	ID              string   `yaml:"id" json:"id"`
	Name            string   `yaml:"name" json:"name"`
	Description     string   `yaml:"description" json:"description"`
	Status          string   `yaml:"status" json:"status"`
	ModelProfile    string   `yaml:"model_profile" json:"model_profile"`
	AllowedTools    []string `yaml:"allowed_tools" json:"allowed_tools"`
	AllowedRunbooks []string `yaml:"allowed_runbooks" json:"allowed_runbooks"`
	Routing         struct {
		AssetTypes []string `yaml:"asset_types" json:"asset_types"`
	} `yaml:"routing" json:"routing"`
}

// EngineerScope — область Engineer, которой соответствует агент ("" — любая).
func (a Agent) EngineerScope() string {
	switch a.ID {
	case "linux-admin":
		return "sysadmin"
	case "network-engineer":
		return "network"
	case "devops-engineer":
		return "devops"
	case "dba-engineer":
		return "dba"
	}
	return ""
}

// Tool — read/propose tool (контракт ai/tools/*/*.json).
type Tool struct {
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	Description string `json:"description"`
	// Requires — метод подключения, без которого инструмент неприменим ("" — данные CMDB/телеметрии).
	Requires string `json:"requires,omitempty"`
}

// toolMethod — какой коннектор нужен read tool.
var toolMethod = map[string]string{
	"linux.service.status":     "ssh",
	"linux.disk.usage":         "ssh",
	"docker.container.inspect": "docker_api",
	"postgres.activity":        "postgres",
	"fortigate.policy.status":  "fortigate_api",
}

// engineMethod — метод подключения движка runbook.
func engineMethod(rb *runbook.Spec) string {
	switch rb.Execute.Engine {
	case "docker_api":
		return "docker_api"
	case "ssh_argv", "builtin":
		return "ssh"
	}
	return rb.Execute.Engine
}

// Desk — сервис рабочих вкладок.
type Desk struct {
	agents  []Agent
	byID    map[string]Agent
	tools   map[string]Tool
	catalog *runbook.Catalog
	inv     inventory.Repository
	tenants func(string) (policy.TenantPolicy, bool)
	audit   *audit.Log
	orch    Orchestrator
}

// Config — зависимости.
type Config struct {
	AgentsFile string // ai/agents/mvp-agents.yaml
	ToolsDir   string // ai/tools
	Catalog    *runbook.Catalog
	Inventory  inventory.Repository
	Tenants    func(string) (policy.TenantPolicy, bool)
	Audit      *audit.Log
	// Orchestrator — nil, если AI-оркестратор не настроен (задачи недоступны, вкладки показывают объекты).
	Orchestrator Orchestrator
}

// New загружает реестр агентов и контракты инструментов.
func New(cfg Config) (*Desk, error) {
	raw, err := os.ReadFile(cfg.AgentsFile)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Agents []Agent `yaml:"agents"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("agentdesk: %w", err)
	}
	d := &Desk{byID: map[string]Agent{}, tools: map[string]Tool{}, catalog: cfg.Catalog, inv: cfg.Inventory,
		tenants: cfg.Tenants, audit: cfg.Audit, orch: cfg.Orchestrator}
	for _, a := range doc.Agents {
		if a.ID == "" {
			return nil, fmt.Errorf("agentdesk: agent without id")
		}
		d.agents = append(d.agents, a)
		d.byID[a.ID] = a
	}
	for _, kind := range []string{"read", "propose"} {
		files, _ := filepath.Glob(filepath.Join(cfg.ToolsDir, kind, "*.json"))
		for _, f := range files {
			t, err := loadTool(f)
			if err != nil {
				return nil, err
			}
			t.Requires = toolMethod[t.Name]
			d.tools[t.Name] = t
		}
	}
	return d, nil
}

// Agents — агенты реестра (Commander первым, затем по имени).
func (d *Desk) Agents() []Agent {
	out := append([]Agent(nil), d.agents...)
	sort.SliceStable(out, func(i, j int) bool {
		if (out[i].ID == CommanderID) != (out[j].ID == CommanderID) {
			return out[i].ID == CommanderID
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// Agent — агент по id.
func (d *Desk) Agent(id string) (Agent, bool) { a, ok := d.byID[id]; return a, ok }

var viewRoles = []identity.Role{identity.RoleTenantAdmin, identity.RoleITManager, identity.RoleEngineer, identity.RoleOperator,
	identity.RoleComplianceManager, identity.RoleAuditor, identity.RoleViewer}

// taskRoles — «Создание AI-задачи» (§2.2).
var taskRoles = []identity.Role{identity.RoleTenantAdmin, identity.RoleITManager, identity.RoleEngineer, identity.RoleOperator}

// Access — права пользователя на вкладку агента.
type Access struct {
	CanView bool   `json:"can_view"`
	CanTask bool   `json:"can_task"`
	Reason  string `json:"reason,omitempty"`
}

// access вычисляет права: просмотр вкладки и постановка задач (с учётом области Engineer).
func (d *Desk) access(a identity.Actor, ag Agent) Access {
	if a.Kind != identity.KindUser {
		return Access{Reason: "agent workspaces are for people"}
	}
	if !a.HasAny(viewRoles...) {
		return Access{Reason: "no role allows viewing assets"}
	}
	acc := Access{CanView: true}
	if ag.Status != "" && ag.Status != "active" {
		acc.Reason = "agent is not active"
		return acc
	}
	if !a.HasAny(taskRoles...) {
		acc.Reason = "your role can view but not create AI tasks (§2.2)"
		return acc
	}
	scopes := engineerScopes(a)
	if sc := ag.EngineerScope(); sc != "" && !a.HasAny(identity.RoleTenantAdmin, identity.RoleITManager) && a.Has(identity.RoleEngineer) &&
		len(scopes) > 0 && !slices.Contains(scopes, sc) && !slices.Contains(scopes, "sre") && !slices.Contains(scopes, "security") {
		acc.Reason = fmt.Sprintf("agent belongs to the %q engineering scope, which is not in your scopes", sc)
		return acc
	}
	acc.CanTask = true
	return acc
}

func engineerScopes(a identity.Actor) []string {
	var out []string
	for _, s := range a.Scopes {
		if _, ok := inventory.EngineerScopeTypes[s]; ok || s == "sre" || s == "security" {
			out = append(out, s)
		}
	}
	return out
}

// covers — объект в области агента (routing.asset_types; Commander — любой).
func covers(ag Agent, as *inventory.Asset) bool {
	if ag.ID == CommanderID || len(ag.Routing.AssetTypes) == 0 {
		return true
	}
	return slices.Contains(ag.Routing.AssetTypes, as.Type)
}

// Unavailable — операция, недоступная для объекта, с причиной.
type Unavailable struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

// ObjectView — объект в рабочей вкладке агента.
type ObjectView struct {
	AssetID       string        `json:"asset_id"`
	Name          string        `json:"name"`
	Type          string        `json:"type"`
	Category      string        `json:"category"`
	Address       string        `json:"address,omitempty"`
	State         string        `json:"state"`
	LastSuccessAt *time.Time    `json:"last_success_at,omitempty"`
	Operations    []string      `json:"operations"`
	Runbooks      []string      `json:"runbooks"`
	Unavailable   []Unavailable `json:"unavailable"`
	// ExecutionBlocked — классификация неполна: runbook не исполнится (§8.3), предлагать можно.
	ExecutionBlocked []string `json:"execution_blocked,omitempty"`
}

// Address — адрес объекта для отображения: основное подключение или IP гостевой ОС.
func Address(as *inventory.Asset) string {
	if as.Connection != nil && as.Connection.Address != "" {
		return as.Connection.Address
	}
	for _, c := range as.Access {
		if c.Address != "" {
			return c.Address
		}
	}
	if ip := strings.TrimSpace(strings.Split(as.Attributes["guest_ip"], ",")[0]); ip != "" {
		return ip
	}
	return ""
}

// State — состояние связи для отображения.
func State(as *inventory.Asset) (string, *time.Time) {
	if as.Health != nil {
		return as.Health.State, as.Health.LastSuccessAt
	}
	if as.Connection == nil && len(as.Access) == 0 {
		if as.Type == "vm" {
			return "via_hypervisor", nil
		}
		return inventory.ConnNotConfigured, nil
	}
	return "unknown", nil
}

// objectView — какие операции агента применимы к объекту и почему остальные нет.
func (d *Desk) objectView(ag Agent, as *inventory.Asset) ObjectView {
	st, last := State(as)
	ov := ObjectView{AssetID: as.ID, Name: as.Name, Type: as.Type, Category: as.Category(), Address: Address(as), State: st, LastSuccessAt: last,
		Operations: []string{}, Runbooks: []string{}, Unavailable: []Unavailable{}}
	for _, tn := range ag.AllowedTools {
		if tn == "change.propose" {
			continue
		}
		if m := toolMethod[tn]; m != "" && as.ConnectionFor(m) == nil {
			ov.Unavailable = append(ov.Unavailable, Unavailable{Name: tn, Reason: needReason(m, as)})
			continue
		}
		ov.Operations = append(ov.Operations, tn)
	}
	for _, rid := range ag.AllowedRunbooks {
		rb, ok := d.catalog.Get(rid)
		if !ok {
			continue
		}
		switch {
		case !slices.Contains(rb.AssetTypes(), as.Type):
			ov.Unavailable = append(ov.Unavailable, Unavailable{Name: rid, Reason: "runbook is not applicable to asset type " + as.Type})
		case as.ConnectionFor(engineMethod(rb)) == nil:
			ov.Unavailable = append(ov.Unavailable, Unavailable{Name: rid, Reason: needReason(engineMethod(rb), as)})
		default:
			ov.Runbooks = append(ov.Runbooks, rid)
		}
	}
	if len(ov.Runbooks) > 0 && slices.Contains(ag.AllowedTools, "change.propose") {
		ov.Operations = append(ov.Operations, "change.propose")
	}
	ov.ExecutionBlocked = as.ClassificationComplete()
	return ov
}

func needReason(method string, as *inventory.Asset) string {
	switch {
	case method == "ssh" && as.Type == "vm":
		return "needs SSH access to the guest OS (the hypervisor gives inventory and power state only)"
	case method == "ssh":
		return "needs an SSH connection to the server"
	}
	return "needs a " + method + " connection"
}

// Workspace — содержимое вкладки агента.
type Workspace struct {
	Agent     Agent        `json:"agent"`
	Access    Access       `json:"access"`
	Mode      string       `json:"mode"`
	Objects   []ObjectView `json:"objects"`
	Tools     []Tool       `json:"tools"`
	Runbooks  []RunbookRef `json:"runbooks"`
	AIEnabled bool         `json:"ai_enabled"`
	Selected  *ObjectView  `json:"selected,omitempty"`
}

// RunbookRef — разрешённая агенту runbook-операция (исполняется только через Change → Approval).
type RunbookRef struct {
	ID         string   `json:"id"`
	Title      string   `json:"title"`
	Risk       string   `json:"risk"`
	AssetTypes []string `json:"asset_types"`
	Requires   string   `json:"requires"`
	PostChecks []string `json:"post_checks"`
	Approval   string   `json:"approval"`
}

// Workspace вычисляет вкладку агента для пользователя; selected — выбранный объект (404, если он не
// виден пользователю или не в области агента).
func (d *Desk) Workspace(a identity.Actor, agentID, selected string) (*Workspace, error) {
	ag, ok := d.byID[agentID]
	if !ok {
		return nil, problem.New(problem.NotFound, "agent not found")
	}
	acc := d.access(a, ag)
	if !acc.CanView {
		return nil, problem.New(problem.Forbidden, "%s", acc.Reason)
	}
	ws := &Workspace{Agent: ag, Access: acc, Objects: []ObjectView{}, Tools: []Tool{}, Runbooks: []RunbookRef{}, AIEnabled: d.orch != nil}
	if tp, ok := d.tenants(a.TenantID); ok {
		ws.Mode = string(tp.Mode)
	}
	for _, as := range d.inv.List(a.TenantID) {
		if !inventory.VisibleTo(a, &as) || !covers(ag, &as) {
			continue
		}
		ws.Objects = append(ws.Objects, d.objectView(ag, &as))
	}
	sort.SliceStable(ws.Objects, func(i, j int) bool { return ws.Objects[i].Name < ws.Objects[j].Name })
	for _, tn := range ag.AllowedTools {
		if t, ok := d.tools[tn]; ok {
			ws.Tools = append(ws.Tools, t)
		}
	}
	for _, rid := range ag.AllowedRunbooks {
		rb, ok := d.catalog.Get(rid)
		if !ok {
			continue
		}
		ref := RunbookRef{ID: rb.ID, Title: rb.Title, Risk: string(rb.Risk), AssetTypes: rb.AssetTypes(), Requires: engineMethod(rb), PostChecks: []string{}}
		for _, c := range rb.PostCheck {
			ref.PostChecks = append(ref.PostChecks, c.Check)
		}
		ref.Approval = approvalHint(ws.Mode, rb)
		ws.Runbooks = append(ws.Runbooks, ref)
	}
	if selected != "" {
		for i := range ws.Objects {
			if ws.Objects[i].AssetID == selected {
				ws.Selected = &ws.Objects[i]
			}
		}
		if ws.Selected == nil {
			return nil, problem.New(problem.NotFound, "asset not found in this agent workspace")
		}
	}
	return ws, nil
}

// approvalHint — как политика поступит с предложением (окончательно решает Policy Engine при создании change).
func approvalHint(mode string, rb *runbook.Spec) string {
	switch {
	case mode == string(runbook.ModeAdvisor) || mode == string(runbook.ModeObserver):
		return "proposal_only" // режим допускает только предложение (§11.4)
	case mode == "" || !rb.AllowsMode(runbook.Mode(mode)):
		return "requires_approval"
	case rb.Risk == runbook.RiskLow && (rb.ChangeTypeDefault == "standard" || mode == string(runbook.ModeAutonomous)):
		return "policy_decides"
	}
	return "requires_approval"
}

// AgentLink — ссылка «Открыть в <агент>» из карточки объекта.
type AgentLink struct {
	AgentID string `json:"agent_id"`
	Name    string `json:"name"`
	Href    string `json:"href"`
	CanTask bool   `json:"can_task"`
}

// AgentsFor — агенты, в чьей области объект и которые доступны пользователю (профильные первыми).
func (d *Desk) AgentsFor(a identity.Actor, as *inventory.Asset) []AgentLink {
	out := []AgentLink{}
	if !inventory.VisibleTo(a, as) {
		return out
	}
	var commander *AgentLink
	for _, ag := range d.Agents() {
		acc := d.access(a, ag)
		if !acc.CanView || (ag.Status != "" && ag.Status != "active") || !covers(ag, as) {
			continue
		}
		l := AgentLink{AgentID: ag.ID, Name: ag.Name, Href: "/agents/" + ag.ID + "?asset=" + as.ID, CanTask: acc.CanTask}
		if ag.ID == CommanderID {
			commander = &l
			continue
		}
		out = append(out, l)
	}
	if commander != nil {
		out = append(out, *commander)
	}
	return out
}

func (d *Desk) auditLog(tenantID, actor, action, typ, id string, data map[string]any) {
	if d.audit == nil {
		return
	}
	_, _ = d.audit.Append(audit.Record{TenantID: tenantID, Actor: actor, Action: action, ObjectType: typ, ObjectID: id, Data: data})
}
