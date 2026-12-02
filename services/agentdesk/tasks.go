package agentdesk

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/aitmaganbetov/admintwin/pkg/httpapi"
	"github.com/aitmaganbetov/admintwin/pkg/identity"
	"github.com/aitmaganbetov/admintwin/pkg/problem"
	"github.com/aitmaganbetov/admintwin/services/inventory"
)

// Orchestrator — создание и выборка задач в AI-оркестраторе от имени проверенного пользователя.
type Orchestrator interface {
	CreateTask(ctx context.Context, a identity.Actor, body map[string]any) (map[string]any, error)
	ListTasks(ctx context.Context, a identity.Actor, q url.Values) ([]map[string]any, error)
}

// HTTPOrchestrator — клиент HTTP API оркестратора (как OrchestratorProxy: сервисный токен и заголовки
// идентичности из проверенного субъекта, tenant_id/requested_by перезаписываются).
type HTTPOrchestrator struct {
	BaseURL      string
	ServiceToken string
	Client       *http.Client
}

func (o *HTTPOrchestrator) do(ctx context.Context, a identity.Actor, method, path string, body any, out any) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(o.BaseURL, "/")+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-AdminTwin-Service-Token", o.ServiceToken)
	req.Header.Set("X-AdminTwin-Tenant", a.TenantID)
	req.Header.Set("X-AdminTwin-Actor", a.ID)
	req.Header.Set("X-AdminTwin-Actor-Kind", string(a.Kind))
	cl := o.Client
	if cl == nil {
		cl = &http.Client{Timeout: 15 * time.Second}
	}
	resp, err := cl.Do(req)
	if err != nil {
		return &problem.Problem{Type: "https://errors.admintwin.io/orchestrator-unavailable", Title: "AI orchestrator unavailable",
			Status: http.StatusBadGateway, Detail: "AI functions are degraded; monitoring and manual changes keep working (§17.2)"}
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode >= 300 {
		var p problem.Problem
		if json.Unmarshal(raw, &p) == nil && p.Status != 0 {
			return &p
		}
		return problem.New(problem.Internal, "orchestrator returned status %d", resp.StatusCode)
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}

// CreateTask — POST /v1/tasks.
func (o *HTTPOrchestrator) CreateTask(ctx context.Context, a identity.Actor, body map[string]any) (map[string]any, error) {
	body["tenant_id"], body["requested_by"] = a.TenantID, a.ID
	var out map[string]any
	err := o.do(ctx, a, http.MethodPost, "/v1/tasks", body, &out)
	return out, err
}

// ListTasks — GET /v1/tasks (фильтры agent_id, asset_id).
func (o *HTTPOrchestrator) ListTasks(ctx context.Context, a identity.Actor, q url.Values) ([]map[string]any, error) {
	q.Set("tenant_id", a.TenantID)
	var out struct {
		Items []map[string]any `json:"items"`
	}
	err := o.do(ctx, a, http.MethodGet, "/v1/tasks?"+q.Encode(), nil, &out)
	if out.Items == nil {
		out.Items = []map[string]any{}
	}
	return out.Items, err
}

// TaskInput — тело POST /api/v1/agents/{id}/tasks.
type TaskInput struct {
	AssetID   string `json:"asset_id,omitempty"`
	Objective string `json:"objective"`
}

var uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// CreateTask — задача агенту по выбранному объекту. Объект проверяется на backend: виден пользователю,
// входит в область агента. Профильному агенту объект обязателен, Commander — по желанию (общая задача).
func (d *Desk) CreateTask(ctx context.Context, a identity.Actor, agentID string, in TaskInput) (map[string]any, error) {
	ag, ok := d.byID[agentID]
	if !ok {
		return nil, problem.New(problem.NotFound, "agent not found")
	}
	acc := d.access(a, ag)
	if !acc.CanTask {
		if !acc.CanView {
			return nil, problem.New(problem.Forbidden, "%s", acc.Reason)
		}
		return nil, problem.New(problem.Forbidden, "%s", acc.Reason)
	}
	obj := strings.TrimSpace(in.Objective)
	if obj == "" || len(obj) > 4000 {
		p := problem.New(problem.InvalidParams, "invalid task")
		p.Errors = []problem.FieldError{{Field: "objective", Reason: "1..4000 characters required"}}
		return nil, p
	}
	body := map[string]any{"kind": "agent", "agent_id": ag.ID, "objective": obj}
	var as *inventory.Asset
	if in.AssetID != "" {
		if !uuidRe.MatchString(in.AssetID) {
			return nil, problem.New(problem.NotFound, "asset not found in this agent workspace")
		}
		cur, ok := d.inv.Get(a.TenantID, in.AssetID)
		if !ok || !inventory.VisibleTo(a, cur) || !covers(ag, cur) {
			return nil, problem.New(problem.NotFound, "asset not found in this agent workspace")
		}
		as = cur
		body["scope"] = map[string]any{"asset_ids": []string{cur.ID}}
		body["context"] = map[string]any{"asset_type": cur.Type, "asset_ids": []string{cur.ID}}
	} else if ag.ID != CommanderID {
		p := problem.New(problem.InvalidParams, "invalid task")
		p.Errors = []problem.FieldError{{Field: "asset_id", Reason: "select an infrastructure object for this agent"}}
		return nil, p
	}
	if d.orch == nil {
		return nil, problem.New(problem.NotFound, "AI orchestrator is not configured in this deployment")
	}
	out, err := d.orch.CreateTask(ctx, a, body)
	if err != nil {
		return nil, err
	}
	data := map[string]any{"agent_id": ag.ID, "objective_len": len(obj), "task_id": out["task_id"]}
	assetID := ""
	if as != nil {
		assetID = as.ID
		data["asset_id"] = as.ID
	}
	d.auditLog(a.TenantID, a.Ref(), "agent_task.created", "asset", assetID, data)
	return out, nil
}

// History — задачи агента и/или объекта (объект должен быть виден пользователю).
func (d *Desk) History(ctx context.Context, a identity.Actor, agentID, assetID string) ([]map[string]any, error) {
	if a.Kind != identity.KindUser || !a.HasAny(viewRoles...) {
		return nil, problem.New(problem.Forbidden, "insufficient role")
	}
	q := url.Values{}
	if agentID != "" {
		if _, ok := d.byID[agentID]; !ok {
			return nil, problem.New(problem.NotFound, "agent not found")
		}
		q.Set("agent_id", agentID)
	}
	if assetID != "" {
		as, ok := d.inv.Get(a.TenantID, assetID)
		if !ok || !inventory.VisibleTo(a, as) {
			return nil, problem.New(problem.NotFound, "asset not found")
		}
		q.Set("asset_id", assetID)
	}
	if d.orch == nil {
		return []map[string]any{}, nil
	}
	return d.orch.ListTasks(ctx, a, q)
}

// Routes — API рабочих вкладок.
func (d *Desk) Routes(r *httpapi.Router) {
	r.Handle("GET /api/v1/agents/{id}/workspace", func(w http.ResponseWriter, req *http.Request, a identity.Actor) {
		ws, err := d.Workspace(a, req.PathValue("id"), req.URL.Query().Get("asset_id"))
		if err != nil {
			httpapi.Fail(w, req, err)
			return
		}
		httpapi.WriteJSON(w, http.StatusOK, ws)
	})
	r.Handle("POST /api/v1/agents/{id}/tasks", func(w http.ResponseWriter, req *http.Request, a identity.Actor) {
		var in TaskInput
		if err := httpapi.Decode(req, &in); err != nil {
			httpapi.Fail(w, req, err)
			return
		}
		out, err := d.CreateTask(req.Context(), a, req.PathValue("id"), in)
		if err != nil {
			httpapi.Fail(w, req, err)
			return
		}
		httpapi.WriteJSON(w, http.StatusAccepted, out)
	})
	r.Handle("GET /api/v1/agents/{id}/tasks", func(w http.ResponseWriter, req *http.Request, a identity.Actor) {
		items, err := d.History(req.Context(), a, req.PathValue("id"), req.URL.Query().Get("asset_id"))
		if err != nil {
			httpapi.Fail(w, req, err)
			return
		}
		httpapi.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
	})
	r.Handle("GET /api/v1/assets/{id}/agent-tasks", func(w http.ResponseWriter, req *http.Request, a identity.Actor) {
		items, err := d.History(req.Context(), a, "", req.PathValue("id"))
		if err != nil {
			httpapi.Fail(w, req, err)
			return
		}
		httpapi.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
	})
}

func loadTool(path string) (Tool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Tool{}, err
	}
	var t Tool
	if err := json.Unmarshal(raw, &t); err != nil || t.Name == "" {
		return Tool{}, fmt.Errorf("agentdesk: tool contract %s: invalid", path)
	}
	return t, nil
}
