package e2e

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aitmaganbetov/admintwin/internal/app"
)

type fakeOrch struct {
	mu      sync.Mutex
	last    map[string]any
	headers http.Header
	kills   []map[string]any
	release chan struct{}
}

func (f *fakeOrch) handler(t *testing.T) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/tasks", func(w http.ResponseWriter, r *http.Request) {
		var b map[string]any
		_ = json.NewDecoder(r.Body).Decode(&b)
		f.mu.Lock()
		f.last, f.headers = b, r.Header.Clone()
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(202)
		_, _ = w.Write([]byte(`{"task_id":"task-1","status":"queued"}`))
	})
	mux.HandleFunc("GET /v1/tasks/{id}/events", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fl := w.(http.Flusher)
		fmt.Fprint(w, "id: 1\nevent: task.progress\ndata: {\"n\":1}\n\n")
		fl.Flush()
		<-f.release // второе событие — только после того, как клиент получил первое
		fmt.Fprint(w, "id: 2\nevent: task.result\ndata: {\"n\":2}\n\n")
		fl.Flush()
	})
	mux.HandleFunc("POST /v1/kill", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-AdminTwin-Service-Token") != serviceToken {
			w.WriteHeader(401)
			return
		}
		var b map[string]any
		_ = json.NewDecoder(r.Body).Decode(&b)
		f.mu.Lock()
		f.kills = append(f.kills, b)
		f.mu.Unlock()
	})
	return mux
}

func TestOrchestratorProxy(t *testing.T) {
	fo := &fakeOrch{release: make(chan struct{})}
	orch := httptest.NewServer(fo.handler(t))
	defer orch.Close()
	a, err := app.New(app.Config{Root: "../..", FixturesPath: "../../infra/dev/fixtures.yaml", DevAuth: true, Simulator: true,
		ServiceToken: serviceToken, OrchestratorURL: orch.URL})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(a.Server.Handler())
	defer srv.Close()
	e := &env{t: t, app: a, srv: srv}

	// Клиент пытается подставить чужой tenant — прокси перезаписывает его проверенной идентичностью.
	r := e.do(engineerA, "POST", "/api/v1/agent-tasks", map[string]any{"kind": "diagnose", "objective": "check web",
		"tenant_id": tenantB, "requested_by": "someone-else"})
	if r.Status != 202 || r.str("task_id") != "task-1" {
		t.Fatalf("create task: %d %s", r.Status, r.Raw)
	}
	fo.mu.Lock()
	if fo.last["tenant_id"] != tenantA || fo.last["requested_by"] != engineerA.id {
		t.Fatalf("identity must come from the verified actor: %v", fo.last)
	}
	if fo.headers.Get("X-AdminTwin-Service-Token") != serviceToken || fo.headers.Get("X-AdminTwin-Tenant") != tenantA || fo.headers.Get("X-AdminTwin-Actor-Kind") != "user" {
		t.Fatalf("service headers: %v", fo.headers)
	}
	fo.mu.Unlock()

	// SSE проходит потоково.
	req, _ := http.NewRequest("GET", srv.URL+"/api/v1/agent-tasks/task-1/events", nil)
	for k, v := range map[string]string{"X-AdminTwin-Tenant": tenantA, "X-AdminTwin-Actor": "eng-1", "X-AdminTwin-Roles": "engineer", "Accept": "text/event-stream"} {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	rd := bufio.NewReader(res.Body)
	got := make(chan string, 10)
	go func() {
		for {
			line, err := rd.ReadString('\n')
			if err != nil {
				close(got)
				return
			}
			if strings.HasPrefix(line, "event:") {
				got <- strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			}
		}
	}()
	select {
	case ev := <-got:
		if ev != "task.progress" {
			t.Fatalf("first event: %s", ev)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("SSE event was buffered by the proxy")
	}
	close(fo.release)
	if ev := <-got; ev != "task.result" {
		t.Fatalf("second event: %s", ev)
	}
	res.Body.Close()

	// Права и пути.
	if r := e.do(viewerA, "POST", "/api/v1/agent-tasks", map[string]any{"kind": "diagnose"}); r.Status != 403 {
		t.Fatalf("viewer creating tasks: %d", r.Status)
	}
	if r := e.do(agentA, "GET", "/api/v1/agent-tasks", nil); r.Status != 403 {
		t.Fatalf("agent via user proxy: %d", r.Status)
	}
	if r := e.do(engineerA, "GET", "/api/v1/agent-tasks/..%2f..%2fadmin", nil); r.Status != 400 && r.Status != 404 {
		t.Fatalf("path traversal: %d", r.Status)
	}

	// Kill switch ядра останавливает задачи оркестратора.
	e.do(operatorA, "POST", "/api/v1/kill-switch", map[string]any{"active": true, "reason": "incident"})
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		fo.mu.Lock()
		n := len(fo.kills)
		fo.mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	fo.mu.Lock()
	if len(fo.kills) != 1 || fo.kills[0]["tenant_id"] != tenantA {
		t.Fatalf("orchestrator kill not delivered: %v", fo.kills)
	}
	fo.mu.Unlock()

	// Оркестратор недоступен → деградация 502, ядро работает.
	orch.Close()
	if r := e.do(engineerA, "POST", "/api/v1/agent-tasks", map[string]any{"kind": "diagnose"}); r.Status != 502 {
		t.Fatalf("orchestrator down: %d %s", r.Status, r.Raw)
	}
	if r := e.do(engineerA, "GET", "/api/v1/assets", nil); r.Status != 200 {
		t.Fatal("core must keep working without the orchestrator")
	}
}

// Подписка AI-провайдера: управляет только Tenant Admin; tenant и роли — из проверенной идентичности;
// учётные данные уходят в оркестратор телом запроса и не возвращаются клиенту.
func TestAISubscriptionProxy(t *testing.T) {
	var mu sync.Mutex
	var got []string
	var body map[string]any
	var hdr http.Header
	mux := http.NewServeMux()
	ok := func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = append(got, r.Method+" "+r.URL.Path)
		hdr = r.Header.Clone()
		if r.Method == http.MethodPut {
			_ = json.NewDecoder(r.Body).Decode(&body)
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"enabled":true,"items":[{"kind":"claude","connected":true,"credential_hint":"…7890"}]}`))
	}
	for _, p := range []string{"GET /v1/ai/subscriptions", "PUT /v1/ai/subscriptions/{kind}", "DELETE /v1/ai/subscriptions/{kind}",
		"POST /v1/ai/subscriptions/{kind}/test", "GET /v1/ai/providers", "GET /v1/ai/model-profiles", "GET /v1/ai/usage",
		"POST /v1/ai/subscriptions/{kind}/login", "GET /v1/ai/subscriptions/{kind}/login", "DELETE /v1/ai/subscriptions/{kind}/login",
		"POST /v1/ai/subscriptions/{kind}/login/code"} {
		mux.HandleFunc(p, ok)
	}
	orch := httptest.NewServer(mux)
	defer orch.Close()
	a, err := app.New(app.Config{Root: "../..", FixturesPath: "../../infra/dev/fixtures.yaml", DevAuth: true, Simulator: true,
		ServiceToken: serviceToken, OrchestratorURL: orch.URL})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(a.Server.Handler())
	defer srv.Close()
	e := &env{t: t, app: a, srv: srv}

	const token = "sk-ant-oat01-secret-token-1234567890"
	if r := e.do(engineerA, "PUT", "/api/v1/ai/subscriptions/claude", map[string]any{"credential": token}); r.Status != 403 {
		t.Fatalf("engineer connects a subscription: %d %s", r.Status, r.Raw)
	}
	if r := e.do(engineerA, "DELETE", "/api/v1/ai/subscriptions/claude", nil); r.Status != 403 {
		t.Fatalf("engineer disconnects a subscription: %d", r.Status)
	}
	for _, p := range []string{"/api/v1/ai/subscriptions", "/api/v1/ai/providers", "/api/v1/ai/model-profiles", "/api/v1/ai/usage"} {
		if r := e.do(engineerA, "GET", p, nil); r.Status != 200 {
			t.Fatalf("engineer reads %s: %d", p, r.Status)
		}
	}
	r := e.do(adminA, "PUT", "/api/v1/ai/subscriptions/claude", map[string]any{"credential": token, "model": "default", "tenant_id": tenantB})
	if r.Status != 200 || strings.Contains(r.Raw, token) {
		t.Fatalf("admin connects: %d %s", r.Status, r.Raw)
	}
	mu.Lock()
	if body["credential"] != token || body["tenant_id"] != nil || hdr.Get("X-AdminTwin-Tenant") != tenantA ||
		!strings.Contains(hdr.Get("X-AdminTwin-Roles"), "tenant_admin") || hdr.Get("X-AdminTwin-Service-Token") != serviceToken {
		t.Fatalf("upstream request: body=%v tenant=%s roles=%s", body, hdr.Get("X-AdminTwin-Tenant"), hdr.Get("X-AdminTwin-Roles"))
	}
	mu.Unlock()
	if r := e.do(adminA, "POST", "/api/v1/ai/subscriptions/claude/test", map[string]any{}); r.Status != 200 {
		t.Fatalf("admin tests: %d", r.Status)
	}
	if r := e.do(engineerA, "POST", "/api/v1/ai/subscriptions/claude/login", map[string]any{}); r.Status != 403 {
		t.Fatalf("engineer starts a subscription login: %d", r.Status)
	}
	for _, c := range []struct{ method, path string }{
		{"POST", "/api/v1/ai/subscriptions/claude/login"}, {"GET", "/api/v1/ai/subscriptions/claude/login"},
		{"POST", "/api/v1/ai/subscriptions/claude/login/code"}, {"DELETE", "/api/v1/ai/subscriptions/claude/login"},
	} {
		if r := e.do(adminA, c.method, c.path, map[string]any{"code": "abc#def"}); r.Status != 200 {
			t.Fatalf("admin %s %s: %d %s", c.method, c.path, r.Status, r.Raw)
		}
	}
	if r := e.do(adminA, "DELETE", "/api/v1/ai/subscriptions/claude", nil); r.Status != 200 {
		t.Fatalf("admin disconnects: %d", r.Status)
	}
	if r := e.do(adminA, "PUT", "/api/v1/ai/subscriptions/..%2Fkill", map[string]any{"credential": token}); r.Status == 200 {
		t.Fatalf("path traversal reached the orchestrator: %s", r.Raw)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, g := range got {
		if strings.Contains(g, "kill") {
			t.Fatalf("unexpected upstream call: %s", g)
		}
	}
	if !contains(anySlice(got), "PUT /v1/ai/subscriptions/claude") || !contains(anySlice(got), "POST /v1/ai/subscriptions/claude/test") ||
		!contains(anySlice(got), "DELETE /v1/ai/subscriptions/claude") {
		t.Fatalf("upstream calls: %v", got)
	}
}

func anySlice(s []string) []any {
	out := make([]any, len(s))
	for i, v := range s {
		out[i] = v
	}
	return out
}
