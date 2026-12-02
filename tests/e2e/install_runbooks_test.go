package e2e

import (
	"testing"
	"time"

	"github.com/aitmaganbetov/admintwin/services/policy"
)

// Навыки установки и развёртывания: агент только предлагает, исполнение — после согласования человеком;
// параметры проверяются по схеме runbook; medium — только в maintenance window.

func (e *env) approveAndWait(id string) resp {
	e.t.Helper()
	if d := e.do(sysadminA, "POST", "/api/v1/changes/"+id+"/decisions", map[string]any{"decision": "approve", "comment": "ok"}); d.Status != 200 {
		e.t.Fatalf("approve %s: %d %s", id, d.Status, d.Raw)
	}
	return e.waitStatus(adminA, id, "closed", "preflight_failed", "closed_with_compensation", "failed", "manual_review")
}

func TestInstallRunbooksRequireApproval(t *testing.T) {
	e := newEnv(t)
	e.app.Sim.SetDisk(appLinux, 40)

	// Низкий риск, но не standard change: агент не исполняет сам — нужен согласующий.
	r := e.propose(agentA, "linux.package.install", appLinux, map[string]any{"package": "git"})
	if r.Status != 202 || r.str("status") != "waiting_approval" {
		t.Fatalf("package install: want waiting_approval, got %d %s", r.Status, r.Raw)
	}
	if done := e.approveAndWait(r.str("id")); done.str("status") != "closed" {
		t.Fatalf("approved install must close: %s", done.Raw)
	}
	if ok, _ := e.app.Sim.PackageInstalled(tenantA, appLinux, "git"); !ok {
		t.Fatal("package must be installed by the gateway")
	}

	// Параметры вне схемы отклоняются при создании change.
	for name, c := range map[string]struct {
		rb     string
		params map[string]any
	}{
		"package outside allowlist": {"linux.package.install", map[string]any{"package": "bash"}},
		"image as option":           {"docker.container.run", map[string]any{"image": "--privileged", "name": "x"}},
		"credentials in repo url":   {"app.project.deploy", map[string]any{"repo_url": "https://u:token@git.example.com/a/b", "name": "x"}},
		"ssh repo url":              {"app.project.deploy", map[string]any{"repo_url": "git@github.com:a/b.git", "name": "x"}},
		"unknown parameter":         {"docker.container.run", map[string]any{"image": "nginx", "name": "x", "volumes": "/:/host"}},
	} {
		if r := e.propose(agentA, c.rb, appLinux, c.params); r.Status != 422 {
			t.Fatalf("%s: want 422, got %d %s", name, r.Status, r.Raw)
		}
	}
}

func TestDockerAndDeployFlow(t *testing.T) {
	e := newEnv(t)
	e.app.Sim.SetDisk(appLinux, 40)
	e.app.Sim.SetRunning(appLinux, "docker.service", false)

	// Docker не запущен: запуск контейнера проваливает preflight даже после согласования.
	r := e.propose(agentA, "docker.container.run", appLinux, map[string]any{"image": "nginx:1.27-alpine", "name": "web", "ports": "8080:80"})
	if done := e.approveAndWait(r.str("id")); done.str("status") != "preflight_failed" {
		t.Fatalf("container run without docker must fail preflight: %s", done.Raw)
	}

	// Установка Docker (medium) вне окна обслуживания — preflight_failed.
	r = e.propose(agentA, "linux.docker.install", appLinux, map[string]any{})
	if done := e.approveAndWait(r.str("id")); done.str("status") != "preflight_failed" {
		t.Fatalf("docker install outside the window must fail preflight: %s", done.Raw)
	}

	tp, _ := e.app.Tenant(tenantA)
	now := time.Now()
	tp.MaintenanceWindows = []policy.Window{{Start: now.Add(-time.Hour), End: now.Add(time.Hour)}}
	e.app.SetTenant(tp)

	r = e.propose(agentA, "linux.docker.install", appLinux, map[string]any{})
	if done := e.approveAndWait(r.str("id")); done.str("status") != "closed" {
		t.Fatalf("docker install in the window: %s", done.Raw)
	}
	r = e.propose(agentA, "docker.container.run", appLinux, map[string]any{"image": "nginx:1.27-alpine", "name": "web", "ports": "8080:80"})
	if done := e.approveAndWait(r.str("id")); done.str("status") != "closed" {
		t.Fatalf("container run after docker install: %s", done.Raw)
	}
	r = e.propose(agentA, "app.project.deploy", appLinux, map[string]any{"repo_url": "https://github.com/example/shop.git", "name": "shop"})
	if r.Status != 202 {
		t.Fatalf("deploy propose: %d %s", r.Status, r.Raw)
	}
	done := e.approveAndWait(r.str("id"))
	if done.str("status") != "closed" {
		t.Fatalf("deploy: %s", done.Raw)
	}
	if p, _ := done.Body["params"].(map[string]any); p["branch"] != "main" {
		t.Fatalf("branch default must be main: %v", done.Body["params"])
	}
}
