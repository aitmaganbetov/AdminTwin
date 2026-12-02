package e2e

import (
	"testing"
)

// proxmox.vm.create в каталоге: medium, только с согласованием человеком; параметры проверяются
// при создании ChangeRequest (сквозной прогон против эмулятора — connectors/proxmox_runbook_test.go).
func TestProxmoxVMCreateRunbookCatalogAndPolicy(t *testing.T) {
	e := newEnv(t)
	var rb map[string]any
	for _, it := range e.do(auditorA, "GET", "/api/v1/runbooks", nil).Body["items"].([]any) {
		if m := it.(map[string]any); m["id"] == "proxmox.vm.create" {
			rb = m
		}
	}
	if rb == nil {
		t.Fatal("proxmox.vm.create must be listed in the runbook catalog")
	}
	if rb["risk"] != "medium" || rb["change_type_default"] != "normal" {
		t.Fatalf("risk/change type: %v %v", rb["risk"], rb["change_type_default"])
	}
	for _, m := range rb["modes_allowed"].([]any) {
		if m == "autonomous" {
			t.Fatal("VM creation must never run autonomously")
		}
	}
	// Tenant не может разрешить его автоисполнение.
	if r := e.do(adminA, "PUT", "/api/v1/tenant/policy", map[string]any{"mode": "autonomous", "autonomous_medium_runbooks": []string{"proxmox.vm.create"}}); r.Status != 422 {
		t.Fatalf("proxmox.vm.create in the autonomous allowlist must be refused: %d %s", r.Status, r.Raw)
	}
	good := map[string]any{"name": "app-01", "template": "ubuntu-24.04-cloud", "cores": 2, "memory_mb": 2048, "bridge": "vmbr0"}
	for name, kv := range map[string][2]any{
		"bad_name":    {"name", "App_01"},
		"cores_range": {"cores", 65},
		"bad_bridge":  {"bridge", "eth0"},
		"bad_ssh_key": {"ssh_public_key", "ssh-dss AAAAB3NzaC1kc3MAAACBAP"},
		"bad_iso":     {"iso", "local:iso/x.iso,media=disk"},
		"bad_os_type": {"os_type", "win12"},
	} {
		p := map[string]any{}
		for k, v := range good {
			p[k] = v
		}
		p[kv[0].(string)] = kv[1]
		if r := e.propose(agentA, "proxmox.vm.create", dockerWeb, p); r.Status != 422 || problemType(r) != "invalid-params" {
			t.Errorf("%s: want 422 invalid-params, got %d %s", name, r.Status, r.Raw)
		}
	}
	// Runbook применим только к узлу гипервизора.
	if r := e.propose(engineerA, "proxmox.vm.create", dockerWeb, good); r.Status < 400 {
		t.Fatalf("docker host is outside the runbook scope: %d %s", r.Status, r.Raw)
	}
}
