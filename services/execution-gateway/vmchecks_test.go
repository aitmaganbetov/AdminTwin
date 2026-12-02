package gateway_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	gateway "github.com/aitmaganbetov/admintwin/services/execution-gateway"
	"github.com/aitmaganbetov/admintwin/services/execution-gateway/sim"
	"github.com/aitmaganbetov/admintwin/services/inventory"
)

// vmFacts — факты симулятора + состояние ВМ гипервизора.
type vmFacts struct {
	*sim.Infra
	st  gateway.VMState
	err error
}

func (v vmFacts) VMState(_, _, _ string) (gateway.VMState, error) { return v.st, v.err }

// vmEngine — движок proxmox_api для проверки семантики Gateway (реальный движок — connectors/hypervisor).
type vmEngine struct {
	calls *int
	err   error
}

func (e vmEngine) Execute(_ context.Context, r gateway.EngineRequest) (gateway.EngineResult, error) {
	*e.calls++
	if r.Action != "vm_create" {
		return gateway.EngineResult{ExitCode: 127}, nil
	}
	if e.err != nil {
		return gateway.EngineResult{Stdout: `{"status":"failed","compensation":"vmid 105 created by this run was destroyed (purge)"}`, ExitCode: 1}, e.err
	}
	return gateway.EngineResult{Stdout: `{"vmid":105,"status":"running"}`}, nil
}

func hypervisorHost() inventory.Asset {
	return inventory.Asset{ID: "pve1", TenantID: tenant, Name: "pve1", Type: "hypervisor", Environment: "production",
		Criticality: "high", DataClass: "internal", Owner: "ops", Verified: true}
}

func vmParams() map[string]any {
	return map[string]any{"name": "app-01", "template": "9000", "cores": 2, "memory_mb": 2048, "bridge": "vmbr0"}
}

func TestProxmoxVMCreatePostChecks(t *testing.T) {
	running := gateway.VMState{Exists: true, VMID: 105, Node: "pve1", Status: "running", GuestAgent: "unavailable"}
	for _, tc := range []struct {
		name   string
		facts  func(*sim.Infra) gateway.Facts
		engErr error
		want   gateway.Status
		detail string
	}{
		{"verified", func(s *sim.Infra) gateway.Facts { return vmFacts{Infra: s, st: running} }, nil, gateway.StatusVerified, "vmid 105"},
		{"no_vm_facts_fail_closed", func(s *sim.Infra) gateway.Facts { return s }, nil, gateway.StatusPostCheckFailed, "facts provider unavailable"},
		{"vm_not_running", func(s *sim.Infra) gateway.Facts {
			st := running
			st.Status = "stopped"
			return vmFacts{Infra: s, st: st}
		}, nil, gateway.StatusPostCheckFailed, "expected running"},
		{"vm_missing", func(s *sim.Infra) gateway.Facts { return vmFacts{Infra: s} }, nil, gateway.StatusPostCheckFailed, "not found"},
		{"facts_error", func(s *sim.Infra) gateway.Facts { return vmFacts{Infra: s, err: errors.New("proxmox: request failed")} }, nil, gateway.StatusPostCheckFailed, "request failed"},
		{"engine_failed", func(s *sim.Infra) gateway.Facts { return vmFacts{Infra: s, st: running} }, errors.New("start: proxmox task failed"), gateway.StatusFailed, "task failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t)
			calls := 0
			f.gw.Engines["proxmox_api"] = vmEngine{calls: &calls, err: tc.engErr}
			f.gw.Facts = tc.facts(f.sim)
			res := f.gw.Run(context.Background(), f.req(t, "proxmox.vm.create", hypervisorHost(), vmParams()))
			if res.Status != tc.want || calls != 1 {
				t.Fatalf("status %s (want %s), engine calls %d, steps %+v", res.Status, tc.want, calls, res.Steps)
			}
			found := false
			for _, s := range res.Steps {
				if strings.Contains(s.Detail, tc.detail) {
					found = true
				}
				if s.Name == "proxmox_vm_guest_ip" && (!s.OK || !s.Skipped) {
					t.Fatalf("guest IP check must be best effort: %+v", s)
				}
			}
			if !found {
				t.Fatalf("no step with %q: %+v", tc.detail, res.Steps)
			}
			if tc.want != gateway.StatusVerified && len(res.Compensation) == 0 {
				t.Fatal("failure must record compensation actions")
			}
		})
	}
}

func TestProxmoxVMCreateNeedsMaintenanceWindow(t *testing.T) {
	f := setup(t)
	calls := 0
	f.gw.Engines["proxmox_api"] = vmEngine{calls: &calls}
	req := f.req(t, "proxmox.vm.create", hypervisorHost(), vmParams())
	req.InWindow = false
	if res := f.gw.Run(context.Background(), req); res.Status != gateway.StatusPreflightFailed || calls != 0 {
		t.Fatalf("outside the maintenance window: %s, engine calls %d", res.Status, calls)
	}
}
