package connectors

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aitmaganbetov/admintwin/connectors/hypervisor"
	"github.com/aitmaganbetov/admintwin/connectors/hypervisor/pvelab"
	"github.com/aitmaganbetov/admintwin/pkg/identity"
	"github.com/aitmaganbetov/admintwin/pkg/killswitch"
	"github.com/aitmaganbetov/admintwin/services/approval"
	"github.com/aitmaganbetov/admintwin/services/audit"
	change "github.com/aitmaganbetov/admintwin/services/change-coordinator"
	evidence "github.com/aitmaganbetov/admintwin/services/compliance-evidence"
	"github.com/aitmaganbetov/admintwin/services/discovery"
	gateway "github.com/aitmaganbetov/admintwin/services/execution-gateway"
	"github.com/aitmaganbetov/admintwin/services/execution-gateway/runbook"
	"github.com/aitmaganbetov/admintwin/services/inventory"
	"github.com/aitmaganbetov/admintwin/services/policy"
)

// Сквозной прогон runbook proxmox.vm.create: Policy Engine → согласование человеком → Execution Gateway
// (preflight → движок proxmox_api → post_check по read-only учётке) против эмулятора pvelab.

const (
	pveAssetID   = "a0000000-0000-4000-8000-0000000000e1"
	pveWriteTok  = "pve-write-secret-777"
	pveReadTok   = "pve-read-secret-888"
	pveCredRef   = "kv/data/tenants/" + tenantA + "/assets/pve"
	pveTemplate  = "ubuntu-24.04-cloud"
	pveNewVMName = "agent-vm-01"
)

// pveCreds — read-only учётка (PVEAuditor) для фактов post_check.
type pveCreds struct{ ca []byte }

func (c pveCreds) ReadOnly(_ context.Context, _, ref string) (discovery.Credential, error) {
	return discovery.Credential{Username: "admintwin@pve!ro", Token: pveReadTok, CACert: c.ca}, nil
}

// pveBroker — Vault: учётка исполнения с правами на создание ВМ.
type pveBroker struct {
	ca      []byte
	revoked int
}

func (b *pveBroker) Lease(_ context.Context, _, _, _ string, ttl time.Duration) (gateway.Lease, error) {
	return gateway.Lease{Handle: "pve-lease", ExpiresAt: time.Now().Add(ttl),
		Credential: gateway.Credential{Username: "admintwin@pve!ops", Token: pveWriteTok, CACert: b.ca}}, nil
}
func (b *pveBroker) Revoke(context.Context, gateway.Lease) error { b.revoked++; return nil }

type pveRig struct {
	lab    *pvelab.Server
	coord  *change.Coordinator
	broker *pveBroker
	tp     *policy.TenantPolicy
}

func newPVERig(t *testing.T, mode runbook.Mode) pveRig {
	t.Helper()
	lab, err := pvelab.New(pvelab.Cluster{Local: "pve1", Nodes: []string{"pve1"},
		Guests: []pvelab.Guest{
			{VMID: 101, Name: "web-01", Node: "pve1", Kind: "qemu", Running: true, CPUs: 2, MemMB: 2048},
			{VMID: 9000, Name: pveTemplate, Node: "pve1", Kind: "qemu", Template: true, CloudInit: true, CPUs: 1, MemMB: 1024, DiskGB: 10},
		},
		Tokens: map[string]string{"admintwin@pve!ops=" + pveWriteTok: "admin", "admintwin@pve!ro=" + pveReadTok: "auditor"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := lab.Listen("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lab.Close() })
	host, port, _ := net.SplitHostPort(lab.Addr().String())
	p, _ := strconv.Atoi(port)

	inv := inventory.NewStore()
	if err := inv.Put(inventory.Asset{ID: pveAssetID, TenantID: tenantA, Name: "pve1", Type: "hypervisor", Environment: "production",
		Criticality: "high", DataClass: "internal", Owner: "platform", Verified: true, Attributes: map[string]string{"platform": "proxmox_ve"},
		Connection: &inventory.Connection{Method: hypervisor.Method, Address: host, Port: p, CredentialRef: pveCredRef}}); err != nil {
		t.Fatal(err)
	}
	set := New(Config{Inventory: inv, Credentials: pveCreds{ca: lab.CACert()}, FactTimeout: 5 * time.Second,
		Proxmox: hypervisor.Options{TaskPoll: 5 * time.Millisecond}})
	broker := &pveBroker{ca: lab.CACert()}
	ks := killswitch.New()
	gw := &gateway.Gateway{Engines: set.Engines(), Facts: set.Facts(), Broker: broker, Evidence: evidence.NewStore(), Kill: ks}
	now := time.Now()
	// Даже самый «свободный» режим: autonomous и runbook в списке autonomous_medium_runbooks.
	tp := &policy.TenantPolicy{ID: "p", TenantID: tenantA, Mode: mode, AutonomousMediumRunbooks: []string{"proxmox.vm.create"},
		MaintenanceWindows: []policy.Window{{Start: now.Add(-time.Hour), End: now.Add(time.Hour)}}}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	c := change.New(catalog(t), inv, policy.Builtin{}, func(string) (policy.TenantPolicy, bool) { return *tp, true }, gw,
		audit.New(audit.NewMemoryKeys(), priv), ks)
	return pveRig{lab: lab, coord: c, broker: broker, tp: tp}
}

var (
	pveAgent   = identity.Actor{ID: "devops-engineer", Kind: identity.KindAIAgent, TenantID: tenantA, Roles: []identity.Role{identity.RoleAIAgent}}
	pveManager = identity.Actor{ID: "mgr-1", Kind: identity.KindUser, TenantID: tenantA, Roles: []identity.Role{identity.RoleITManager}, MFA: true}
)

func pveParams() map[string]any {
	return map[string]any{"name": pveNewVMName, "template": pveTemplate, "cores": float64(2), "memory_mb": float64(2048),
		"disk_gb": float64(16), "bridge": "vmbr0", "ip": "dhcp", "ci_user": "ops"}
}

func waitChange(t *testing.T, c *change.Coordinator, id string) *change.ChangeRequest {
	t.Helper()
	c.Wait()
	cr, ok := c.Get(tenantA, id)
	if !ok {
		t.Fatal("change not found")
	}
	return cr
}

func TestProxmoxVMCreateRunbookRequiresApprovalThenExecutes(t *testing.T) {
	for _, mode := range []runbook.Mode{runbook.ModeOperator, runbook.ModeAutonomous} {
		t.Run(string(mode), func(t *testing.T) {
			r := newPVERig(t, mode)
			cr, err := r.coord.Propose(pveAgent, change.ProposeInput{RunbookID: "proxmox.vm.create", AssetID: pveAssetID,
				Params: pveParams(), Reason: "agent request: new VM for the app"})
			if err != nil {
				t.Fatal(err)
			}
			cr = waitChange(t, r.coord, cr.ID)
			if cr.Status != change.WaitingApproval || cr.Policy == nil || cr.Policy.RequiredApprovals < 1 {
				t.Fatalf("medium-risk VM creation must wait for a human approval (mode %s): %s %+v", mode, cr.Status, cr.Policy)
			}
			if w := r.lab.Writes(); len(w) != 0 {
				t.Fatalf("nothing may be written before approval: %+v", w)
			}
			// Агент не может согласовать собственное предложение.
			if _, err := r.coord.Decide(pveAgent, cr.ID, approval.Approve, "self"); err == nil {
				t.Fatal("AI agent must not approve")
			}
			if _, err := r.coord.Decide(pveManager, cr.ID, approval.Approve, "ok"); err != nil {
				t.Fatal(err)
			}
			cr = waitChange(t, r.coord, cr.ID)
			if len(cr.Executions) != 1 || cr.Executions[0].Result == nil {
				t.Fatalf("one execution expected: %+v", cr.Executions)
			}
			res := cr.Executions[0].Result
			if res.Status != gateway.StatusVerified || cr.Status != change.Closed {
				t.Fatalf("status %s / %s, steps %+v\n%s", cr.Status, res.Status, res.Steps, res.Stdout)
			}
			var p hypervisor.VMPlan
			if err := json.Unmarshal([]byte(res.Stdout), &p); err != nil || p.VMID == 0 || p.Status != "running" {
				t.Fatalf("evidence must carry the new vmid: %v %s", err, res.Stdout)
			}
			g, ok := r.lab.Guest(p.VMID)
			if !ok || g.Name != pveNewVMName || !g.Running || g.DiskGB != 16 {
				t.Fatalf("created VM: %+v", g)
			}
			steps := map[string]gateway.StepResult{}
			for _, s := range res.Steps {
				steps[s.Name] = s
			}
			if s := steps["proxmox_vm_present"]; !s.OK || s.Skipped || !strings.Contains(s.Detail, "running") {
				t.Fatalf("post_check proxmox_vm_present: %+v", s)
			}
			if s := steps["proxmox_vm_guest_ip"]; !s.OK || !s.Skipped {
				t.Fatalf("guest IP check is best effort (agent not reporting yet): %+v", s)
			}
			raw, _ := json.Marshal(cr)
			for _, sec := range []string{pveWriteTok, pveReadTok} {
				if strings.Contains(string(raw)+res.Stdout+res.Stderr, sec) {
					t.Fatalf("secret %q leaked into the change record", sec)
				}
			}
			if r.broker.revoked != 1 {
				t.Fatalf("lease must be revoked: %d", r.broker.revoked)
			}
		})
	}
}

func TestProxmoxVMCreateAdvisorIsProposalOnly(t *testing.T) {
	r := newPVERig(t, runbook.ModeAdvisor)
	cr, err := r.coord.Propose(pveAgent, change.ProposeInput{RunbookID: "proxmox.vm.create", AssetID: pveAssetID, Params: pveParams(), Reason: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if cr = waitChange(t, r.coord, cr.ID); cr.Status != change.Proposed || len(r.lab.Writes()) != 0 {
		t.Fatalf("advisor: %s, writes %d", cr.Status, len(r.lab.Writes()))
	}
}

func TestProxmoxVMCreateDryRunChangeWritesNothing(t *testing.T) {
	r := newPVERig(t, runbook.ModeOperator)
	cr, err := r.coord.Propose(pveAgent, change.ProposeInput{RunbookID: "proxmox.vm.create", AssetID: pveAssetID, Params: pveParams(), Reason: "plan", DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.coord.Decide(pveManager, cr.ID, approval.Approve, "ok"); err != nil {
		t.Fatal(err)
	}
	cr = waitChange(t, r.coord, cr.ID)
	if len(cr.Executions) != 1 || cr.Executions[0].Result.Status != gateway.StatusDryRun {
		t.Fatalf("dry run: %+v", cr.Executions)
	}
	if w := r.lab.Writes(); len(w) != 0 {
		t.Fatalf("dry run must not write: %+v", w)
	}
}

func TestProxmoxVMCreateRejectsBadParamsAtProposal(t *testing.T) {
	r := newPVERig(t, runbook.ModeOperator)
	for name, mod := range map[string]func(map[string]any){
		"bad_name":    func(p map[string]any) { p["name"] = "Bad_Name" },
		"cores_range": func(p map[string]any) { p["cores"] = float64(128) },
		"bad_bridge":  func(p map[string]any) { p["bridge"] = "eth0; reboot" },
		"bad_ssh_key": func(p map[string]any) { p["ssh_public_key"] = "ssh-dss AAAA not-a-key" },
		"unknown":     func(p map[string]any) { p["password"] = "x" },
		"bad_iso":     func(p map[string]any) { p["iso"] = "local:iso/a b.iso,media=disk" },
		"bad_os_type": func(p map[string]any) { p["os_type"] = "win12" },
	} {
		p := pveParams()
		mod(p)
		if _, err := r.coord.Propose(pveAgent, change.ProposeInput{RunbookID: "proxmox.vm.create", AssetID: pveAssetID, Params: p, Reason: "x"}); err == nil {
			t.Errorf("%s: must be rejected at proposal", name)
		}
	}
}

// Установка с ISO: тот же путь согласования; пустая ВМ с ISO в ide2 создаётся после одобрения человеком.
func TestProxmoxVMCreateFromISORunbook(t *testing.T) {
	r := newPVERig(t, runbook.ModeOperator)
	params := map[string]any{"name": pveNewVMName, "iso": "local:iso/ubuntu-24.04-live-server-amd64.iso", "cores": float64(2),
		"memory_mb": float64(2048), "disk_gb": float64(24), "bridge": "vmbr0"}
	cr, err := r.coord.Propose(pveAgent, change.ProposeInput{RunbookID: "proxmox.vm.create", AssetID: pveAssetID, Params: params, Reason: "install from ISO"})
	if err != nil {
		t.Fatal(err)
	}
	if cr = waitChange(t, r.coord, cr.ID); cr.Status != change.WaitingApproval || len(r.lab.Writes()) != 0 {
		t.Fatalf("ISO install must wait for approval without writes: %s", cr.Status)
	}
	if _, err := r.coord.Decide(pveManager, cr.ID, approval.Approve, "ok"); err != nil {
		t.Fatal(err)
	}
	cr = waitChange(t, r.coord, cr.ID)
	res := cr.Executions[0].Result
	if res.Status != gateway.StatusVerified || cr.Status != change.Closed {
		t.Fatalf("status %s / %s, steps %+v\n%s", cr.Status, res.Status, res.Steps, res.Stdout)
	}
	var p hypervisor.VMPlan
	if err := json.Unmarshal([]byte(res.Stdout), &p); err != nil || p.Source != "iso" || p.OSType != "l26" || p.Storage != "local-lvm" {
		t.Fatalf("plan: %v %s", err, res.Stdout)
	}
	g, ok := r.lab.Guest(p.VMID)
	if !ok || g.Name != pveNewVMName || !g.Running || g.DiskGB != 24 || g.Config["ide2"] != "local:iso/ubuntu-24.04-live-server-amd64.iso,media=cdrom" {
		t.Fatalf("created VM: %+v", g)
	}
}
