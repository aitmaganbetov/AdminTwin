package discovery_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/aitmaganbetov/admintwin/pkg/problem"
	"github.com/aitmaganbetov/admintwin/services/audit"
	evidence "github.com/aitmaganbetov/admintwin/services/compliance-evidence"
	"github.com/aitmaganbetov/admintwin/services/discovery"
	"github.com/aitmaganbetov/admintwin/services/inventory"
)

// switchable — сборщик, результат которого можно менять между заданиями.
type switchable struct {
	method string
	obs    map[string]discovery.Observation
	err    error
}

func (s *switchable) Method() string { return s.method }
func (s *switchable) Collect(_ context.Context, t discovery.Target, _ discovery.Credential) (discovery.Observation, error) {
	if s.err != nil {
		return discovery.Observation{}, s.err
	}
	o, ok := s.obs[t.Address]
	if !ok {
		return discovery.Observation{}, errors.New("ssh: connect failed: connection refused")
	}
	return o, nil
}

func runJob(t *testing.T, svc *discovery.Service, sc *discovery.Scope, tg discovery.TargetInput) *discovery.Job {
	t.Helper()
	job, err := svc.CreateJob(context.Background(), admin1, discovery.JobInput{ScopeID: sc.ID, Targets: []discovery.TargetInput{tg}, ConnectionID: "c0000000-0000-4000-8000-000000000001"})
	if err != nil {
		t.Fatal(err)
	}
	svc.Wait()
	j, _ := svc.GetJob(admin1, job.ID)
	return j
}

// Один сервер из двух источников: ВМ из гипервизора и Linux-хост по SSH (совпадает IP гостевой ОС) —
// одна запись CMDB с двумя источниками; связь «ВМ → гипервизор» и классификация сохраняются; повторное
// обнаружение не создаёт дублей и обновляет состояние связи.
func TestSameServerFromTwoSourcesIsOneRecord(t *testing.T) {
	inv := inventory.NewStore()
	pve := &switchable{method: "proxmox_api", obs: map[string]discovery.Observation{"10.0.0.5": {Confidence: 0.95,
		Assets: []inventory.Asset{
			{Name: "pve1", Type: "hypervisor", Attributes: map[string]string{"platform": "proxmox_ve"}},
			{Name: "web-01", Type: "vm", Attributes: map[string]string{"vmid": "101", "power_state": "running", "guest_ip": "10.0.0.21"}},
			{Name: "db-01", Type: "vm", Attributes: map[string]string{"vmid": "102", "power_state": "stopped"}},
		},
		Dependencies: []discovery.ObservedDependency{
			{SourceName: "web-01", TargetName: "pve1", RelationType: inventory.RelationRunsOn, Confidence: 1},
			{SourceName: "db-01", TargetName: "pve1", RelationType: inventory.RelationRunsOn, Confidence: 1},
		}}}}
	ssh := &switchable{method: "ssh", obs: map[string]discovery.Observation{"10.0.0.21": {Confidence: 0.9,
		Assets: []inventory.Asset{{Name: "web-01.lab.local", Type: "linux_host", Objects: map[string][]string{"systemd_unit": {"nginx.service"}}}}}}}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	svc := discovery.New(discovery.NewMemoryRepo(), inv, audit.New(audit.NewMemoryKeys(), priv), evidence.NewStore(), fakeCreds{}, discovery.Config{}, pve, ssh)
	in := scopeIn("10.0.0.0/24")
	in.Methods = []string{"ssh", "proxmox_api"}
	sc := activeFixtureScope(t, svc, in)

	runJob(t, svc, sc, discovery.TargetInput{Address: "10.0.0.5", Method: "proxmox_api", Port: 8006, CredentialRef: "kv/x"})
	list := inv.List(tA)
	if len(list) != 3 {
		t.Fatalf("hypervisor + 2 VMs expected, got %d", len(list))
	}
	var vm inventory.Asset
	for _, a := range list {
		if a.Name == "web-01" {
			vm = a
		}
	}
	if vm.Type != "vm" || vm.Connection != nil || vm.Attributes["guest_ip"] != "10.0.0.21" {
		t.Fatalf("vm without guest access: %+v", vm)
	}
	// Человек классифицирует ВМ — discovery не должен это стирать.
	vm.Environment, vm.Owner, vm.Criticality, vm.DataClass = "production", "web-team", "high", "internal"
	_ = inv.Put(vm)

	j := runJob(t, svc, sc, discovery.TargetInput{Address: "10.0.0.21", Method: "ssh", Port: 22, CredentialRef: "kv/x", HostKey: "ssh-ed25519 AAAA"})
	if len(j.Findings) != 1 || j.Findings[0].MergedInto != "address" || j.Findings[0].AssetID != vm.ID || !j.Findings[0].Applied {
		t.Fatalf("ssh host must merge into the VM by guest IP: %+v", j.Findings)
	}
	if n := len(inv.List(tA)); n != 3 {
		t.Fatalf("no duplicate expected, got %d assets", n)
	}
	got, _ := inv.Get(tA, vm.ID)
	if got.Type != "vm" || got.Name != "web-01" || got.Connection == nil || got.Connection.Method != "ssh" || got.Environment != "production" ||
		!got.HasObject("systemd_unit", "nginx.service") || got.Attributes["vmid"] != "101" {
		t.Fatalf("merged record: %+v", got)
	}
	if len(got.Sources) != 2 || got.Health == nil || got.Health.State != inventory.ConnOK || got.Health.LastSuccessAt == nil {
		t.Fatalf("sources/health: %+v %+v", got.Sources, got.Health)
	}
	runsOn := 0
	for _, d := range inv.Dependencies(tA) {
		if d.Source == vm.ID && d.RelationType == inventory.RelationRunsOn {
			runsOn++
		}
	}
	if runsOn != 1 {
		t.Fatalf("vm must keep exactly one runs_on edge: %d", runsOn)
	}

	// Повторное обнаружение через гипервизор: без дублей, связи не множатся, запись помнит оба источника.
	j = runJob(t, svc, sc, discovery.TargetInput{Address: "10.0.0.5", Method: "proxmox_api", Port: 8006, CredentialRef: "kv/x"})
	if n := len(inv.List(tA)); n != 3 {
		t.Fatalf("rediscovery created duplicates: %d", n)
	}
	if n := len(inv.Dependencies(tA)); n != 2 {
		t.Fatalf("rediscovery duplicated relations: %d", n)
	}
	got, _ = inv.Get(tA, vm.ID)
	if got.Connection == nil || got.Connection.Method != "ssh" || len(got.Sources) != 2 {
		t.Fatalf("rediscovery lost guest access or sources: %+v", got)
	}

	// Ошибка связи: класс сохраняется у объекта, время последнего успеха — прежнее.
	ssh.err = errors.New("ssh: authentication failed")
	j = runJob(t, svc, sc, discovery.TargetInput{Address: "10.0.0.21", Method: "ssh", Port: 22, CredentialRef: "kv/x", HostKey: "ssh-ed25519 AAAA"})
	if j.Results[0].ErrorClass != inventory.ConnAuth || j.Results[0].Hint == "" {
		t.Fatalf("result class: %+v", j.Results[0])
	}
	got, _ = inv.Get(tA, vm.ID)
	if got.Health.State != inventory.ConnAuth || got.Health.LastSuccessAt == nil {
		t.Fatalf("health after failure: %+v", got.Health)
	}
}

// Предпросмотр: реальный вызов сборщика без записи в CMDB; ошибки классифицированы; scope обязателен.
func TestPreviewDoesNotWriteCMDB(t *testing.T) {
	inv := inventory.NewStore()
	ssh := &switchable{method: "ssh", obs: map[string]discovery.Observation{"10.0.0.30": {Confidence: 0.9,
		Assets: []inventory.Asset{{Name: "new-host", Type: "linux_host"}}}}}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	svc := discovery.New(discovery.NewMemoryRepo(), inv, audit.New(audit.NewMemoryKeys(), priv), evidence.NewStore(), fakeCreds{}, discovery.Config{}, ssh)
	sc := activeFixtureScope(t, svc, scopeIn("10.0.0.0/24"))
	pr, err := svc.Preview(context.Background(), engineer, sc.ID, discovery.TargetInput{Address: "10.0.0.30", Method: "ssh", CredentialRef: "kv/x", HostKey: "k"})
	if err != nil || pr.Result.Status != "ok" || len(pr.Findings) != 1 || pr.Findings[0].Change != discovery.FindingNew {
		t.Fatalf("preview: %v %+v", err, pr)
	}
	if len(inv.List(tA)) != 0 {
		t.Fatal("preview must not write to CMDB")
	}
	pr, _ = svc.Preview(context.Background(), engineer, sc.ID, discovery.TargetInput{Address: "10.0.0.31", Method: "ssh", CredentialRef: "kv/x", HostKey: "k"})
	if pr.Result.Status != "error" || pr.Result.ErrorClass != inventory.ConnNetwork {
		t.Fatalf("network error class: %+v", pr.Result)
	}
	if _, err := svc.Preview(context.Background(), engineer, sc.ID, discovery.TargetInput{Address: "10.0.1.30", Method: "ssh", CredentialRef: "kv/x"}); !problem.Is(err, problem.PolicyDenied) {
		t.Fatalf("outside scope: %v", err)
	}
	if _, err := svc.Preview(context.Background(), operator, sc.ID, discovery.TargetInput{Address: "10.0.0.30", Method: "ssh", CredentialRef: "kv/x"}); !problem.Is(err, problem.Forbidden) {
		t.Fatalf("operator: %v", err)
	}
	// Собственный профиль инициатора разрешён вне CredentialRefs scope; чужой — нет.
	svc.CredentialAllowed = func(_, actor, ref string) bool { return actor == engineer.Ref() && ref == "kv/data/own" }
	if _, err := svc.Preview(context.Background(), engineer, sc.ID, discovery.TargetInput{Address: "10.0.0.30", Method: "ssh", CredentialRef: "kv/data/own", HostKey: "k"}); err != nil {
		t.Fatalf("own profile: %v", err)
	}
	if _, err := svc.Preview(context.Background(), admin1, sc.ID, discovery.TargetInput{Address: "10.0.0.30", Method: "ssh", CredentialRef: "kv/data/own", HostKey: "k"}); !problem.Is(err, problem.PolicyDenied) {
		t.Fatalf("someone else's profile: %v", err)
	}
}

func activeFixtureScope(t *testing.T, svc *discovery.Service, in discovery.ScopeInput) *discovery.Scope {
	t.Helper()
	in.ValidUntil = time.Now().Add(24 * time.Hour)
	sc, err := svc.CreateScope(admin1, in)
	if err != nil {
		t.Fatal(err)
	}
	if sc, err = svc.ApproveScope(admin2, sc.ID); err != nil {
		t.Fatal(err)
	}
	return sc
}
