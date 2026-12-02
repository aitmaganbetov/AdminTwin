package hypervisor_test

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"net"
	"strconv"
	"strings"
	"testing"

	"github.com/aitmaganbetov/admintwin/connectors/hypervisor"
	"github.com/aitmaganbetov/admintwin/connectors/hypervisor/pvelab"
	"github.com/aitmaganbetov/admintwin/services/discovery"
	"github.com/aitmaganbetov/admintwin/services/inventory"
)

const tenant = "11111111-1111-4111-8111-111111111111"

func lab(t *testing.T) (*pvelab.Server, string, int) {
	t.Helper()
	s, err := pvelab.New(pvelab.Cluster{Local: "pve1", Nodes: []string{"pve2", "pve1"},
		Guests: []pvelab.Guest{
			{VMID: 101, Name: "web-01", Node: "pve1", Kind: "qemu", Running: true, CPUs: 2, MemMB: 4096, GuestIPs: []string{"10.0.0.21"}},
			{VMID: 102, Name: "db-01", Node: "pve2", Kind: "qemu", Running: false, CPUs: 4, MemMB: 8192},
			{VMID: 201, Name: "web-01", Node: "pve2", Kind: "lxc", Running: true, CPUs: 1, MemMB: 512},
		},
		Tokens: map[string]string{"admintwin@pve!ro=good": "auditor", "nobody@pve!ro=noperm": "none"},
		Users: map[string]pvelab.User{"admintwin@pve": {Password: "pw", Role: "auditor"}, "nobody@pve": {Password: "pw2", Role: "none"},
			"root@pam": {Password: "rootpw", Role: "auditor"}, "tfa@pve": {Password: "pw3", Role: "auditor", TFA: true}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Listen("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	host, port, _ := net.SplitHostPort(s.Addr().String())
	p, _ := strconv.Atoi(port)
	return s, host, p
}

func TestCollectNodesVMsAndRelations(t *testing.T) {
	s, host, port := lab(t)
	c := hypervisor.New(hypervisor.Options{}).Collector()
	obs, err := c.Collect(context.Background(), discovery.Target{TenantID: tenant, Address: host, Port: port, Method: hypervisor.Method},
		discovery.Credential{Username: "admintwin@pve!ro", Token: "good", CACert: s.CACert()})
	if err != nil {
		t.Fatal(err)
	}
	if len(obs.Assets) != 5 || obs.Assets[0].Name != "pve1" || obs.Assets[0].Type != "hypervisor" {
		t.Fatalf("connected node must be first: %+v", obs.Assets)
	}
	byName := map[string]inventory.Asset{}
	for _, a := range obs.Assets {
		byName[a.Name] = a
	}
	web := byName["web-01"]
	if web.Type != "vm" || web.Attributes["vmid"] != "101" || web.Attributes["power_state"] != "running" ||
		web.Attributes["guest_ip"] != "10.0.0.21" || web.Attributes["guest_agent"] != "ok" {
		t.Fatalf("vm attributes: %+v", web.Attributes)
	}
	if db := byName["db-01"]; db.Attributes["power_state"] != "stopped" || db.Attributes["guest_agent"] != "not_checked" {
		t.Fatalf("stopped vm: %+v", db.Attributes)
	}
	if _, ok := byName["web-01 (vmid 201)"]; !ok {
		t.Fatal("duplicate VM names in a cluster must be disambiguated by vmid")
	}
	runsOn := 0
	for _, d := range obs.Dependencies {
		if d.RelationType == inventory.RelationRunsOn {
			runsOn++
		}
	}
	if runsOn != 3 {
		t.Fatalf("every guest must be linked to its node: %d", runsOn)
	}
}

func TestErrorsAreClassified(t *testing.T) {
	s, host, port := lab(t)
	c := hypervisor.New(hypervisor.Options{}).Collector()
	tg := discovery.Target{TenantID: tenant, Address: host, Port: port, Method: hypervisor.Method}
	cases := map[string]struct {
		cred discovery.Credential
		want string
	}{
		"bad token":     {discovery.Credential{Token: "admintwin@pve!ro=wrong", CACert: s.CACert()}, inventory.ConnAuth},
		"no privileges": {discovery.Credential{Token: "nobody@pve!ro=noperm", CACert: s.CACert()}, inventory.ConnPermission},
		"untrusted tls": {discovery.Credential{Token: "admintwin@pve!ro=good"}, inventory.ConnTLS},
	}
	for name, tc := range cases {
		_, err := c.Collect(context.Background(), tg, tc.cred)
		if got := discovery.Classify(err); got != tc.want {
			t.Fatalf("%s: class %s, want %s (%v)", name, got, tc.want, err)
		}
	}
	// Закрытый порт — сеть.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	_, p, _ := net.SplitHostPort(ln.Addr().String())
	_ = ln.Close()
	pp, _ := strconv.Atoi(p)
	_, err := c.Collect(context.Background(), discovery.Target{TenantID: tenant, Address: "127.0.0.1", Port: pp}, discovery.Credential{Token: "a@b!c=d"})
	if got := discovery.Classify(err); got != inventory.ConnNetwork {
		t.Fatalf("closed port: %s (%v)", got, err)
	}
}

// Вход по логину и паролю (тикет PVEAuthCookie): сбор работает, ошибки различаются.
func TestPasswordLogin(t *testing.T) {
	s, host, port := lab(t)
	c := hypervisor.New(hypervisor.Options{}).Collector()
	tg := discovery.Target{TenantID: tenant, Address: host, Port: port, Method: hypervisor.Method}
	obs, err := c.Collect(context.Background(), tg, discovery.Credential{Username: "admintwin@pve", Password: "pw", CACert: s.CACert()})
	if err != nil {
		t.Fatal(err)
	}
	vms := 0
	for _, a := range obs.Assets {
		if a.Type == "vm" {
			vms++
		}
	}
	if vms != 3 {
		t.Fatalf("vms via password login: %d", vms)
	}
	// Без realm подставляется pam.
	if _, err := c.Collect(context.Background(), tg, discovery.Credential{Username: "root", Password: "rootpw", CACert: s.CACert()}); err != nil {
		t.Fatalf("user without realm: %v", err)
	}
	cases := map[string]struct {
		cred discovery.Credential
		want string
	}{
		"wrong password": {discovery.Credential{Username: "admintwin@pve", Password: "bad", CACert: s.CACert()}, inventory.ConnAuth},
		"no privileges":  {discovery.Credential{Username: "nobody@pve", Password: "pw2", CACert: s.CACert()}, inventory.ConnPermission},
		"2fa enabled":    {discovery.Credential{Username: "tfa@pve", Password: "pw3", CACert: s.CACert()}, inventory.ConnAuth},
	}
	for name, tc := range cases {
		_, err := c.Collect(context.Background(), tg, tc.cred)
		if got := discovery.Classify(err); got != tc.want {
			t.Fatalf("%s: class %s, want %s (%v)", name, got, tc.want, err)
		}
		if err != nil && (strings.Contains(err.Error(), "pw") || strings.Contains(err.Error(), "bad")) {
			t.Fatalf("%s: error leaks the password: %v", name, err)
		}
	}
}

// Закреплённый отпечаток сертификата заменяет CA: верный — сбор работает без CA, неверный — ошибка TLS.
func TestPinnedCertificateFingerprint(t *testing.T) {
	_, host, port := lab(t)
	conn, err := tls.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(port)), &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // тест
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(conn.ConnectionState().PeerCertificates[0].Raw)
	_ = conn.Close()
	fp := discovery.FormatFingerprint(hex.EncodeToString(sum[:]))
	c := hypervisor.New(hypervisor.Options{}).Collector()
	cred := discovery.Credential{Token: "admintwin@pve!ro=good"} // без CA
	tg := discovery.Target{TenantID: tenant, Address: host, Port: port, Method: hypervisor.Method, TLSFingerprint: fp}
	if _, err := c.Collect(context.Background(), tg, cred); err != nil {
		t.Fatalf("pinned fingerprint: %v", err)
	}
	tg.TLSFingerprint = strings.Repeat("ab", 32)
	_, err = c.Collect(context.Background(), tg, cred)
	if got := discovery.Classify(err); got != inventory.ConnTLS || !strings.Contains(err.Error(), "fingerprint mismatch") {
		t.Fatalf("wrong fingerprint: %s (%v)", got, err)
	}
}

// Справочники для формы и параметров proxmox.vm.create: шаблоны, мосты, хранилища образов и узлы —
// объекты актива узла; шаблон не становится активом vm.
func TestCollectProvisioningReferences(t *testing.T) {
	s, err := pvelab.New(pvelab.Cluster{Local: "pve1", Nodes: []string{"pve1", "pve2"},
		Guests: []pvelab.Guest{
			{VMID: 101, Name: "web-01", Node: "pve1", Kind: "qemu", Running: true, CPUs: 2, MemMB: 2048},
			{VMID: 9000, Name: "ubuntu-24.04-cloud", Node: "pve1", Kind: "qemu", Template: true, CloudInit: true, CPUs: 2, MemMB: 2048},
			{VMID: 9001, Name: "debian-12-cloud", Node: "pve2", Kind: "qemu", Template: true, CloudInit: true, CPUs: 2, MemMB: 2048},
		},
		Bridges:  map[string][]string{"pve1": {"vmbr1", "vmbr0"}},
		Storages: map[string][]pvelab.Storage{"pve1": {{ID: "local-lvm", Content: "images,rootdir", TotalGB: 100, AvailGB: 50}, {ID: "local", Content: "iso,backup", TotalGB: 10, AvailGB: 5},
			{ID: "isos", Content: "iso", TotalGB: 10, AvailGB: 5}}},
		// Образы ISO: недопустимые для параметра iso (пробел, запятая) в справочник не попадают;
		// образ хранилища, которого нет на узле, не виден.
		ISOs: map[string][]string{"pve1": {"local:iso/ubuntu-24.04-live-server-amd64.iso", "isos:iso/Win11_x64.iso",
			"local:iso/bad name.iso", "local:iso/a,b.iso", "ghost:iso/x.iso"}},
		Tokens: map[string]string{"admintwin@pve!ro=good": "auditor"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Listen("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	host, port, _ := net.SplitHostPort(s.Addr().String())
	p, _ := strconv.Atoi(port)
	obs, err := hypervisor.New(hypervisor.Options{}).Collector().Collect(context.Background(),
		discovery.Target{TenantID: tenant, Address: host, Port: p, Method: hypervisor.Method},
		discovery.Credential{Username: "admintwin@pve!ro", Token: "good", CACert: s.CACert()})
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]inventory.Asset{}
	for _, a := range obs.Assets {
		byName[a.Name] = a
	}
	if _, ok := byName["ubuntu-24.04-cloud"]; ok {
		t.Fatal("a template must not become a vm asset")
	}
	o := byName["pve1"].Objects
	want := map[string]string{"vm_template": "ubuntu-24.04-cloud", "bridge": "vmbr0,vmbr1", "storage": "local-lvm", "node": "pve1,pve2",
		"iso": "isos:iso/Win11_x64.iso,local:iso/ubuntu-24.04-live-server-amd64.iso"}
	for kind, v := range want {
		if got := strings.Join(o[kind], ","); got != v {
			t.Fatalf("pve1 objects[%s] = %q, want %q (all: %v)", kind, got, v, o)
		}
	}
	if got := strings.Join(byName["pve2"].Objects["vm_template"], ","); got != "debian-12-cloud" {
		t.Fatalf("templates are per node: %q", got)
	}
	// pve2 — хранилища и ISO по умолчанию эмулятора (local с двумя образами).
	if got := strings.Join(byName["pve2"].Objects["iso"], ","); got != "local:iso/Win11_x64.iso,local:iso/ubuntu-24.04-live-server-amd64.iso" {
		t.Fatalf("ISO images are per node: %q", got)
	}
}
