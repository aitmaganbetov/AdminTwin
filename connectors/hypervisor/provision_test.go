package hypervisor_test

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

	"golang.org/x/crypto/ssh"

	"github.com/aitmaganbetov/admintwin/connectors/hypervisor"
	"github.com/aitmaganbetov/admintwin/connectors/hypervisor/pvelab"
	gateway "github.com/aitmaganbetov/admintwin/services/execution-gateway"
	"github.com/aitmaganbetov/admintwin/services/inventory"
)

const (
	writerToken = "admintwin@pve!ops=writer-secret-xyz"
	writerPass  = "ops-pass-secret-123"
)

// provLab — кластер из двух узлов: шаблон с cloud-init, обычная ВМ, шаблон без cloud-init.
func provLab(t *testing.T) (*pvelab.Server, *inventory.Connection) {
	t.Helper()
	s, err := pvelab.New(pvelab.Cluster{Local: "pve1", Nodes: []string{"pve1", "pve2"},
		Guests: []pvelab.Guest{
			{VMID: 101, Name: "web-01", Node: "pve1", Kind: "qemu", Running: true, CPUs: 2, MemMB: 4096, GuestIPs: []string{"10.0.0.21"}},
			{VMID: 102, Name: "db-01", Node: "pve2", Kind: "qemu", CPUs: 4, MemMB: 8192},
			{VMID: 9000, Name: "ubuntu-24.04-cloud", Node: "pve1", Kind: "qemu", Template: true, CloudInit: true, CPUs: 1, MemMB: 1024, DiskGB: 10},
			{VMID: 9001, Name: "plain-vm", Node: "pve1", Kind: "qemu", CloudInit: true, CPUs: 1, MemMB: 1024},
			{VMID: 9002, Name: "no-ci-tpl", Node: "pve1", Kind: "qemu", Template: true, CPUs: 1, MemMB: 1024},
		},
		Tokens:   map[string]string{writerToken: "admin", "admintwin@pve!ro=good": "auditor"},
		Users:    map[string]pvelab.User{"ops@pve": {Password: writerPass, Role: "admin"}},
		Capacity: map[string]pvelab.NodeCapacity{"pve1": {MemTotalMB: 16384, MemFreeMB: 4096}},
		Bridges:  map[string][]string{"pve1": {"vmbr0", "vmbr1"}, "pve2": {"vmbr0"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Listen("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	host, port, _ := net.SplitHostPort(s.Addr().String())
	p, _ := strconv.Atoi(port)
	return s, &inventory.Connection{Method: hypervisor.Method, Address: host, Port: p}
}

func sshKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) + " ops+lab@admintwin"
}

func tokenCred(s *pvelab.Server) gateway.Credential {
	return gateway.Credential{Username: "admintwin@pve!ops", Token: "writer-secret-xyz", CACert: s.CACert()}
}

// Эталонный вектор SHA-512 crypt (Drepper): пароль "Hello world!", соль "saltstring".
const testPassHash = "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"

func baseParams(t *testing.T) map[string]any {
	return map[string]any{"name": "app-01", "template": "ubuntu-24.04-cloud", "cores": int64(4), "memory_mb": int64(2048),
		"disk_gb": int64(20), "bridge": "vmbr1", "ip": "10.0.0.15/24", "gateway": "10.0.0.1",
		"ssh_public_key": sshKey(t), "ci_user": "ops", "start": true,
		"ci_password_hash": testPassHash, "dns": "10.0.0.53 1.1.1.1"}
}

func execVM(t *testing.T, s *pvelab.Server, conn *inventory.Connection, cred gateway.Credential, params map[string]any, dry bool) (gateway.EngineResult, error) {
	t.Helper()
	eng := hypervisor.New(hypervisor.Options{TaskPoll: 5 * time.Millisecond, Timeout: 5 * time.Second}).ProvisionEngine()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res, err := eng.Execute(ctx, gateway.EngineRequest{TenantID: tenant, AssetID: "pve1-asset", Action: hypervisor.ActionVMCreate,
		Asset:  inventory.Asset{ID: "pve1-asset", Name: "pve1", Type: "hypervisor", Connection: conn},
		Params: params, DryRun: dry, Lease: gateway.Lease{Handle: "h", Credential: cred}})
	noSecrets(t, res, err)
	return res, err
}

// noSecrets — токен и пароль не попадают ни в stdout/stderr, ни в текст ошибки.
func noSecrets(t *testing.T, res gateway.EngineResult, err error) {
	t.Helper()
	all := res.Stdout + res.Stderr
	if err != nil {
		all += err.Error()
	}
	for _, sec := range []string{"writer-secret-xyz", writerPass, "PVEAPIToken", "PVEAuthCookie"} {
		if strings.Contains(all, sec) {
			t.Fatalf("secret %q leaked into the engine output: %s", sec, all)
		}
	}
}

func plan(t *testing.T, res gateway.EngineResult) hypervisor.VMPlan {
	t.Helper()
	var p hypervisor.VMPlan
	if err := json.Unmarshal([]byte(res.Stdout), &p); err != nil {
		t.Fatalf("engine stdout must be a JSON plan: %v: %q", err, res.Stdout)
	}
	return p
}

func byName(s *pvelab.Server, name string) (pvelab.Guest, bool) {
	for _, g := range s.Guests() {
		if g.Name == name {
			return g, true
		}
	}
	return pvelab.Guest{}, false
}

func TestVMCreateClonesConfiguresAndStarts(t *testing.T) {
	for _, tc := range []struct {
		name string
		cred func(*pvelab.Server) gateway.Credential
	}{
		{"api_token", tokenCred},
		{"password_with_csrf", func(s *pvelab.Server) gateway.Credential {
			return gateway.Credential{Username: "ops@pve", Password: writerPass, CACert: s.CACert()}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, conn := provLab(t)
			before := s.Guests()
			params := baseParams(t)
			res, err := execVM(t, s, conn, tc.cred(s), params, false)
			if err != nil {
				t.Fatalf("create: %v\n%s", err, res.Stdout)
			}
			p := plan(t, res)
			g, ok := byName(s, "app-01")
			if !ok || p.VMID != g.VMID || p.Status != "running" || p.Node != "pve1" || p.Template.VMID != 9000 {
				t.Fatalf("plan %+v, guest %+v", p, g)
			}
			if !g.Running || g.CPUs != 4 || g.MemMB != 2048 || g.DiskGB != 20 || g.Template {
				t.Fatalf("guest state: %+v", g)
			}
			c := g.Config
			if !strings.HasPrefix(c["net0"], "virtio=") || !strings.Contains(c["net0"], "bridge=vmbr1") || !strings.Contains(c["net0"], "firewall=1") {
				t.Fatalf("net0 must keep the model and options and switch the bridge: %q", c["net0"])
			}
			if c["ipconfig0"] != "ip=10.0.0.15/24,gw=10.0.0.1" || c["ciuser"] != "ops" || c["sshkeys"] != params["ssh_public_key"] {
				t.Fatalf("cloud-init config: ipconfig0=%q ciuser=%q sshkeys=%q", c["ipconfig0"], c["ciuser"], c["sshkeys"])
			}
			if !strings.Contains(c["scsi0"], "size=20G") || !strings.Contains(c["scsi0"], "vm-"+strconv.Itoa(g.VMID)+"-disk-0") {
				t.Fatalf("disk: %q", c["scsi0"])
			}
			if c["cipassword"] != testPassHash || c["nameserver"] != "10.0.0.53 1.1.1.1" {
				t.Fatalf("cloud-init password/dns: cipassword=%q nameserver=%q", c["cipassword"], c["nameserver"])
			}
			if !p.Password || p.DNS != "10.0.0.53 1.1.1.1" || strings.Contains(res.Stdout, "saltstring") {
				t.Fatalf("report must flag the password without the hash: %s", res.Stdout)
			}
			if p.SSHKey == "" || strings.Contains(res.Stdout, "AAAA") {
				t.Fatalf("report must carry the key fingerprint, not the key: %s", res.Stdout)
			}
			// Шаблон и прочие ВМ не изменены.
			for _, b := range before {
				a, _ := s.Guest(b.VMID)
				if a.Running != b.Running || a.Template != b.Template || len(a.Config) != len(b.Config) || a.Config["net0"] != b.Config["net0"] {
					t.Fatalf("VM %d was modified: %+v → %+v", b.VMID, b, a)
				}
			}
			for _, w := range s.Writes() {
				if w.Method == "DELETE" {
					t.Fatalf("successful run must not delete anything: %+v", w)
				}
			}
			// Факт для post_check (read-only учётка).
			st, err := hypervisor.New(hypervisor.Options{}).VMState(context.Background(), conn,
				gateway.Credential{Username: "admintwin@pve!ro", Token: "good", CACert: s.CACert()}, "app-01")
			if err != nil || !st.Exists || st.Status != "running" || st.VMID != g.VMID || st.GuestAgent != "unavailable" {
				t.Fatalf("vm state: %+v %v", st, err)
			}
			s.SetGuestIPs(g.VMID, "10.0.0.15")
			st, _ = hypervisor.New(hypervisor.Options{}).VMState(context.Background(), conn,
				gateway.Credential{Username: "admintwin@pve!ro", Token: "good", CACert: s.CACert()}, "app-01")
			if st.GuestAgent != "ok" || len(st.GuestIPs) != 1 || st.GuestIPs[0] != "10.0.0.15" {
				t.Fatalf("guest agent addresses: %+v", st)
			}
		})
	}
}

func TestVMCreateDryRunMakesNoWrites(t *testing.T) {
	s, conn := provLab(t)
	res, err := execVM(t, s, conn, tokenCred(s), baseParams(t), true)
	if err != nil {
		t.Fatalf("dry run: %v", err)
	}
	if w := s.Writes(); len(w) != 0 {
		t.Fatalf("dry run must not write: %+v", w)
	}
	p := plan(t, res)
	if !p.DryRun || p.Status != "planned" || p.VMID != 0 || p.DiskGB != 20 || p.TemplateGB != 10 || p.Storage != "local-lvm" || p.NetModel != "virtio" {
		t.Fatalf("plan: %+v", p)
	}
	for _, c := range p.Checks {
		if !c.OK {
			t.Fatalf("check %s failed: %s", c.Name, c.Detail)
		}
	}
	if _, ok := byName(s, "app-01"); ok {
		t.Fatal("dry run created a VM")
	}
}

func TestVMCreateValidationRefusesWithoutWrites(t *testing.T) {
	for _, tc := range []struct {
		name  string
		mod   func(map[string]any)
		check string
	}{
		{"template_missing", func(p map[string]any) { p["template"] = "debian-13-cloud" }, "template_exists"},
		{"not_a_template", func(p map[string]any) { p["template"] = "9001" }, "is not a template"},
		{"template_without_cloud_init", func(p map[string]any) { p["template"] = "no-ci-tpl" }, "template_cloud_init"},
		{"duplicate_name", func(p map[string]any) { p["name"] = "db-01" }, "name_unique"},
		{"insufficient_memory", func(p map[string]any) { p["memory_mb"] = int64(8192) }, "node_memory"},
		{"bridge_missing", func(p map[string]any) { p["bridge"] = "vmbr7" }, "bridge_exists"},
		{"disk_shrink", func(p map[string]any) { p["disk_gb"] = int64(5) }, "disk_grow_only"},
		{"storage_missing", func(p map[string]any) { p["storage"] = "ceph-fast" }, "storage_capacity"},
		{"storage_too_small", func(p map[string]any) { p["disk_gb"] = int64(4000) }, "storage_capacity"},
		{"unknown_node", func(p map[string]any) { p["node"] = "pve9" }, "node_exists"},
		{"static_ip_without_gateway", func(p map[string]any) { delete(p, "gateway") }, "gateway is required"},
		{"gateway_outside_subnet", func(p map[string]any) { p["gateway"] = "10.0.1.1" }, "inside the ip subnet"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, dry := range []bool{true, false} {
				s, conn := provLab(t)
				p := baseParams(t)
				tc.mod(p)
				res, err := execVM(t, s, conn, tokenCred(s), p, dry)
				if err == nil || !strings.Contains(err.Error(), tc.check) {
					t.Fatalf("dry=%v: want refusal with %q, got %v\n%s", dry, tc.check, err, res.Stdout)
				}
				if w := s.Writes(); len(w) != 0 {
					t.Fatalf("dry=%v: refused run must not write: %+v", dry, w)
				}
			}
		})
	}
}

func TestVMCreateMemoryNotRequiredWhenNotStarted(t *testing.T) {
	s, conn := provLab(t)
	p := baseParams(t)
	p["memory_mb"], p["start"] = int64(8192), false
	res, err := execVM(t, s, conn, tokenCred(s), p, false)
	if err != nil {
		t.Fatalf("create stopped VM: %v", err)
	}
	g, ok := byName(s, "app-01")
	if !ok || g.Running || plan(t, res).Status != "stopped" {
		t.Fatalf("VM must be created and left stopped: %+v", g)
	}
	for _, w := range s.Writes() {
		if strings.HasSuffix(w.Path, "/status/start") {
			t.Fatal("start=false must not start the VM")
		}
	}
}

// Сбой задачи клонирования: клон этого запуска удаляется (purge), другие ВМ не затрагиваются.
func TestVMCreateCloneFailurePurgesOnlyItsClone(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		failClone, failStart bool
	}{
		{"clone_task_failed", true, false},
		{"start_task_failed", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, conn := provLab(t)
			s.SetFault(tc.failClone, tc.failStart)
			before := s.Guests()
			res, err := execVM(t, s, conn, tokenCred(s), baseParams(t), false)
			if err == nil || !strings.Contains(err.Error(), "destroyed (purge)") {
				t.Fatalf("want failure with compensation, got %v\n%s", err, res.Stdout)
			}
			p := plan(t, res)
			if p.Status != "failed" || !strings.Contains(p.Compensation, "destroyed") || p.VMID == 0 {
				t.Fatalf("plan: %+v", p)
			}
			if _, ok := byName(s, "app-01"); ok {
				t.Fatal("the clone created by this run must be purged")
			}
			after := s.Guests()
			if len(after) != len(before) {
				t.Fatalf("guests before %d, after %d", len(before), len(after))
			}
			for _, b := range before {
				a, ok := s.Guest(b.VMID)
				if !ok || a.Name != b.Name || a.Running != b.Running || a.Config["net0"] != b.Config["net0"] {
					t.Fatalf("VM %d was touched by compensation", b.VMID)
				}
			}
			deletes := 0
			for _, w := range s.Writes() {
				if w.Method == "DELETE" {
					deletes++
					if w.Path != "/nodes/pve1/qemu/"+strconv.Itoa(p.VMID) || w.Form.Get("purge") != "1" {
						t.Fatalf("unexpected delete: %+v", w)
					}
				}
				if w.Method != "DELETE" && strings.Contains(w.Path, "/qemu/") && !strings.Contains(w.Path, "/qemu/"+strconv.Itoa(p.VMID)) &&
					!strings.HasSuffix(w.Path, "/qemu/9000/clone") {
					t.Fatalf("write to another VM: %+v", w)
				}
			}
			if deletes != 1 {
				t.Fatalf("want exactly one purge, got %d", deletes)
			}
		})
	}
}

// Синхронный отказ Proxmox (нет прав на запись): клон не создан — ничего не удаляется.
func TestVMCreatePermissionDeniedHasNothingToCompensate(t *testing.T) {
	s, conn := provLab(t)
	res, err := execVM(t, s, conn, gateway.Credential{Username: "admintwin@pve!ro", Token: "good", CACert: s.CACert()}, baseParams(t), false)
	if err == nil || !strings.Contains(err.Error(), "Permission check failed") {
		t.Fatalf("want permission error, got %v", err)
	}
	if strings.Contains(err.Error(), "compensation") || plan(t, res).Compensation != "" {
		t.Fatalf("nothing was created, nothing to compensate: %v", err)
	}
	for _, w := range s.Writes() {
		if w.Method == "DELETE" {
			t.Fatal("must not delete after a refused clone")
		}
	}
}

func TestParseVMSpec(t *testing.T) {
	key := sshKey(t)
	ok := map[string]any{"name": "a", "template": "9000", "cores": int64(1), "memory_mb": int64(512), "bridge": "vmbr0"}
	s, err := hypervisor.ParseVMSpec(ok)
	if err != nil || s.IP != "dhcp" || !s.Start || s.DiskGB != 0 {
		t.Fatalf("defaults: %+v %v", s, err)
	}
	with := func(kv ...any) map[string]any {
		m := map[string]any{}
		for k, v := range ok {
			m[k] = v
		}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1]
		}
		return m
	}
	rsaHeaderEdBody := "ssh-rsa " + strings.Fields(key)[1]
	for name, p := range map[string]map[string]any{
		"bad_name":          with("name", "App_01"),
		"long_name":         with("name", strings.Repeat("a", 64)),
		"cores_range":       with("cores", int64(65)),
		"memory_range":      with("memory_mb", int64(256)),
		"disk_range":        with("disk_gb", int64(5000)),
		"bad_bridge":        with("bridge", "eth0"),
		"dhcp_with_gateway": with("gateway", "10.0.0.1"),
		"ipv6":              with("ip", "fd00::5/64", "gateway", "fd00::1"),
		"network_address":   with("ip", "10.0.0.0/24", "gateway", "10.0.0.1"),
		"bad_ssh_key":       with("ssh_public_key", "ssh-dss AAAAB3NzaC1kc3MAAACBAP"),
		"ssh_type_mismatch": with("ssh_public_key", rsaHeaderEdBody),
		"ssh_injection":     with("ssh_public_key", key+"\nssh-ed25519 AAAA"),
		"bad_ci_user":       with("ci_user", "Root;"),
		"start_not_bool":    with("start", "yes"),
		"plain_password":    with("ci_password_hash", "Hello world!"),
		"md5_hash":          with("ci_password_hash", "$1$salt$qJH7.N4xYta3aEG/dfqo/0"),
		"dns_ipv6":          with("dns", "fd00::53"),
		"dns_too_many":      with("dns", "1.1.1.1 8.8.8.8 9.9.9.9 1.0.0.1"),
		"dns_comma":         with("dns", "1.1.1.1,8.8.8.8"),
		"dns_bad":           with("dns", "999.1.1.1"),
	} {
		if _, err := hypervisor.ParseVMSpec(p); err == nil {
			t.Errorf("%s: must be rejected", name)
		}
	}
	if _, err := hypervisor.ParseVMSpec(with("ip", "192.168.10.20/24", "gateway", "192.168.10.1", "ssh_public_key", key)); err != nil {
		t.Fatalf("static ip + key: %v", err)
	}
}

// --- Установка с ISO (пустая ВМ, ISO уже лежит в хранилище Proxmox) ---

const (
	isoUbuntu = "local:iso/ubuntu-24.04-live-server-amd64.iso"
	isoWin11  = "local:iso/Win11_x64.iso"
)

func isoParams() map[string]any {
	return map[string]any{"name": "inst-01", "iso": isoUbuntu, "cores": int64(2), "memory_mb": int64(2048),
		"disk_gb": int64(30), "bridge": "vmbr1", "ip": "dhcp", "start": true}
}

// isoLab — один узел с заданными хранилищами (проверка выбора хранилища по умолчанию).
func isoLab(t *testing.T, st []pvelab.Storage) (*pvelab.Server, *inventory.Connection) {
	t.Helper()
	s, err := pvelab.New(pvelab.Cluster{Local: "pve1", Nodes: []string{"pve1"},
		Tokens:   map[string]string{writerToken: "admin"},
		Storages: map[string][]pvelab.Storage{"pve1": st}})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Listen("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	host, port, _ := net.SplitHostPort(s.Addr().String())
	p, _ := strconv.Atoi(port)
	return s, &inventory.Connection{Method: hypervisor.Method, Address: host, Port: p}
}

func TestVMCreateFromISOLinux(t *testing.T) {
	s, conn := provLab(t)
	before := s.Guests()
	res, err := execVM(t, s, conn, tokenCred(s), isoParams(), false)
	if err != nil {
		t.Fatalf("create: %v\n%s", err, res.Stdout)
	}
	p := plan(t, res)
	if p.Source != "iso" || p.ISO != isoUbuntu || p.OSType != "l26" || p.Storage != "local-lvm" || p.Disk != "scsi0" ||
		p.DiskGB != 30 || p.NetModel != "virtio" || p.Status != "running" || p.Template.VMID != 0 || p.IPConfig != "" {
		t.Fatalf("plan: %+v", p)
	}
	g, ok := byName(s, "inst-01")
	if !ok || g.VMID != p.VMID || !g.Running || g.DiskGB != 30 || g.CPUs != 2 || g.MemMB != 2048 || g.Node != "pve1" {
		t.Fatalf("guest: %+v", g)
	}
	c := g.Config
	want := map[string]string{
		"scsi0":  "local-lvm:vm-" + strconv.Itoa(g.VMID) + "-disk-0,iothread=1,size=30G",
		"ide2":   isoUbuntu + ",media=cdrom",
		"boot":   "order=scsi0;ide2;net0",
		"ostype": "l26", "cpu": "x86-64-v2-AES", "sockets": "1", "scsihw": "virtio-scsi-single", "agent": "enabled=1",
	}
	for k, v := range want {
		if c[k] != v {
			t.Fatalf("config %s = %q, want %q (all: %v)", k, c[k], v, c)
		}
	}
	if !strings.HasPrefix(c["net0"], "virtio=") || !strings.HasSuffix(c["net0"], ",bridge=vmbr1,firewall=1") {
		t.Fatalf("net0: %q", c["net0"])
	}
	for _, k := range []string{"sata0", "efidisk0", "tpmstate0", "bios", "machine", "ipconfig0", "ciuser", "sshkeys"} {
		if _, ok := c[k]; ok {
			t.Fatalf("linux ISO VM must not have %s: %v", k, c)
		}
	}
	// Записи: только создание этой ВМ и её запуск (без clone, config, resize, удаления).
	for _, w := range s.Writes() {
		switch {
		case w.Method == "POST" && w.Path == "/nodes/pve1/qemu":
			for _, k := range []string{"ipconfig0", "ciuser", "sshkeys", "cipassword", "nameserver"} {
				if w.Form.Has(k) {
					t.Fatalf("cloud-init key %s sent with ISO install", k)
				}
			}
		case w.Method == "POST" && w.Path == "/nodes/pve1/qemu/"+strconv.Itoa(g.VMID)+"/status/start":
		default:
			t.Fatalf("unexpected write: %+v", w)
		}
	}
	for _, b := range before {
		a, _ := s.Guest(b.VMID)
		if a.Running != b.Running || len(a.Config) != len(b.Config) {
			t.Fatalf("VM %d was modified", b.VMID)
		}
	}
	st, err := hypervisor.New(hypervisor.Options{}).VMState(context.Background(), conn,
		gateway.Credential{Username: "admintwin@pve!ro", Token: "good", CACert: s.CACert()}, "inst-01")
	if err != nil || !st.Exists || st.Status != "running" || st.VMID != g.VMID {
		t.Fatalf("vm state: %+v %v", st, err)
	}
}

func TestVMCreateFromISOWindows11(t *testing.T) {
	s, conn := provLab(t)
	params := isoParams()
	params["iso"], params["os_type"], params["disk_gb"], params["start"] = isoWin11, "win11", int64(64), false
	delete(params, "ip")
	res, err := execVM(t, s, conn, tokenCred(s), params, false)
	if err != nil {
		t.Fatalf("create: %v\n%s", err, res.Stdout)
	}
	p := plan(t, res)
	if p.OSType != "win11" || p.Disk != "sata0" || p.NetModel != "e1000" || p.Status != "stopped" {
		t.Fatalf("plan: %+v", p)
	}
	g, _ := byName(s, "inst-01")
	c := g.Config
	if g.Running || g.DiskGB != 64 || !strings.HasPrefix(c["sata0"], "local-lvm:vm-") || !strings.HasSuffix(c["sata0"], ",size=64G") {
		t.Fatalf("guest: %+v", g)
	}
	if c["machine"] != "q35" || c["bios"] != "ovmf" || c["ostype"] != "win11" || c["boot"] != "order=sata0;ide2;net0" ||
		!strings.Contains(c["efidisk0"], "efitype=4m,pre-enrolled-keys=1") || !strings.Contains(c["tpmstate0"], "version=v2.0") ||
		!strings.HasPrefix(c["net0"], "e1000=") || c["ide2"] != isoWin11+",media=cdrom" {
		t.Fatalf("win11 config: %v", c)
	}
	if _, ok := c["scsi0"]; ok {
		t.Fatalf("windows installer disk must be sata0: %v", c)
	}
	for _, w := range s.Writes() {
		if strings.HasSuffix(w.Path, "/status/start") {
			t.Fatal("start=false must not start the VM")
		}
	}
	// win10: sata0 + e1000, но без OVMF/TPM.
	s2, conn2 := provLab(t)
	params["os_type"] = "win10"
	if res, err := execVM(t, s2, conn2, tokenCred(s2), params, false); err != nil {
		t.Fatalf("win10: %v\n%s", err, res.Stdout)
	}
	g2, _ := byName(s2, "inst-01")
	if _, ok := g2.Config["sata0"]; !ok || g2.Config["bios"] != "" || g2.Config["tpmstate0"] != "" || !strings.HasPrefix(g2.Config["net0"], "e1000=") {
		t.Fatalf("win10 config: %v", g2.Config)
	}
}

func TestVMCreateFromISODryRunWritesNothing(t *testing.T) {
	s, conn := provLab(t)
	res, err := execVM(t, s, conn, tokenCred(s), isoParams(), true)
	if err != nil {
		t.Fatalf("dry run: %v\n%s", err, res.Stdout)
	}
	if w := s.Writes(); len(w) != 0 {
		t.Fatalf("dry run must not write: %+v", w)
	}
	p := plan(t, res)
	if !p.DryRun || p.Status != "planned" || p.VMID != 0 || p.Source != "iso" || p.Storage != "local-lvm" {
		t.Fatalf("plan: %+v", p)
	}
	names := map[string]bool{}
	for _, c := range p.Checks {
		names[c.Name] = true
		if !c.OK {
			t.Fatalf("check %s failed: %s", c.Name, c.Detail)
		}
	}
	for _, n := range []string{"node_exists", "name_unique", "storage_capacity", "node_memory", "bridge_exists", "iso_exists"} {
		if !names[n] {
			t.Fatalf("check %s missing: %+v", n, p.Checks)
		}
	}
	if names["template_exists"] {
		t.Fatal("ISO install must not look for a template")
	}
	if _, ok := byName(s, "inst-01"); ok {
		t.Fatal("dry run created a VM")
	}
}

func TestVMCreateFromISOValidationRefusesWithoutWrites(t *testing.T) {
	for _, tc := range []struct {
		name  string
		mod   func(map[string]any)
		check string
	}{
		{"iso_missing", func(p map[string]any) { p["iso"] = "local:iso/debian-13.iso" }, "iso_exists"},
		{"iso_storage_missing", func(p map[string]any) { p["iso"] = "nfs-iso:iso/ubuntu-24.04-live-server-amd64.iso" }, "iso_exists"},
		{"storage_without_images", func(p map[string]any) { p["storage"] = "local" }, "storage_capacity"},
		{"storage_too_small", func(p map[string]any) { p["disk_gb"] = int64(4000) }, "storage_capacity"},
		{"duplicate_name", func(p map[string]any) { p["name"] = "db-01" }, "name_unique"},
		{"insufficient_memory", func(p map[string]any) { p["memory_mb"] = int64(8192) }, "node_memory"},
		{"bridge_missing", func(p map[string]any) { p["bridge"] = "vmbr7" }, "bridge_exists"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, dry := range []bool{true, false} {
				s, conn := provLab(t)
				p := isoParams()
				tc.mod(p)
				res, err := execVM(t, s, conn, tokenCred(s), p, dry)
				if err == nil || !strings.Contains(err.Error(), tc.check) {
					t.Fatalf("dry=%v: want refusal with %q, got %v\n%s", dry, tc.check, err, res.Stdout)
				}
				if w := s.Writes(); len(w) != 0 {
					t.Fatalf("dry=%v: refused run must not write: %+v", dry, w)
				}
			}
		})
	}
}

// Хранилище по умолчанию для ISO: local-lvm, иначе первое хранилище образов; нет такого — отказ.
func TestVMCreateFromISOPicksStorage(t *testing.T) {
	iso := pvelab.Storage{ID: "local", Content: "iso,backup", TotalGB: 100, AvailGB: 80}
	s, conn := isoLab(t, []pvelab.Storage{iso, {ID: "fast", Content: "images", TotalGB: 100, AvailGB: 90}, {ID: "slow", Content: "rootdir,images", TotalGB: 100, AvailGB: 90}})
	p := isoParams()
	p["bridge"] = "vmbr0"
	res, err := execVM(t, s, conn, tokenCred(s), p, true)
	if err != nil || plan(t, res).Storage != "fast" {
		t.Fatalf("want first images storage: %v\n%s", err, res.Stdout)
	}
	s, conn = isoLab(t, []pvelab.Storage{iso, {ID: "fast", Content: "images", TotalGB: 100, AvailGB: 90}, {ID: "local-lvm", Content: "images,rootdir", TotalGB: 100, AvailGB: 90}})
	if res, err = execVM(t, s, conn, tokenCred(s), p, true); err != nil || plan(t, res).Storage != "local-lvm" {
		t.Fatalf("want local-lvm: %v\n%s", err, res.Stdout)
	}
	s, conn = isoLab(t, []pvelab.Storage{iso})
	res, err = execVM(t, s, conn, tokenCred(s), p, false)
	if err == nil || !strings.Contains(err.Error(), "storage_capacity") || len(s.Writes()) != 0 {
		t.Fatalf("no images storage must refuse without writes: %v\n%s", err, res.Stdout)
	}
}

// Сбой запуска после создания ВМ с ISO: удаляется (purge) только эта ВМ.
func TestVMCreateFromISOStartFailurePurgesOnlyItsVM(t *testing.T) {
	s, conn := provLab(t)
	s.SetFault(false, true)
	before := s.Guests()
	res, err := execVM(t, s, conn, tokenCred(s), isoParams(), false)
	if err == nil || !strings.Contains(err.Error(), "destroyed (purge)") {
		t.Fatalf("want failure with compensation, got %v\n%s", err, res.Stdout)
	}
	p := plan(t, res)
	if _, ok := byName(s, "inst-01"); ok || p.VMID == 0 || len(s.Guests()) != len(before) {
		t.Fatalf("the VM created by this run must be purged: %+v", p)
	}
	for _, w := range s.Writes() {
		if w.Method == "DELETE" && w.Path != "/nodes/pve1/qemu/"+strconv.Itoa(p.VMID) {
			t.Fatalf("unexpected delete: %+v", w)
		}
	}
}

func TestParseVMSpecISO(t *testing.T) {
	ok := map[string]any{"name": "a", "iso": isoUbuntu, "cores": int64(1), "memory_mb": int64(512), "bridge": "vmbr0", "disk_gb": int64(16)}
	s, err := hypervisor.ParseVMSpec(ok)
	if err != nil || s.ISO != isoUbuntu || s.OSType != "l26" || s.Template != "" || s.IP != "dhcp" {
		t.Fatalf("iso defaults: %+v %v", s, err)
	}
	with := func(kv ...any) map[string]any {
		m := map[string]any{}
		for k, v := range ok {
			m[k] = v
		}
		for i := 0; i+1 < len(kv); i += 2 {
			if kv[i+1] == nil {
				delete(m, kv[i].(string))
				continue
			}
			m[kv[i].(string)] = kv[i+1]
		}
		return m
	}
	if _, err := hypervisor.ParseVMSpec(with("ip", "dhcp", "os_type", "win11", "storage", "fast")); err != nil {
		t.Fatalf("iso + dhcp + win11: %v", err)
	}
	if _, err := hypervisor.ParseVMSpec(with("iso", "iso-store:iso/Win11_23H2_English_x64(v2).iso")); err != nil {
		t.Fatalf("iso name with parentheses: %v", err)
	}
	tpl := map[string]any{"name": "a", "template": "9000", "cores": int64(1), "memory_mb": int64(512), "bridge": "vmbr0"}
	tplWith := func(k string, v any) map[string]any {
		m := map[string]any{}
		for a, b := range tpl {
			m[a] = b
		}
		m[k] = v
		return m
	}
	for name, p := range map[string]map[string]any{
		"template_and_iso":   with("template", "9000"),
		"neither":            with("iso", nil),
		"iso_without_disk":   with("disk_gb", nil),
		"iso_static_ip":      with("ip", "10.0.0.15/24", "gateway", "10.0.0.1"),
		"iso_gateway":        with("gateway", "10.0.0.1"),
		"iso_dns":            with("dns", "1.1.1.1"),
		"iso_ci_user":        with("ci_user", "ops"),
		"iso_ssh_key":        with("ssh_public_key", sshKey(t)),
		"iso_password":       with("ci_password_hash", testPassHash),
		"os_type_bad":        with("os_type", "win12"),
		"os_type_template":   tplWith("os_type", "l26"),
		"iso_comma":          with("iso", "local:iso/x.iso,media=disk"),
		"iso_space":          with("iso", "local:iso/my disk.iso"),
		"iso_equals":         with("iso", "local:iso/a=b.iso"),
		"iso_not_iso_dir":    with("iso", "local:images/x.iso"),
		"iso_no_ext":         with("iso", "local:iso/ubuntu"),
		"iso_path_traversal": with("iso", "local:iso/../etc.iso"),
		"iso_not_string":     with("iso", 5),
	} {
		if _, err := hypervisor.ParseVMSpec(p); err == nil {
			t.Errorf("%s: must be rejected", name)
		}
	}
}
