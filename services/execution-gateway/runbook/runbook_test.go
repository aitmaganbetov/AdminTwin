package runbook

import (
	"os"
	"strings"
	"testing"

	"github.com/aitmaganbetov/admintwin/pkg/problem"
)

func loadCatalog(t *testing.T) *Catalog {
	t.Helper()
	c, err := LoadDir("../../../runbooks/catalog")
	if err != nil {
		t.Fatalf("catalog must load: %v", err)
	}
	return c
}

func TestCatalogLoadsMVPRunbooks(t *testing.T) {
	c := loadCatalog(t)
	for _, id := range []string{"docker.container.restart", "linux.service.restart", "linux.logs.rotate_cleanup"} {
		s, ok := c.Get(id)
		if !ok {
			t.Fatalf("missing MVP runbook %s", id)
		}
		if !strings.HasPrefix(s.Digest, "sha256:") {
			t.Errorf("%s: digest not computed", id)
		}
		if !s.HasPreflight("legal_hold_absent") {
			t.Errorf("%s: legal_hold_absent preflight is mandatory", id)
		}
	}
}

const base = `id: test.object.action
version: 1.0.0
risk: low
change_type_default: standard
scope: [{asset_type: linux_host}]
modes_allowed: [operator]
parameters:
  name: {type: string, pattern: "^[a-z]+$"}
preflight:
  - check: asset_verified
  - check: environment_matches_policy
  - check: legal_hold_absent
execute: {engine: ssh_argv, action: x, argv: [echo, "{{name}}"], timeout_s: 10}
post_check: [{check: unit_active}]
rollback: none
compensation: [{action: notify_service_owner}]
side_effects: [none_known]
rate_limit: 1/hour/asset
owner: t
certified_by: [tenant_admin]
tests: [x_test.go]
`

func TestValidRunbookParses(t *testing.T) {
	if _, err := Parse([]byte(base)); err != nil {
		t.Fatalf("base runbook must be valid: %v", err)
	}
}

func TestCertificationRules(t *testing.T) {
	cases := map[string]struct{ old, new, want string }{
		"shell engine forbidden":         {"engine: ssh_argv", "engine: shell", "arbitrary shell is not allowed"},
		"rollback none needs compensate": {"compensation: [{action: notify_service_owner}]\n", "", "rollback=none requires compensation"},
		"side effects required":          {"side_effects: [none_known]\n", "", "requires side_effects"},
		"rollback required":              {"rollback: none\n", "", "rollback is required"},
		"unanchored pattern":             {`"^[a-z]+$"`, `"[a-z]+"`, "must be anchored"},
		"string needs allowlist":         {`{type: string, pattern: "^[a-z]+$"}`, `{type: string}`, "require pattern or enum"},
		"no partial interpolation":       {`"{{name}}"`, `"--name={{name}}"`, "whole argv element"},
		"shell metachar in argv":         {`[echo, "{{name}}"]`, `[echo, "a;rm -rf /", "{{name}}"]`, "shell metacharacters"},
		"legal hold preflight":           {"  - check: legal_hold_absent\n", "", "legal_hold_absent"},
		"tests required":                 {"tests: [x_test.go]", "tests: []", "tests are required"},
		"bad rate limit":                 {"1/hour/asset", "lots", "rate_limit"},
		"standard only for low":          {"risk: low", "risk: medium", "standard is allowed only for risk=low"},
		"autonomous forbidden for high":  {"risk: low\nchange_type_default: standard", "risk: high\nchange_type_default: normal", "backup_or_snapshot_status_known"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			y := strings.Replace(base, tc.old, tc.new, 1)
			if y == base {
				t.Fatalf("test case did not modify the runbook")
			}
			_, err := Parse([]byte(y))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestFrozenVersion(t *testing.T) {
	c := NewCatalog()
	a, _ := Parse([]byte(base))
	if err := c.Add(a); err != nil {
		t.Fatal(err)
	}
	b, err := Parse([]byte(strings.Replace(base, "owner: t", "owner: someone-else", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Add(b); err == nil || !strings.Contains(err.Error(), "frozen") {
		t.Fatalf("changing a certified version without a bump must fail, got %v", err)
	}
}

func TestParamValidation(t *testing.T) {
	c := loadCatalog(t)
	rb, _ := c.Get("docker.container.restart")
	inv := func(kind, v string) bool { return kind == "container" && v == "3f2a9c1b7d4e" }

	if _, err := rb.ValidateParams(map[string]any{"container_id": "3f2a9c1b7d4e"}, inv); err != nil {
		t.Fatalf("valid params rejected: %v", err)
	}
	bad := []map[string]any{
		{"container_id": "3f2a9c1b7d4e; docker rm -f $(docker ps -q)"}, // command injection
		{"container_id": "../../etc/passwd"},                           // path traversal
		{"container_id": "aaaaaaaaaaaa"},                               // not in tenant inventory
		{"container_id": 42},                                           // wrong type
		{},                                                             // missing
		{"container_id": "3f2a9c1b7d4e", "force": true},                // unknown param
	}
	for i, p := range bad {
		if _, err := rb.ValidateParams(p, inv); !problem.Is(err, problem.InvalidParams) {
			t.Errorf("case %d: want invalid-params, got %v", i, err)
		}
	}

	logs, _ := c.Get("linux.logs.rotate_cleanup")
	all := func(string, string) bool { return true }
	if _, err := logs.ValidateParams(map[string]any{"directory": "/etc"}, all); !problem.Is(err, problem.InvalidParams) {
		t.Errorf("directory outside allowlist must be rejected, got %v", err)
	}
	out, err := logs.ValidateParams(map[string]any{"directory": "/var/log/app"}, all)
	if err != nil {
		t.Fatal(err)
	}
	if out["older_than_days"] != int64(14) || out["dry_run"] != false {
		t.Errorf("defaults not applied: %v", out)
	}
	if _, err := logs.ValidateParams(map[string]any{"directory": "/var/log/app", "older_than_days": 1}, all); err == nil {
		t.Errorf("older_than_days below minimum must be rejected")
	}
}

func TestRenderArgvNoShell(t *testing.T) {
	c := loadCatalog(t)
	rb, _ := c.Get("linux.service.restart")
	argv, err := rb.RenderArgv(map[string]any{"unit": "nginx.service"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(argv, "|") != "systemctl|restart|nginx.service" {
		t.Fatalf("unexpected argv %v", argv)
	}
}

func TestCatalogRejectsInvalidFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(dir+"/bad.yaml", []byte(strings.Replace(base, "engine: ssh_argv", "engine: bash", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDir(dir); err == nil {
		t.Fatal("catalog with an invalid runbook must fail to load (fail closed)")
	}
}

// proxmox.vm.create: всегда согласование человеком; строгие схемы параметров.
func TestProxmoxVMCreateRunbook(t *testing.T) {
	c := loadCatalog(t)
	rb, ok := c.Get("proxmox.vm.create")
	if !ok {
		t.Fatal("proxmox.vm.create must be in the catalog")
	}
	if rb.Risk != RiskMedium || rb.ChangeTypeDefault != "normal" || rb.AllowsMode(ModeAutonomous) || rb.Execute.Engine != "proxmox_api" ||
		rb.Execute.Action != "vm_create" || !rb.Execute.DryRun || !rb.HasPreflight("maintenance_window_ok") || rb.AssetTypes()[0] != "hypervisor" {
		t.Fatalf("approval semantics / execution: %+v", rb)
	}
	good := map[string]any{"name": "app-01", "template": "ubuntu-24.04-cloud", "cores": 2, "memory_mb": 2048, "bridge": "vmbr0",
		"ssh_public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq3m6bH2Cy5zH1h5f5yYQ3m0y1n0f3s9oUu7x2k9pQ1 ops@host"}
	out, err := rb.ValidateParams(good, nil)
	if err != nil {
		t.Fatalf("valid params rejected: %v", err)
	}
	if out["ip"] != "dhcp" || out["start"] != true {
		t.Fatalf("defaults not applied: %v", out)
	}
	if _, ok := out["os_type"]; ok {
		t.Fatalf("os_type must have no catalog default (it is allowed only with iso): %v", out)
	}
	// Установка с ISO: template не обязателен; ровно одно из template / iso проверяет движок.
	iso := map[string]any{"name": "app-01", "iso": "local:iso/ubuntu-24.04-live-server-amd64.iso", "os_type": "win11", "cores": 2,
		"memory_mb": 2048, "disk_gb": 40, "bridge": "vmbr0"}
	if _, err := rb.ValidateParams(iso, nil); err != nil {
		t.Fatalf("valid ISO params rejected: %v", err)
	}
	for _, p := range []string{"template", "iso", "os_type"} {
		if _, ok := rb.Parameters[p]; !ok {
			t.Fatalf("parameter %s must be declared", p)
		}
	}
	with := func(k string, v any) map[string]any {
		m := map[string]any{}
		for a, b := range good {
			m[a] = b
		}
		m[k] = v
		return m
	}
	for name, p := range map[string]map[string]any{
		"bad_name_upper":    with("name", "App-01"),
		"bad_name_dash":     with("name", "-app"),
		"bad_name_long":     with("name", strings.Repeat("a", 64)),
		"bad_name_inject":   with("name", "app;reboot"),
		"cores_zero":        with("cores", 0),
		"cores_high":        with("cores", 65),
		"memory_low":        with("memory_mb", 256),
		"disk_high":         with("disk_gb", 4097),
		"bad_bridge":        with("bridge", "eth0"),
		"bad_bridge_inject": with("bridge", "vmbr0,firewall=0"),
		"bad_ssh_type":      with("ssh_public_key", "ssh-dss AAAAB3NzaC1kc3MAAACBAP1234567890"),
		"bad_ssh_newline":   with("ssh_public_key", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq3m6bH2Cy5zH1h5f5y\nssh-rsa AAAA"),
		"bad_ip":            with("ip", "10.0.0.300/24"),
		"bad_ip_noprefix":   with("ip", "10.0.0.5"),
		"bad_gateway":       with("gateway", "gw.local"),
		"bad_template":      with("template", "../9000"),
		"bad_storage":       with("storage", "local lvm"),
		"bad_ci_user":       with("ci_user", "root:x"),
		"unknown_param":     with("cipassword", "secret"),
		"bad_iso_comma":     with("iso", "local:iso/x.iso,media=disk"),
		"bad_iso_space":     with("iso", "local:iso/my disk.iso"),
		"bad_iso_dir":       with("iso", "local:images/x.iso"),
		"bad_iso_ext":       with("iso", "local:iso/x.img"),
		"bad_os_type":       with("os_type", "win12"),
	} {
		if _, err := rb.ValidateParams(p, nil); !problem.Is(err, problem.InvalidParams) {
			t.Errorf("%s: want invalid-params, got %v", name, err)
		}
	}
}
