package linux

import (
	"context"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aitmaganbetov/admintwin/connectors/linux/linuxlab"
	gateway "github.com/aitmaganbetov/admintwin/services/execution-gateway"
	"github.com/aitmaganbetov/admintwin/services/inventory"
)

const (
	shopRepo   = "https://git.example.com/acme/shop.git"
	otherRepo  = "https://git.example.com/acme/other"
	noCompose  = "https://git.example.com/acme/docs"
	labOps     = "admintwin-ops"
	labOpsPass = "ops-pass"
)

type installEnv struct {
	srv *linuxlab.Server
	c   *Connector
	a   inventory.Asset
}

func newInstallEnv(t *testing.T) *installEnv {
	t.Helper()
	srv, err := linuxlab.New(linuxlab.Host{Hostname: "lab-web-01", OSRelease: "Ubuntu 24.04 LTS",
		Users:      map[string]string{labOps: labOpsPass, "admintwin-ro": "ro-pass"},
		Writers:    map[string]bool{labOps: true},
		Units:      map[string]*linuxlab.Unit{"nginx.service": {Active: true}},
		Repos:      map[string]string{shopRepo: "compose.yaml", otherRepo: "docker-compose.yml", noCompose: ""},
		Upgradable: []string{"openssl", "libssl3"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Listen("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	host, ps, _ := net.SplitHostPort(srv.Addr().String())
	port, _ := strconv.Atoi(ps)
	a := inventory.Asset{ID: "a1", TenantID: "t1", Name: "lab-web-01", Type: "linux_host",
		Connection: &inventory.Connection{Method: Method, Address: host, Port: port, HostKey: srv.HostKey()}}
	return &installEnv{srv: srv, c: New(Options{}), a: a}
}

func (e *installEnv) req(action string, params map[string]any, user, pass string) gateway.EngineRequest {
	return gateway.EngineRequest{TenantID: "t1", AssetID: e.a.ID, Asset: e.a, Action: action, Params: params,
		Lease: gateway.Lease{Handle: "l", ExpiresAt: time.Now().Add(time.Minute), Credential: gateway.Credential{Username: user, Password: pass}}}
}

func (e *installEnv) run(t *testing.T, action string, params map[string]any) gateway.EngineResult {
	t.Helper()
	res, err := e.c.InstallEngine().Execute(context.Background(), e.req(action, params, labOps, labOpsPass))
	if err != nil {
		t.Fatalf("%s: %v", action, err)
	}
	return res
}

func (e *installEnv) cred() gateway.Credential {
	return gateway.Credential{Username: "admintwin-ro", Password: "ro-pass"}
}

func TestPackageInstallAgainstLab(t *testing.T) {
	e := newInstallEnv(t)
	ctx := context.Background()

	// dry-run: apt-get -s, ничего не устанавливается
	dry := e.c.InstallEngine()
	rq := e.req(ActionAptInstall, map[string]any{"package": "git"}, labOps, labOpsPass)
	rq.DryRun = true
	res, err := dry.Execute(ctx, rq)
	if err != nil || res.ExitCode != 0 || !strings.Contains(res.Stdout, "Inst git") {
		t.Fatalf("dry run: %v %+v", err, res)
	}
	if ok, _ := e.c.PackageInstalled(ctx, e.a, e.cred(), "git"); ok {
		t.Fatal("dry run must not install")
	}

	res = e.run(t, ActionAptInstall, map[string]any{"package": "git"})
	if res.ExitCode != 0 || !strings.Contains(res.Stdout, "apt-get -q update") || !strings.Contains(res.Stdout, "Setting up git") {
		t.Fatalf("install: %+v", res)
	}
	if ok, err := e.c.PackageInstalled(ctx, e.a, e.cred(), "git"); err != nil || !ok {
		t.Fatalf("post check: %v %v", ok, err)
	}
	if ok, err := e.c.PackagesConsistent(ctx, e.a, e.cred()); err != nil || !ok {
		t.Fatalf("dpkg audit: %v %v", ok, err)
	}

	// пакет вне allowlist отклоняется до подключения
	before := len(e.srv.Log)
	if _, err := dry.Execute(ctx, e.req(ActionAptInstall, map[string]any{"package": "bash"}, labOps, labOpsPass)); err == nil {
		t.Fatal("package outside the allowlist must be rejected")
	}
	if len(e.srv.Log) != before {
		t.Fatal("rejected request must not reach the host")
	}

	// учётка без прав записи: команда выполнена, код ошибки apt возвращается как результат
	res, err = dry.Execute(ctx, e.req(ActionAptInstall, map[string]any{"package": "jq"}, "admintwin-ro", "ro-pass"))
	if err != nil || res.ExitCode != 100 || !strings.Contains(res.Stdout, "Permission denied") {
		t.Fatalf("no write rights: %v %+v", err, res)
	}
}

func TestPackagesUpgradeAgainstLab(t *testing.T) {
	e := newInstallEnv(t)
	rq := e.req(ActionAptUpgrade, nil, labOps, labOpsPass)
	rq.DryRun = true
	res, err := e.c.InstallEngine().Execute(context.Background(), rq)
	if err != nil || !strings.Contains(res.Stdout, "2 package(s) would be upgraded") {
		t.Fatalf("dry run: %v %+v", err, res)
	}
	res = e.run(t, ActionAptUpgrade, nil)
	if res.ExitCode != 0 || !strings.Contains(res.Stdout, "Setting up openssl") || !strings.Contains(res.Stdout, "--force-confold") {
		t.Fatalf("upgrade: %+v", res)
	}
}

func TestDockerInstallAndRunAgainstLab(t *testing.T) {
	e := newInstallEnv(t)
	ctx := context.Background()
	run := map[string]any{"name": "web", "image": "nginx:1.27-alpine", "ports": "8080:80"}

	// Docker ещё не установлен: docker run завершается ошибкой демона
	if res := e.run(t, ActionDockerRun, run); res.ExitCode == 0 || !strings.Contains(res.Stdout, "Cannot connect to the Docker daemon") {
		t.Fatalf("run without docker: %+v", res)
	}
	res := e.run(t, ActionDockerInstall, nil)
	if res.ExitCode != 0 || !strings.Contains(res.Stdout, "docker.io docker-compose-v2") || !strings.Contains(res.Stdout, "systemctl enable --now docker.service") {
		t.Fatalf("docker install: %+v", res)
	}
	if ok, err := e.c.UnitActive(ctx, e.a, e.cred(), "docker.service"); err != nil || !ok {
		t.Fatalf("docker.service: %v %v", ok, err)
	}
	res = e.run(t, ActionDockerRun, run)
	if res.ExitCode != 0 || !strings.Contains(res.Stdout, "docker run -d --name web --restart unless-stopped -p 8080:80 nginx:1.27-alpine") {
		t.Fatalf("docker run: %+v", res)
	}
	if ok, err := e.c.DockerContainerRunning(ctx, e.a, gateway.Credential{Username: labOps, Password: labOpsPass}, "web"); err != nil || !ok {
		t.Fatalf("container running: %v %v", ok, err)
	}
	if res := e.run(t, ActionDockerRun, run); res.ExitCode != 125 {
		t.Fatalf("duplicate name must fail: %+v", res)
	}
	// без публикации порта
	if res := e.run(t, ActionDockerRun, map[string]any{"name": "cache", "image": "redis:7"}); res.ExitCode != 0 {
		t.Fatalf("run without ports: %+v", res)
	}
	for name, p := range map[string]map[string]any{
		"option as image": {"name": "x", "image": "--privileged"},
		"volume flag":     {"name": "x", "image": "-v/:/host"},
		"bad port":        {"name": "x", "image": "nginx", "ports": "70000:80"},
		"bad name":        {"name": "../x", "image": "nginx"},
	} {
		if _, err := e.c.InstallEngine().Execute(ctx, e.req(ActionDockerRun, p, labOps, labOpsPass)); err == nil {
			t.Fatalf("%s must be rejected", name)
		}
	}
}

func TestProjectDeployAgainstLab(t *testing.T) {
	e := newInstallEnv(t)
	ctx := context.Background()
	deploy := map[string]any{"repo_url": shopRepo, "branch": "main", "name": "shop"}

	e.run(t, ActionDockerInstall, nil)
	// git не установлен: clone завершается ошибкой, compose не запускается
	if res := e.run(t, ActionProjectDeploy, deploy); res.ExitCode != 127 || strings.Contains(res.Stdout, "compose") && strings.Contains(res.Stdout, " up ") {
		t.Fatalf("deploy without git: %+v", res)
	}
	e.run(t, ActionAptInstall, map[string]any{"package": "git"})

	res := e.run(t, ActionProjectDeploy, deploy)
	want := "git clone --depth 1 --branch main -- " + shopRepo + " /opt/admintwin/projects/shop"
	if res.ExitCode != 0 || !strings.Contains(res.Stdout, want) ||
		!strings.Contains(res.Stdout, "docker compose -f /opt/admintwin/projects/shop/compose.yaml -p shop up -d --build --remove-orphans") {
		t.Fatalf("deploy: %+v", res)
	}
	if ok, err := e.c.ComposeProjectRunning(ctx, e.a, gateway.Credential{Username: labOps, Password: labOpsPass}, "shop"); err != nil || !ok {
		t.Fatalf("compose running: %v %v", ok, err)
	}

	// повторное развёртывание того же репозитория: fetch + reset, без clone
	res = e.run(t, ActionProjectDeploy, deploy)
	if res.ExitCode != 0 || strings.Contains(res.Stdout, "git clone") || !strings.Contains(res.Stdout, "reset --hard FETCH_HEAD") {
		t.Fatalf("redeploy: %+v", res)
	}
	// то же имя, другой репозиторий — отказ без изменений
	res = e.run(t, ActionProjectDeploy, map[string]any{"repo_url": otherRepo, "branch": "main", "name": "shop"})
	if res.ExitCode == 0 || !strings.Contains(res.Stdout, "cloned from another repository") || strings.Contains(res.Stdout, "fetch") {
		t.Fatalf("name collision: %+v", res)
	}
	// docker-compose.yml тоже находится
	if res := e.run(t, ActionProjectDeploy, map[string]any{"repo_url": otherRepo, "branch": "release/1.2", "name": "other"}); res.ExitCode != 0 ||
		!strings.Contains(res.Stdout, "/opt/admintwin/projects/other/docker-compose.yml") {
		t.Fatalf("docker-compose.yml: %+v", res)
	}
	// репозиторий без файла Compose
	if res := e.run(t, ActionProjectDeploy, map[string]any{"repo_url": noCompose, "branch": "main", "name": "docs"}); res.ExitCode == 0 ||
		!strings.Contains(res.Stdout, "no compose file") {
		t.Fatalf("no compose: %+v", res)
	}

	for name, p := range map[string]map[string]any{
		"credentials in url": {"repo_url": "https://user:token@git.example.com/a/b", "branch": "main", "name": "x"},
		"ssh url":            {"repo_url": "ssh://git@git.example.com/a/b", "branch": "main", "name": "x"},
		"option as url":      {"repo_url": "--upload-pack=touch /tmp/x", "branch": "main", "name": "x"},
		"shell in url":       {"repo_url": "https://git.example.com/a/b;reboot", "branch": "main", "name": "x"},
		"dot-dot in url":     {"repo_url": "https://git.example.com/../b", "branch": "main", "name": "x"},
		"option as branch":   {"repo_url": shopRepo, "branch": "--upload-pack=x", "name": "x"},
		"dot-dot branch":     {"repo_url": shopRepo, "branch": "a..b", "name": "x"},
		"path traversal":     {"repo_url": shopRepo, "branch": "main", "name": "../../etc"},
		"uppercase name":     {"repo_url": shopRepo, "branch": "main", "name": "Shop"},
	} {
		if _, err := e.c.InstallEngine().Execute(ctx, e.req(ActionProjectDeploy, p, labOps, labOpsPass)); err == nil {
			t.Fatalf("%s must be rejected", name)
		}
	}
}

// Повторная сверка argv с шаблонами: варианты, которые конструкторы не строят, отклоняются.
func TestInstallTemplates(t *testing.T) {
	c := New(Options{Sudo: true})
	allowed := [][]string{
		{"apt-get", "-q", "update"},
		{"apt-get", "-q", "-y", "-o", dpkgOptDef, "-o", dpkgOptOld, "install", "--no-install-recommends", "git"},
		{"apt-get", "-q", "-y", "-o", dpkgOptDef, "-o", dpkgOptOld, "install", "--no-install-recommends", "docker.io", "docker-compose-v2"},
		{"docker", "run", "-d", "--name", "web", "--restart", "unless-stopped", "-p", "8080:80", "nginx:1.27"},
		{"git", "clone", "--depth", "1", "--branch", "main", "--", shopRepo, "/opt/admintwin/projects/shop"},
		{"docker", "compose", "-f", "/opt/admintwin/projects/shop/compose.yaml", "-p", "shop", "up", "-d", "--build", "--remove-orphans"},
	}
	for _, a := range allowed {
		if !c.installTemplate(a) || c.allowed(append([]string{"sudo", "-n", "--"}, a...)) != nil {
			t.Fatalf("must be allowed: %v", a)
		}
	}
	denied := [][]string{
		{"apt-get", "-q", "-y", "-o", dpkgOptDef, "-o", dpkgOptOld, "install", "--no-install-recommends", "bash"},
		{"apt-get", "-q", "-y", "remove", "nginx"},
		{"apt-get", "-q", "-y", "dist-upgrade"},
		{"docker", "run", "-d", "--name", "web", "--restart", "unless-stopped", "--privileged", "nginx"},
		{"docker", "run", "-d", "--name", "web", "--restart", "unless-stopped", "-v", "/:/host", "nginx"},
		{"docker", "rm", "-f", "web"},
		{"git", "clone", "--depth", "1", "--branch", "main", "--", shopRepo, "/etc/cron.d"},
		{"git", "-C", "/opt/admintwin/projects/shop", "config", "core.sshCommand", "x"},
		{"docker", "compose", "-f", "/opt/admintwin/projects/shop/compose.yaml", "-p", "other", "up", "-d", "--build", "--remove-orphans"},
		{"systemctl", "enable", "--now", "ssh.service"},
		{"mkdir", "-p", "/etc/x"},
		{"test", "-f", "/etc/shadow"},
	}
	for _, a := range denied {
		if c.installTemplate(a) || c.allowed(a) == nil {
			t.Fatalf("must be denied: %v", a)
		}
	}
}
