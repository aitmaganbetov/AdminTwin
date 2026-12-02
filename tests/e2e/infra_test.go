package e2e

import (
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aitmaganbetov/admintwin/connectors/hypervisor/pvelab"
	"github.com/aitmaganbetov/admintwin/connectors/linux/linuxlab"
)

const labScope = "5c0be000-0000-4000-8000-00000000a001" // infra/dev/fixtures.yaml

type labEnv struct {
	web      *linuxlab.Server // 127.0.0.3 — Linux-сервер (он же гостевая ОС ВМ lab-web-01)
	pve      *pvelab.Server   // 127.0.0.2 — Proxmox VE
	webPort  int
	pvePort  int
	password string
}

func startLab(t *testing.T) *labEnv {
	t.Helper()
	web, err := linuxlab.New(linuxlab.Host{Hostname: "lab-web-01", OSRelease: "Ubuntu 24.04 LTS",
		Users: map[string]string{"admintwin-ro": "ro-pass"}, Units: map[string]*linuxlab.Unit{"nginx.service": {Active: true}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := web.Listen("127.0.0.3:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = web.Close() })
	pve, err := pvelab.New(pvelab.Cluster{Local: "pve-lab-01", Nodes: []string{"pve-lab-01"}, Guests: []pvelab.Guest{
		{VMID: 101, Name: "lab-web-01", Node: "pve-lab-01", Kind: "qemu", Running: true, CPUs: 2, MemMB: 4096, GuestIPs: []string{"127.0.0.3"}},
		{VMID: 102, Name: "lab-db-01", Node: "pve-lab-01", Kind: "qemu", Running: false, CPUs: 4, MemMB: 8192},
	}, Tokens: map[string]string{"admintwin@pve!ro=lab-token": "auditor"}, Users: map[string]pvelab.User{"admintwin@pve": {Password: "lab-pve-pass", Role: "auditor"}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := pve.Listen("127.0.0.2:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pve.Close() })
	port := func(a net.Addr) int { _, p, _ := net.SplitHostPort(a.String()); n, _ := strconv.Atoi(p); return n }
	return &labEnv{web: web, pve: pve, webPort: port(web.Addr()), pvePort: port(pve.Addr()), password: "ro-pass"}
}

func (e *env) waitJob(w who, id string) resp {
	e.t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		r := e.do(w, "GET", "/api/v1/discovery/jobs/"+id, nil)
		if s := r.str("status"); s == "completed" || s == "failed" {
			return r
		}
		time.Sleep(20 * time.Millisecond)
	}
	e.t.Fatalf("discovery job %s did not finish", id)
	return resp{}
}

func objectsByName(e *env, w who) map[string]map[string]any {
	out := map[string]map[string]any{}
	for _, it := range e.do(w, "GET", "/api/v1/infra/objects?all=true", nil).Body["items"].([]any) {
		o := it.(map[string]any)
		out[o["name"].(string)] = o
	}
	return out
}

func TestConnectInfrastructureThroughWizardAPI(t *testing.T) {
	e := newEnv(t)
	lab := startLab(t)

	// --- профиль доступа: секрет уходит в хранилище, наружу — только ссылка
	bad := e.do(adminA, "POST", "/api/v1/infra/profiles", map[string]any{"name": "lab ssh (wrong)", "kind": "ssh_password", "username": "admintwin-ro", "password": "WRONG-pass-42"})
	if bad.Status != 201 || strings.Contains(bad.Raw, "WRONG-pass-42") || !strings.HasPrefix(bad.str("secret_ref"), "kv/data/tenants/"+tenantA+"/profiles/") {
		t.Fatalf("profile: %d %s", bad.Status, bad.Raw)
	}
	good := e.do(adminA, "POST", "/api/v1/infra/profiles", map[string]any{"name": "lab ssh", "kind": "ssh_password", "username": "admintwin-ro", "password": lab.password})
	if r := e.do(adminA, "GET", "/api/v1/infra/profiles", nil); strings.Contains(r.Raw, lab.password) || strings.Contains(r.Raw, "WRONG-pass-42") {
		t.Fatal("profile list leaks secrets")
	}
	// Секреты не попадают в журнал аудита (там — только ссылка на секрет).
	if r := e.do(adminA, "GET", "/api/v1/audit-logs", nil); strings.Contains(r.Raw, lab.password) || strings.Contains(r.Raw, "WRONG-pass-42") || !strings.Contains(r.Raw, "infra.profile_created") {
		t.Fatalf("audit must record profile creation without secrets")
	}
	if r := e.do(viewerA, "POST", "/api/v1/infra/profiles", map[string]any{"name": "x", "kind": "ssh_password", "username": "u", "password": "p"}); r.Status != 403 {
		t.Fatalf("viewer must not create profiles: %d", r.Status)
	}
	if r := e.do(adminA, "POST", "/api/v1/infra/profiles", map[string]any{"name": "w", "kind": "winrm_password", "username": "u", "password": "p"}); r.Status != 409 {
		t.Fatalf("unavailable connector must be refused: %d %s", r.Status, r.Raw)
	}

	conn := map[string]any{"object_type": "linux_server", "method": "ssh", "address": "127.0.0.3", "port": lab.webPort, "profile_id": bad.str("id"), "scope_id": labScope, "name": "lab-web-01"}
	// --- проверка связи: сначала ключ хоста (учётка не отправляется), затем — ошибка аутентификации
	r := e.do(adminA, "POST", "/api/v1/infra/connections/test", conn)
	if r.str("status") != "host_key_required" || r.str("fingerprint") != lab.web.Fingerprint() {
		t.Fatalf("host key step: %s", r.Raw)
	}
	conn["host_key"] = r.str("host_key")
	r = e.do(adminA, "POST", "/api/v1/infra/connections/test", conn)
	if r.str("status") != "error" || r.str("error_class") != "auth_failed" || r.str("hint") == "" {
		t.Fatalf("wrong password must be an auth error: %s", r.Raw)
	}
	// исправление параметров и повтор
	conn["profile_id"] = good.str("id")
	r = e.do(adminA, "POST", "/api/v1/infra/connections/test", conn)
	if r.str("status") != "ok" || len(r.Body["findings"].([]any)) != 1 {
		t.Fatalf("preview: %s", r.Raw)
	}
	// закрытый порт — сеть; адрес вне scope — отказ политики
	if r := e.do(adminA, "POST", "/api/v1/infra/connections/test", map[string]any{"object_type": "linux_server", "method": "ssh", "address": "127.0.0.3", "port": 1, "profile_id": good.str("id"), "scope_id": labScope, "host_key": conn["host_key"]}); r.str("error_class") != "network_error" {
		t.Fatalf("closed port: %s", r.Raw)
	}
	if r := e.do(adminA, "POST", "/api/v1/infra/connections/test", map[string]any{"object_type": "linux_server", "method": "ssh", "address": "192.168.7.7", "profile_id": good.str("id"), "scope_id": labScope}); r.Status != 403 || problemType(r) != "policy-denied" {
		t.Fatalf("outside scope: %d %s", r.Status, r.Raw)
	}

	// --- сохранение и обнаружение
	r = e.do(adminA, "POST", "/api/v1/infra/connections", conn)
	if r.Status != 202 {
		t.Fatalf("save: %s", r.Raw)
	}
	connID := r.Body["connection"].(map[string]any)["id"].(string)
	e.waitJob(adminA, r.Body["job"].(map[string]any)["id"].(string))
	objs := objectsByName(e, adminA)
	host := objs["lab-web-01"]
	if host == nil || host["state"] != "ok" || host["last_success_at"] == nil || host["category"] != "physical_server" {
		t.Fatalf("connected server in registry: %+v", host)
	}
	count := len(objs)
	// повторное обнаружение — без дублей
	r = e.do(adminA, "POST", "/api/v1/infra/connections/"+connID+"/discover", nil)
	e.waitJob(adminA, r.str("id"))
	if n := len(objectsByName(e, adminA)); n != count {
		t.Fatalf("rediscovery created duplicates: %d -> %d", count, n)
	}
	if c := e.do(adminA, "GET", "/api/v1/infra/connections/"+connID, nil); c.str("status") != "ok" || c.Body["last_success_at"] == nil {
		t.Fatalf("connection status: %s", c.Raw)
	}

	// --- гипервизор: ВМ видны, гостевая ОС без подключения
	pveProf := e.do(adminA, "POST", "/api/v1/infra/profiles", map[string]any{"name": "pve token", "kind": "proxmox_token", "username": "admintwin@pve!ro", "token": "lab-token", "ca_cert": string(lab.pve.CACert())})
	// вход по логину и паролю: неверный пароль — ошибка аутентификации, верный — те же 3 ВМ.
	pwBad := e.do(adminA, "POST", "/api/v1/infra/profiles", map[string]any{"name": "pve bad", "kind": "proxmox_password", "username": "admintwin@pve", "password": "wrong-pass", "ca_cert": string(lab.pve.CACert())})
	pwOK := e.do(adminA, "POST", "/api/v1/infra/profiles", map[string]any{"name": "pve user", "kind": "proxmox_password", "username": "admintwin@pve", "password": "lab-pve-pass", "ca_cert": string(lab.pve.CACert())})
	if strings.Contains(pwOK.Raw, "lab-pve-pass") {
		t.Fatalf("profile response leaks the password: %s", pwOK.Raw)
	}
	pw := map[string]any{"object_type": "hypervisor", "method": "proxmox_api", "address": "127.0.0.2", "port": lab.pvePort, "profile_id": pwBad.str("id"), "scope_id": labScope}
	if r := e.do(adminA, "POST", "/api/v1/infra/connections/test", pw); r.str("status") != "error" || r.str("error_class") != "auth_failed" || strings.Contains(r.Raw, "wrong-pass") {
		t.Fatalf("proxmox wrong password: %s", r.Raw)
	}
	// сертификат без CA: мастер показывает его отпечаток; после подтверждения связь устанавливается
	noCA := e.do(adminA, "POST", "/api/v1/infra/profiles", map[string]any{"name": "pve no ca", "kind": "proxmox_password", "username": "admintwin@pve", "password": "lab-pve-pass"})
	pin := map[string]any{"object_type": "hypervisor", "method": "proxmox_api", "address": "127.0.0.2", "port": lab.pvePort, "profile_id": noCA.str("id"), "scope_id": labScope}
	r = e.do(adminA, "POST", "/api/v1/infra/connections/test", pin)
	cert, _ := r.Body["certificate"].(map[string]any)
	if r.str("status") != "certificate_required" || r.str("error_class") != "tls_error" || cert == nil || len(cert["fingerprint"].(string)) != 95 {
		t.Fatalf("untrusted certificate: %s", r.Raw)
	}
	pin["tls_fingerprint"] = cert["fingerprint"]
	if r := e.do(adminA, "POST", "/api/v1/infra/connections/test", pin); r.str("status") != "ok" || r.Body["objects"].(float64) != 3 {
		t.Fatalf("pinned certificate: %s", r.Raw)
	}
	pin["tls_fingerprint"] = strings.Repeat("AB:", 31) + "AB"
	if r := e.do(adminA, "POST", "/api/v1/infra/connections/test", pin); r.str("status") != "certificate_required" || r.Body["pin_mismatch"] != true {
		t.Fatalf("changed certificate: %s", r.Raw)
	}
	pw["profile_id"] = pwOK.str("id")
	if r := e.do(adminA, "POST", "/api/v1/infra/connections/test", pw); r.str("status") != "ok" || r.Body["objects"].(float64) != 3 {
		t.Fatalf("proxmox password login: %s", r.Raw)
	}
	pconn := map[string]any{"object_type": "hypervisor", "method": "proxmox_api", "address": "127.0.0.2", "port": lab.pvePort, "profile_id": pveProf.str("id"), "scope_id": labScope}
	if r := e.do(adminA, "POST", "/api/v1/infra/connections/test", pconn); r.str("status") != "ok" || r.Body["objects"].(float64) != 3 {
		t.Fatalf("proxmox preview: %s", r.Raw)
	}
	r = e.do(adminA, "POST", "/api/v1/infra/connections", pconn)
	e.waitJob(adminA, r.Body["job"].(map[string]any)["id"].(string))
	objs = objectsByName(e, adminA)
	hv, vm, db := objs["pve-lab-01"], objs["lab-web-01"], objs["lab-db-01"]
	if hv == nil || hv["category"] != "hypervisor" || hv["vm_count"].(float64) != 2 {
		t.Fatalf("hypervisor: %+v", hv)
	}
	// ВМ из гипервизора совпала с уже подключённым сервером по IP гостевой ОС — одна запись, тип vm.
	if len(objs) != count+2 || vm["type"] != "vm" || vm["guest_access"] != true || vm["hypervisor"].(map[string]any)["name"] != "pve-lab-01" {
		t.Fatalf("vm merged with ssh host: %d objects, %+v", len(objs), vm)
	}
	if db["state"] != "via_hypervisor" || db["guest_access"] != false || db["power_state"] != "stopped" {
		t.Fatalf("vm without guest access: %+v", db)
	}
	det := e.do(adminA, "GET", "/api/v1/infra/objects/"+db["id"].(string), nil)
	ha, _ := det.Body["hypervisor_access"].(map[string]any)
	ga, _ := det.Body["guest_access_detail"].(map[string]any)
	if ha == nil || ha["hypervisor"].(map[string]any)["name"] != "pve-lab-01" || ga == nil || ga["configured"] != false || ga["required"] != "ssh" {
		t.Fatalf("vm card: %s", det.Raw)
	}
	links := det.Body["agents"].([]any)
	if len(links) == 0 || links[0].(map[string]any)["agent_id"] != "linux-admin" || links[len(links)-1].(map[string]any)["agent_id"] != "ai-commander" {
		t.Fatalf("agent links: %v", links)
	}

	// --- вкладка Linux Admin: ВМ с SSH — диагностика доступна; ВМ без SSH — только данные гипервизора/телеметрии
	ws := e.do(adminA, "GET", "/api/v1/agents/linux-admin/workspace?asset_id="+vm["id"].(string), nil)
	sel := ws.Body["selected"].(map[string]any)
	if !contains(sel["operations"], "linux.service.status") || !contains(sel["runbooks"], "linux.service.restart") {
		t.Fatalf("linux-admin ops on vm with ssh: %v", sel)
	}
	ws = e.do(adminA, "GET", "/api/v1/agents/linux-admin/workspace?asset_id="+db["id"].(string), nil)
	sel = ws.Body["selected"].(map[string]any)
	if contains(sel["operations"], "linux.service.status") || len(sel["unavailable"].([]any)) == 0 {
		t.Fatalf("linux-admin ops on vm without ssh: %v", sel)
	}
	// без оркестратора задачи недоступны (404 «не настроен»), объект проверяется до этого
	if r := e.do(adminA, "POST", "/api/v1/agents/linux-admin/tasks", map[string]any{"asset_id": vm["id"], "objective": "проверь nginx"}); r.Status != 404 || !strings.Contains(r.Raw, "orchestrator") {
		t.Fatalf("task without orchestrator: %d %s", r.Status, r.Raw)
	}

	// --- права: другой tenant и пользователь вне области не получают объект по прямой ссылке
	fw := ""
	for name, o := range objs {
		if o["category"] == "network_device" {
			fw = o["id"].(string)
			_ = name
		}
	}
	for _, path := range []string{"/api/v1/infra/objects/" + vm["id"].(string), "/api/v1/assets/" + vm["id"].(string)} {
		if r := e.do(engineerB, "GET", path, nil); r.Status != 404 {
			t.Fatalf("cross-tenant %s: %d", path, r.Status)
		}
	}
	if fw == "" {
		t.Fatal("fixture firewall expected")
	}
	for _, path := range []string{"/api/v1/infra/objects/" + fw, "/api/v1/assets/" + fw, "/api/v1/agents/network-engineer/workspace?asset_id=" + fw} {
		if r := e.do(sysadminA, "GET", path, nil); r.Status != 404 {
			t.Fatalf("out-of-scope engineer %s: %d %s", path, r.Status, r.Raw)
		}
	}
	if r := e.do(sysadminA, "GET", "/api/v1/agents/network-engineer/workspace", nil); r.Body["access"].(map[string]any)["can_task"] != false {
		t.Fatalf("engineer without network scope must not task Network Engineer: %s", r.Raw)
	}
	if r := e.do(sysadminA, "POST", "/api/v1/agents/network-engineer/tasks", map[string]any{"asset_id": fw, "objective": "x"}); r.Status != 403 {
		t.Fatalf("task to foreign-scope agent: %d", r.Status)
	}
	if r := e.do(viewerA, "POST", "/api/v1/agents/linux-admin/tasks", map[string]any{"asset_id": vm["id"], "objective": "x"}); r.Status != 403 {
		t.Fatalf("viewer task: %d", r.Status)
	}
}

func TestCollectorEnrollmentTokenIsSingleUse(t *testing.T) {
	e := newEnv(t)
	if r := e.do(engineerA, "POST", "/api/v1/infra/collectors/enrollment-tokens", map[string]any{"os": "linux"}); r.Status != 403 {
		t.Fatalf("only tenant admin issues tokens: %d", r.Status)
	}
	r := e.do(adminA, "POST", "/api/v1/infra/collectors/enrollment-tokens", map[string]any{"os": "linux", "ttl_minutes": 30})
	tok := r.str("token")
	steps := r.Body["install"].(map[string]any)["steps"].([]any)
	if r.Status != 201 || !strings.HasPrefix(tok, "atw_enr_") || !strings.Contains(steps[1].(string), "./cmd/admintwin-collector") {
		t.Fatalf("enrollment: %s", r.Raw)
	}
	reg := map[string]any{"token": tok, "hostname": "edge-node-07", "os": "linux", "arch": "amd64", "version": "0.1.0", "ips": []string{"10.0.9.7"}}
	r = e.do(who{}, "POST", "/api/v1/collectors/register", reg)
	if r.Status != 201 || r.str("collector_secret") == "" {
		t.Fatalf("register: %d %s", r.Status, r.Raw)
	}
	colID, secret := r.str("collector_id"), r.str("collector_secret")
	if again := e.do(who{}, "POST", "/api/v1/collectors/register", reg); again.Status != 401 {
		t.Fatalf("token reuse must be rejected: %d %s", again.Status, again.Raw)
	}
	if hb := e.do(who{}, "POST", "/api/v1/collectors/heartbeat", map[string]any{"version": "0.1.0"}, "X-AdminTwin-Collector-ID", colID, "X-AdminTwin-Collector-Secret", "atw_col_wrong"); hb.Status != 401 {
		t.Fatalf("bad collector secret: %d", hb.Status)
	}
	hb := e.do(who{}, "POST", "/api/v1/collectors/heartbeat", map[string]any{"version": "0.1.0",
		"samples": []map[string]any{{"metric": "node_memory_used_percent", "value": 42.5, "asset_id": dockerWeb, "tenant_id": tenantB}}},
		"X-AdminTwin-Collector-ID", colID, "X-AdminTwin-Collector-Secret", secret)
	if hb.Status != 200 || hb.Body["accepted"].(float64) != 1 {
		t.Fatalf("heartbeat: %d %s", hb.Status, hb.Raw)
	}
	cols := e.do(adminA, "GET", "/api/v1/infra/collectors", nil)
	items := cols.Body["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["status"] != "online" {
		t.Fatalf("collectors: %s", cols.Raw)
	}
	assetID := items[0].(map[string]any)["asset_id"].(string)
	obj := e.do(adminA, "GET", "/api/v1/infra/objects/"+assetID, nil)
	if !contains(obj.Body["sources"], "collector") || obj.str("state") != "ok" {
		t.Fatalf("collector node in registry: %s", obj.Raw)
	}
	// метрика записана для узла агента, а не для объекта, указанного агентом
	m := e.do(adminA, "GET", "/api/v1/telemetry/metrics?asset_id="+assetID+"&metric=node_memory_used_percent&window=1h", nil)
	if !strings.Contains(m.Raw, "42.5") {
		t.Fatalf("collector metric: %s", m.Raw)
	}
	if strings.Contains(e.do(adminA, "GET", "/api/v1/infra/collectors", nil).Raw, tok) {
		t.Fatal("token must never be returned again")
	}
}

func contains(list any, v string) bool {
	arr, _ := list.([]any)
	for _, x := range arr {
		if x == v {
			return true
		}
	}
	return false
}
