package e2e

import (
	"testing"
)

// Удаление подключения: только Tenant Admin; объекты остаются в реестре без этого способа доступа;
// повторное подключение другим профилем задаёт учётку как первое подключение — без подтверждения
// вторым администратором (смена учётки у живого подключения такого подтверждения требует).
func TestDeleteConnectionDetachesAssets(t *testing.T) {
	e := newEnv(t)
	lab := startLab(t)
	ca := string(lab.pve.CACert())
	ro := e.do(adminA, "POST", "/api/v1/infra/profiles", map[string]any{"name": "pve ro", "kind": "proxmox_token", "username": "admintwin@pve!ro", "token": "lab-token", "ca_cert": ca})
	exec := e.do(adminA, "POST", "/api/v1/infra/profiles", map[string]any{"name": "pve exec", "kind": "proxmox_token", "username": "admintwin@pve!ro", "token": "lab-token", "ca_cert": ca, "execution": true})
	if ro.Status != 201 || exec.Status != 201 {
		t.Fatalf("profiles: %s / %s", ro.Raw, exec.Raw)
	}
	conn := map[string]any{"object_type": "hypervisor", "method": "proxmox_api", "address": "127.0.0.2", "port": lab.pvePort, "profile_id": ro.str("id"), "scope_id": labScope}
	r := e.do(adminA, "POST", "/api/v1/infra/connections", conn)
	e.waitJob(adminA, r.Body["job"].(map[string]any)["id"].(string))
	connID := r.Body["connection"].(map[string]any)["id"].(string)
	hv := objectsByName(e, adminA)["pve-lab-01"]
	if hv == nil {
		t.Fatal("hypervisor not discovered")
	}
	hvID := hv["id"].(string)
	credRef := func() string {
		a := e.do(adminA, "GET", "/api/v1/assets/"+hvID, nil)
		c, _ := a.Body["connection"].(map[string]any)
		if c == nil {
			return ""
		}
		s, _ := c["credential_ref"].(string)
		return s
	}
	if credRef() != ro.str("secret_ref") {
		t.Fatalf("initial credential: %q", credRef())
	}

	if d := e.do(engineerA, "DELETE", "/api/v1/infra/connections/"+connID, nil); d.Status != 403 {
		t.Fatalf("engineer deletes a connection: %d %s", d.Status, d.Raw)
	}
	if d := e.do(adminA, "DELETE", "/api/v1/infra/connections/"+connID, nil); d.Status != 204 {
		t.Fatalf("admin deletes: %d %s", d.Status, d.Raw)
	}
	if g := e.do(adminA, "GET", "/api/v1/infra/connections/"+connID, nil); g.Status != 404 {
		t.Fatalf("deleted connection still visible: %d", g.Status)
	}
	if d := e.do(adminA, "DELETE", "/api/v1/infra/connections/"+connID, nil); d.Status != 404 {
		t.Fatalf("second delete: %d", d.Status)
	}
	if objectsByName(e, adminA)["pve-lab-01"] == nil {
		t.Fatal("objects must stay in the registry after the connection is deleted")
	}
	if ref := credRef(); ref != "" {
		t.Fatalf("asset keeps the deleted connection's credential: %q", ref)
	}

	// Повторное подключение профилем с правом исполнения — учётка применяется сразу.
	conn["profile_id"] = exec.str("id")
	r = e.do(adminA, "POST", "/api/v1/infra/connections", conn)
	job := e.waitJob(adminA, r.Body["job"].(map[string]any)["id"].(string))
	if ref := credRef(); ref != exec.str("secret_ref") {
		t.Fatalf("reconnect must set the new credential without second-admin confirmation: %q job: %s asset: %s", ref, job.Raw, e.do(adminA, "GET", "/api/v1/assets/"+hvID, nil).Raw)
	}
}
