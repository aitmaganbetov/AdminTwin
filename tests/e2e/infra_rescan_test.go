package e2e

import (
	"context"
	"testing"
	"time"
)

// Плановое повторное обнаружение: запускается только для подключений, проверенных раньше периода;
// инициатор — системный (service:discovery-scheduler), проверки scope и учётки — как у ручного запуска.
func TestScheduledRediscovery(t *testing.T) {
	e := newEnv(t)
	lab := startLab(t)
	ro := e.do(adminA, "POST", "/api/v1/infra/profiles", map[string]any{"name": "pve ro", "kind": "proxmox_token", "username": "admintwin@pve!ro", "token": "lab-token", "ca_cert": string(lab.pve.CACert())})
	if ro.Status != 201 {
		t.Fatalf("profile: %s", ro.Raw)
	}
	r := e.do(adminA, "POST", "/api/v1/infra/connections", map[string]any{"object_type": "hypervisor", "method": "proxmox_api", "address": "127.0.0.2", "port": lab.pvePort, "profile_id": ro.str("id"), "scope_id": labScope})
	if r.Status/100 != 2 {
		t.Fatalf("connection: %s", r.Raw)
	}
	first := r.Body["job"].(map[string]any)["id"].(string)
	e.waitJob(adminA, first)
	connID := r.Body["connection"].(map[string]any)["id"].(string)

	inf := e.app.Infra
	if n := inf.RescanDue(context.Background(), tenantA, time.Hour); n != 0 {
		t.Fatalf("fresh connection rescanned: %d", n)
	}
	later := time.Now().Add(2 * time.Hour)
	inf.SetClock(func() time.Time { return later })
	if n := inf.RescanDue(context.Background(), tenantA, time.Hour); n != 1 {
		t.Fatalf("stale connection not rescanned: %d", n)
	}
	if n := inf.RescanDue(context.Background(), tenantA, time.Hour); n != 0 {
		t.Fatalf("rescan repeated within the period: %d", n)
	}
	c := e.do(adminA, "GET", "/api/v1/infra/connections/"+connID, nil)
	jobID := c.str("last_job_id")
	if jobID == "" || jobID == first {
		t.Fatalf("connection does not point to the scheduled job: %s", c.Raw)
	}
	job := e.waitJob(adminA, jobID)
	if job.str("status") != "completed" || job.str("created_by") != "service:discovery-scheduler" {
		t.Fatalf("scheduled job: %s", job.Raw)
	}
}
