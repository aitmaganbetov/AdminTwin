package e2e

import (
	"strings"
	"testing"

	"github.com/gosnmp/gosnmp"

	"github.com/aitmaganbetov/admintwin/connectors/snmp/snmplab"
)

// Мастер подключения: «Сетевое оборудование → SNMPv3» против эмулятора Huawei S5735 (UDP, USM authPriv).
func TestConnectSNMPv3ThroughWizardAPI(t *testing.T) {
	e := newEnv(t)
	agent, err := snmplab.New(snmplab.Device{Vars: snmplab.HuaweiS5735().Vars(), Users: []snmplab.User{
		{Name: "admintwin-ro", AuthProtocol: gosnmp.SHA256, AuthPassword: "snmp-auth-pass", PrivProtocol: gosnmp.AES, PrivPassword: "snmp-priv-pass"}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := agent.Listen("127.0.0.5:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = agent.Close() })

	// Каталог: способ доступен и честно помечен как проверенный на эмуляторе.
	cat := e.do(adminA, "GET", "/api/v1/infra/catalog", nil)
	if !strings.Contains(cat.Raw, `"id":"snmpv3","mode":"credentials","available":true`) || strings.Contains(cat.Raw, "Коннектор SNMPv3") {
		t.Fatalf("catalog: snmpv3 must be available: %s", cat.Raw)
	}

	// Профиль: короткий пароль и неизвестный протокол отклоняются; секреты не возвращаются и не попадают в аудит.
	base := map[string]any{"name": "snmp ro", "kind": "snmpv3_usm", "username": "admintwin-ro", "auth_password": "snmp-auth-pass", "priv_password": "snmp-priv-pass"}
	with := func(k string, v any) map[string]any {
		m := map[string]any{}
		for a, b := range base {
			m[a] = b
		}
		m[k] = v
		return m
	}
	if r := e.do(adminA, "POST", "/api/v1/infra/profiles", with("auth_password", "short")); r.Status != 422 {
		t.Fatalf("short USM password must be rejected: %d %s", r.Status, r.Raw)
	}
	if r := e.do(adminA, "POST", "/api/v1/infra/profiles", with("auth_protocol", "MD5")); r.Status != 422 {
		t.Fatalf("MD5 must be rejected: %d %s", r.Status, r.Raw)
	}
	good := e.do(adminA, "POST", "/api/v1/infra/profiles", base)
	badPriv := e.do(adminA, "POST", "/api/v1/infra/profiles", with("priv_password", "WRONG-priv-pass"))
	if good.Status != 201 || strings.Contains(good.Raw, "snmp-auth-pass") || strings.Contains(good.Raw, "snmp-priv-pass") {
		t.Fatalf("profile: %d %s", good.Status, good.Raw)
	}
	params, _ := good.Body["params"].(map[string]any)
	if params["auth_protocol"] != "SHA-256" || params["priv_protocol"] != "AES-128" {
		t.Fatalf("default protocols: %s", good.Raw)
	}
	if r := e.do(adminA, "GET", "/api/v1/audit-logs", nil); strings.Contains(r.Raw, "snmp-auth-pass") || strings.Contains(r.Raw, "snmp-priv-pass") || strings.Contains(r.Raw, "WRONG-priv-pass") {
		t.Fatal("audit log leaks SNMP secrets")
	}

	conn := map[string]any{"object_type": "network_device", "method": "snmpv3", "address": "127.0.0.5", "port": agent.Addr().Port, "profile_id": badPriv.str("id"), "scope_id": labScope, "name": "sw-core-01"}
	r := e.do(adminA, "POST", "/api/v1/infra/connections/test", conn)
	if r.str("status") != "error" || r.str("error_class") != "auth_failed" || !strings.Contains(r.str("error"), "privacy password") || r.str("hint") == "" || strings.Contains(r.Raw, "WRONG-priv-pass") {
		t.Fatalf("wrong privacy password: %s", r.Raw)
	}
	conn["profile_id"] = good.str("id")
	r = e.do(adminA, "POST", "/api/v1/infra/connections/test", conn)
	findings, _ := r.Body["findings"].([]any)
	if r.str("status") != "ok" || len(findings) != 1 || findings[0].(map[string]any)["name"] != "sw-core-01" || findings[0].(map[string]any)["type"] != "switch" {
		t.Fatalf("preview: %s", r.Raw)
	}
	agent.SetSilent(true)
	if r := e.do(adminA, "POST", "/api/v1/infra/connections/test", conn); r.str("error_class") != "network_error" {
		t.Fatalf("silent agent: %s", r.Raw)
	}
	agent.SetSilent(false)

	r = e.do(adminA, "POST", "/api/v1/infra/connections", conn)
	if r.Status != 202 {
		t.Fatalf("save: %s", r.Raw)
	}
	e.waitJob(adminA, r.Body["job"].(map[string]any)["id"].(string))
	sw := objectsByName(e, adminA)["sw-core-01"]
	if sw == nil || sw["category"] != "network_device" || sw["state"] != "ok" {
		t.Fatalf("switch in registry: %+v", sw)
	}
	if n := agent.Requests()["SetRequest"]; n != 0 {
		t.Fatalf("SET requests: %d", n)
	}
}
