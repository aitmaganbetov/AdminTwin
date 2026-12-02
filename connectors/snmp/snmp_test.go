package snmp

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/aitmaganbetov/admintwin/connectors/snmp/snmplab"
	"github.com/aitmaganbetov/admintwin/services/discovery"
	gateway "github.com/aitmaganbetov/admintwin/services/execution-gateway"
	"github.com/aitmaganbetov/admintwin/services/inventory"
)

const (
	roUser = "admintwin-ro"
	roAuth = "lab-auth-pass-01"
	roPriv = "lab-priv-pass-01"
)

// startAgent — эмулятор Huawei S5735 на loopback (UDP, SNMPv3 USM authPriv).
func startAgent(t *testing.T, vars []snmplab.Var) (*snmplab.Agent, *inventory.Connection) {
	t.Helper()
	if vars == nil {
		vars = snmplab.HuaweiS5735().Vars()
	}
	a, err := snmplab.New(snmplab.Device{Vars: vars, Users: []snmplab.User{
		{Name: roUser, AuthProtocol: gosnmp.SHA256, AuthPassword: roAuth, PrivProtocol: gosnmp.AES, PrivPassword: roPriv},
		{Name: "ro-sha512", AuthProtocol: gosnmp.SHA512, AuthPassword: roAuth, PrivProtocol: gosnmp.AES256, PrivPassword: roPriv},
		{Name: "ro-cisco", AuthProtocol: gosnmp.SHA, AuthPassword: roAuth, PrivProtocol: gosnmp.AES256C, PrivPassword: roPriv},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Listen("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	return a, &inventory.Connection{Method: Method, Address: "127.0.0.1", Port: a.Addr().Port}
}

func cred(user, authProto, auth, privProto, priv string) gateway.Credential {
	return gateway.Credential{Username: user, AuthProtocol: authProto, AuthPassword: auth, PrivProtocol: privProto, PrivPassword: priv}
}

func goodCred() gateway.Credential { return cred(roUser, "SHA-256", roAuth, "AES-128", roPriv) }

func fast() *Connector { return New(Options{Timeout: 300 * time.Millisecond, Retries: 1}) }

func noSet(t *testing.T, a *snmplab.Agent) {
	t.Helper()
	if n := a.Requests()["SetRequest"]; n != 0 {
		t.Fatalf("connector issued %d SET requests", n)
	}
}

func TestCollectHuaweiSwitch(t *testing.T) {
	agent, conn := startAgent(t, nil)
	c := fast()
	tg := discovery.Target{TenantID: "t1", Address: conn.Address, Port: conn.Port, Method: Method, CredentialRef: "kv/x"}
	obs, err := c.Collector().Collect(context.Background(), tg, discovery.Credential{Username: roUser, AuthProtocol: "SHA-256", AuthPassword: roAuth,
		PrivProtocol: "AES-128", PrivPassword: roPriv})
	if err != nil {
		t.Fatal(err)
	}
	if len(obs.Assets) != 1 {
		t.Fatalf("assets: %+v", obs.Assets)
	}
	a := obs.Assets[0]
	if a.Name != "sw-core-01" || a.Type != "switch" || a.Category() != inventory.CategoryNetwork || a.Connection.Method != Method {
		t.Fatalf("asset: %+v", a)
	}
	want := map[string]string{"vendor": "Huawei", "model": "S5735-L48T4X-A1", "serial": "2102353AMN10K1000123", "firmware": "V200R021C10SPC100"}
	for k, v := range want {
		if len(a.Objects[k]) != 1 || a.Objects[k][0] != v {
			t.Fatalf("objects[%s] = %v", k, a.Objects[k])
		}
	}
	if len(a.Objects["interface"]) != 7 || a.Objects["interface"][0] != "GigabitEthernet0/0/1" {
		t.Fatalf("interfaces: %v", a.Objects["interface"])
	}
	if a.Attributes["sys_object_id"] != ".1.3.6.1.4.1.2011.2.23.580" || a.Attributes["location"] != "DC1, row 3, rack 12" ||
		strings.ContainsAny(a.Attributes["sys_descr"], "\r\n") || !strings.Contains(a.Attributes["sys_descr"], "VRP (R) software") {
		t.Fatalf("attributes: %v", a.Attributes)
	}
	if len(obs.Warnings) != 1 || !strings.Contains(obs.Warnings[0], "GigabitEthernet0/0/3 (srv-backup-01)") || obs.Confidence != 0.95 {
		t.Fatalf("warnings: %v %v", obs.Warnings, obs.Confidence)
	}
	reqs := agent.Requests()
	if reqs["GetRequest"] == 0 || reqs["GetBulkRequest"] == 0 {
		t.Fatalf("requests: %v", reqs)
	}
	noSet(t, agent)
}

func TestDeviceInterfacesAndMetrics(t *testing.T) {
	agent, conn := startAgent(t, nil)
	c := fast()
	d, err := c.Device(context.Background(), conn, goodCred(), DeviceOptions{Interfaces: true, Entity: true, Perf: true})
	if err != nil {
		t.Fatal(err)
	}
	if d.System.Vendor != "Huawei" || d.System.Enterprise != 2011 || d.System.Uptime != 1234567890*time.Millisecond || d.System.Services != 78 {
		t.Fatalf("system: %+v", d.System)
	}
	var xge Interface
	for _, i := range d.Interfaces {
		if i.Index == 52 {
			xge = i
		}
	}
	if xge.Name != "XGigabitEthernet0/0/1" || xge.SpeedMbps != 10000 || !xge.HC || xge.InOctets != 1<<40 || xge.OutErrors != 1 ||
		xge.Admin != "up" || xge.Oper != "up" || xge.Alias != "to sw-dist-01" || xge.Type != 6 {
		t.Fatalf("xge: %+v", xge)
	}
	if len(d.CPU) != 1 || d.CPU[0].Value != 23 || d.CPU[0].Entity != "16842753" || len(d.Memory) != 1 || d.Memory[0].Value != 61 {
		t.Fatalf("perf: %+v %+v", d.CPU, d.Memory)
	}
	samples, err := c.Metrics(context.Background(), inventory.Asset{ID: "a1", TenantID: "t1", Connection: conn}, goodCred())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]float64{}
	for _, s := range samples {
		if s.TenantID != "t1" || s.AssetID != "a1" {
			t.Fatalf("sample: %+v", s)
		}
		got[s.Metric+"|"+s.Labels["interface"]+s.Labels["entity"]] = s.Value
	}
	checks := map[string]float64{
		"net_interface_in_octets_total|XGigabitEthernet0/0/1": float64(1 << 40),
		"net_interface_oper_up|GigabitEthernet0/0/3":          0,
		"net_interface_admin_up|GigabitEthernet0/0/4":         0,
		"net_interface_oper_up|GigabitEthernet0/0/1":          1,
		"net_interface_in_errors_total|GigabitEthernet0/0/1":  3,
		"net_cpu_usage_percent|16842753":                      23,
		"net_memory_used_percent|16842753":                    61,
		"net_device_uptime_seconds|":                          1234567.89,
	}
	for k, v := range checks {
		if g, ok := got[k]; !ok || g != v {
			t.Fatalf("%s = %v (present %v)", k, g, ok)
		}
	}
	if _, ok := got["net_interface_in_octets_total|GigabitEthernet0/0/4"]; ok {
		t.Fatal("admin-down interface counters must not be polled")
	}
	noSet(t, agent)
}

func TestOtherProtocols(t *testing.T) {
	agent, conn := startAgent(t, nil)
	c := fast()
	for _, cr := range []gateway.Credential{
		cred("ro-sha512", "SHA-512", roAuth, "AES-256", roPriv),
		cred("ro-cisco", "SHA", roAuth, "AES-256-C", roPriv),
	} {
		d, err := c.Device(context.Background(), conn, cr, DeviceOptions{})
		if err != nil || d.System.Name != "sw-core-01" {
			t.Fatalf("%s: %v %+v", cr.Username, err, d)
		}
	}
	noSet(t, agent)
}

// classOf — класс ошибки так, как его увидит мастер подключения.
func classOf(err error) string { return discovery.Classify(err) }

func TestAuthFailures(t *testing.T) {
	agent, conn := startAgent(t, nil)
	c := fast()
	ctx := context.Background()
	cases := []struct {
		name  string
		cred  gateway.Credential
		want  error
		class string
	}{
		{"wrong auth password", cred(roUser, "SHA-256", "WRONG-auth-secret", "AES-128", roPriv), ErrAuth, inventory.ConnAuth},
		{"unknown user", cred("intruder", "SHA-256", roAuth, "AES-128", roPriv), ErrAuth, inventory.ConnAuth},
		{"wrong auth protocol", cred(roUser, "SHA", roAuth, "AES-128", roPriv), ErrAuth, inventory.ConnAuth},
		{"wrong priv password", cred(roUser, "SHA-256", roAuth, "AES-128", "WRONG-priv-secret"), ErrDecryption, inventory.ConnAuth},
		{"wrong priv protocol", cred(roUser, "SHA-256", roAuth, "AES-256", roPriv), ErrDecryption, inventory.ConnAuth},
		{"missing secrets", cred(roUser, "SHA-256", "", "AES-128", ""), errMissingSecrets, inventory.ConnAuth},
	}
	for _, tc := range cases {
		_, err := c.Device(ctx, conn, tc.cred, DeviceOptions{Interfaces: true})
		if !errors.Is(err, tc.want) || classOf(err) != tc.class {
			t.Fatalf("%s: %v (class %s)", tc.name, err, classOf(err))
		}
		if strings.Contains(err.Error(), "WRONG") || strings.Contains(err.Error(), roAuth) || strings.Contains(err.Error(), roPriv) {
			t.Fatalf("%s: error leaks a secret: %v", tc.name, err)
		}
		if discovery.ClassHint(classOf(err)) == "" {
			t.Fatalf("%s: no hint", tc.name)
		}
	}
	reqs := agent.Requests()
	if reqs["report:.1.3.6.1.6.3.15.1.1.5.0"] == 0 || reqs["report:.1.3.6.1.6.3.15.1.1.3.0"] == 0 || reqs["report:.1.3.6.1.6.3.15.1.1.6.0"] == 0 {
		t.Fatalf("agent reports: %v", reqs)
	}
	if _, err := c.Device(ctx, conn, cred(roUser, "MD5", roAuth, "AES-128", roPriv), DeviceOptions{}); err == nil {
		t.Fatal("MD5 must not be accepted")
	}
	if _, err := c.Device(ctx, conn, cred(roUser, "SHA-256", roAuth, "DES", roPriv), DeviceOptions{}); err == nil {
		t.Fatal("DES must not be accepted")
	}
	noSet(t, agent)
}

func TestTimeout(t *testing.T) {
	agent, conn := startAgent(t, nil)
	agent.SetSilent(true)
	c := New(Options{Timeout: 150 * time.Millisecond, Retries: 1})
	start := time.Now()
	_, err := c.Device(context.Background(), conn, goodCred(), DeviceOptions{})
	if !errors.Is(err, ErrTimeout) || classOf(err) != inventory.ConnNetwork {
		t.Fatalf("timeout: %v (class %s)", err, classOf(err))
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("timeout is not bounded: %v", d)
	}
	// Контекст вызывающего (лимит цели discovery) обрывает ожидание раньше.
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	slow := New(Options{Timeout: 10 * time.Second, Retries: 3})
	start = time.Now()
	if _, err := slow.Device(ctx, conn, goodCred(), DeviceOptions{}); classOf(err) != inventory.ConnNetwork || time.Since(start) > 3*time.Second {
		t.Fatalf("context deadline: %v after %v", err, time.Since(start))
	}
}

func TestSystemNotInView(t *testing.T) {
	// Пользователь видит только ifTable: группа system вне view — ошибка прав, а не аутентификации.
	var vars []snmplab.Var
	for _, v := range snmplab.HuaweiS5735().Vars() {
		if !strings.HasPrefix(v.OID, ".1.3.6.1.2.1.1.") {
			vars = append(vars, v)
		}
	}
	_, conn := startAgent(t, vars)
	_, err := fast().Device(context.Background(), conn, goodCred(), DeviceOptions{})
	if !errors.Is(err, ErrNotInView) || classOf(err) != inventory.ConnPermission {
		t.Fatalf("view: %v", err)
	}
}

// Эмулятор действительно отклоняет и учитывает SET — значит, нулевой счётчик в тестах коннектора что-то доказывает.
func TestAgentRejectsSet(t *testing.T) {
	agent, conn := startAgent(t, nil)
	g := &gosnmp.GoSNMP{Target: conn.Address, Port: uint16(conn.Port), Version: gosnmp.Version3, Timeout: time.Second, Retries: 0,
		SecurityModel: gosnmp.UserSecurityModel, MsgFlags: gosnmp.AuthPriv, SecurityParameters: &gosnmp.UsmSecurityParameters{
			UserName: roUser, AuthenticationProtocol: gosnmp.SHA256, AuthenticationPassphrase: roAuth, PrivacyProtocol: gosnmp.AES, PrivacyPassphrase: roPriv}}
	if err := g.Connect(); err != nil {
		t.Fatal(err)
	}
	defer g.Conn.Close()
	res, err := g.Set([]gosnmp.SnmpPDU{{Name: ".1.3.6.1.2.1.1.5.0", Type: gosnmp.OctetString, Value: "pwned"}})
	if err != nil || res.Error != gosnmp.NoAccess || agent.Requests()["SetRequest"] != 1 {
		t.Fatalf("set: %v %+v %v", err, res, agent.Requests())
	}
	// v1/v2c (community) агент не обслуживает.
	v2 := &gosnmp.GoSNMP{Target: conn.Address, Port: uint16(conn.Port), Version: gosnmp.Version2c, Community: "public", Timeout: 200 * time.Millisecond, Retries: 0}
	if err := v2.Connect(); err != nil {
		t.Fatal(err)
	}
	defer v2.Conn.Close()
	if _, err := v2.Get([]string{".1.3.6.1.2.1.1.5.0"}); err == nil {
		t.Fatal("v2c must be ignored")
	}
}

// Коннектор не содержит операций записи: в исходниках нет вызовов Set и PDU SetRequest.
func TestSourceHasNoWriteOperations(t *testing.T) {
	for _, f := range []string{"snmp.go", "discovery.go"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{".Set(", "SetRequest", "SendTrap", "InformRequest"} {
			if strings.Contains(string(b), bad) {
				t.Fatalf("%s contains %q", f, bad)
			}
		}
	}
}

func TestAssetTypeAndVendor(t *testing.T) {
	cases := map[string]System{
		"firewall":       {Vendor: "Fortinet"},
		"router":         {Descr: "Huawei AR6120 Router", Services: 78},
		"switch":         {Services: 2},
		"network_device": {},
	}
	for want, s := range cases {
		if got := AssetType(s); got != want {
			t.Fatalf("%+v: %s, want %s", s, got, want)
		}
	}
	for oid, v := range map[string]string{".1.3.6.1.4.1.2011.2.23.580": "Huawei", "1.3.6.1.4.1.9.1.1208": "Cisco", ".1.3.6.1.4.1.12356.101.1.1": "Fortinet", ".1.3.6.1.2.1": "", ".1.3.6.1.4.1.999999": ""} {
		if Vendor(oid) != v {
			t.Fatalf("vendor(%s) = %q", oid, Vendor(oid))
		}
	}
}

func TestAddressValidation(t *testing.T) {
	c := fast()
	for _, addr := range []string{"", "udp://10.0.0.1", "10.0.0.1/24", "a b"} {
		if _, err := c.Device(context.Background(), &inventory.Connection{Method: Method, Address: addr}, goodCred(), DeviceOptions{}); err == nil {
			t.Fatalf("address %q must be rejected", addr)
		}
	}
}
