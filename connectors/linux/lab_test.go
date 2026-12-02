package linux

import (
	"context"
	"net"
	"strconv"
	"testing"

	"github.com/aitmaganbetov/admintwin/connectors/linux/linuxlab"
	"github.com/aitmaganbetov/admintwin/services/discovery"
	"github.com/aitmaganbetov/admintwin/services/inventory"
)

// Коллектор SSH против эмулятора за настоящим SSH: ключ хоста, сбор, классы ошибок.
func TestCollectorAgainstLab(t *testing.T) {
	srv, err := linuxlab.New(linuxlab.Host{Hostname: "lab-web-01", OSRelease: "Ubuntu 24.04 LTS",
		Users: map[string]string{"admintwin-ro": "ro-pass", "guest": "guest-pass"}, Restricted: map[string]bool{"guest": true},
		Units: map[string]*linuxlab.Unit{"nginx.service": {Active: true}, "app.service": {Active: false}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Listen("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	host, ps, _ := net.SplitHostPort(srv.Addr().String())
	port, _ := strconv.Atoi(ps)
	ctx := context.Background()

	key, fp, err := ScanHostKey(ctx, host, port, 0)
	if err != nil || key != srv.HostKey() || fp != srv.Fingerprint() {
		t.Fatalf("host key scan: %v %q", err, fp)
	}
	c := New(Options{}).Collector()
	tg := discovery.Target{TenantID: "t", Address: host, Port: port, Method: Method, HostKey: key}
	obs, err := c.Collect(ctx, tg, discovery.Credential{Username: "admintwin-ro", Password: "ro-pass"})
	if err != nil {
		t.Fatal(err)
	}
	a := obs.Assets[0]
	if a.Name != "lab-web-01" || !a.HasObject("systemd_unit", "app.service") || a.Objects["os"][0] != "Ubuntu 24.04 LTS" {
		t.Fatalf("collected: %+v", a)
	}
	cases := map[string]struct {
		tg   discovery.Target
		cred discovery.Credential
		want string
	}{
		"wrong password":   {tg, discovery.Credential{Username: "admintwin-ro", Password: "nope"}, inventory.ConnAuth},
		"no read rights":   {tg, discovery.Credential{Username: "guest", Password: "guest-pass"}, inventory.ConnPermission},
		"host key missing": {discovery.Target{Address: host, Port: port}, discovery.Credential{Username: "admintwin-ro", Password: "ro-pass"}, inventory.ConnHostKey},
	}
	for name, tc := range cases {
		_, err := c.Collect(ctx, tc.tg, tc.cred)
		if got := discovery.Classify(err); got != tc.want {
			t.Fatalf("%s: %s, want %s (%v)", name, got, tc.want, err)
		}
	}
}
