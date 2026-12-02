package vault

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

// Профиль snmpv3_usm: пароли USM и параметры протоколов доходят до коннектора; форматирование не раскрывает секретов.
func TestReadOnlySNMPv3Profile(t *testing.T) {
	d := NewDevStore()
	ctx := context.Background()
	tid := "11111111-1111-4111-8111-111111111111"
	ref := "kv/data/tenants/" + tid + "/profiles/p1"
	data := map[string]any{"readonly": map[string]any{"username": "admintwin-ro", "auth_password": "auth-secret-1", "priv_password": "priv-secret-1",
		"auth_protocol": "SHA-256", "priv_protocol": "AES-128", "context_name": "vrf-mgmt"}}
	if err := d.PutSecret(ctx, tid, ref, data); err != nil {
		t.Fatal(err)
	}
	c, err := d.ReadOnly(ctx, tid, ref)
	if err != nil {
		t.Fatal(err)
	}
	if c.Username != "admintwin-ro" || c.AuthPassword != "auth-secret-1" || c.PrivPassword != "priv-secret-1" ||
		c.AuthProtocol != "SHA-256" || c.PrivProtocol != "AES-128" || c.ContextName != "vrf-mgmt" {
		t.Fatalf("credential: %+v", c.Username)
	}
	if s := fmt.Sprintf("%v %+v %s", c, c, c); strings.Contains(s, "secret") {
		t.Fatalf("formatting leaks secrets: %s", s)
	}
	// Только пароли USM (без логина) — тоже непустой секрет.
	gc, err := credentialFrom(map[string]any{"auth_password": "a", "priv_password": "b"})
	if err != nil || gc.Empty() {
		t.Fatalf("usm-only secret: %v", err)
	}
}
