package vault

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/aitmaganbetov/admintwin/services/discovery"
	gateway "github.com/aitmaganbetov/admintwin/services/execution-gateway"
)

// DevStore — хранилище секретов В ПАМЯТИ ПРОЦЕССА для локальной разработки и лабораторного стенда
// (ADMINTWIN_DEV_AUTH без VAULT_ADDR). Это НЕ Vault: секреты теряются при рестарте, не шифруются на
// диске и не аудируются Vault. Ядро запрещает его в production-конфигурации (checkDevGuards: dev-режим
// несовместим с OIDC/Vault). Контракт совпадает с Broker: те же проверки ссылок (tenant-сегмент, только
// KV v2 для записи), те же соглашения read-only (`<ref>-readonly` или вложенный `readonly`), Lease только
// с учёткой исполнения верхнего уровня.
type DevStore struct {
	mu      sync.RWMutex
	secrets map[string]map[string]any // нормализованный ref → данные
	check   *Broker                   // только для checkRef (без сети)
	leases  map[string]time.Time
}

var (
	_ gateway.CredentialBroker   = (*DevStore)(nil)
	_ discovery.CredentialSource = (*DevStore)(nil)
)

// NewDevStore создаёт dev-хранилище (tenant-scoped ссылки обязательны).
func NewDevStore() *DevStore {
	return &DevStore{secrets: map[string]map[string]any{}, check: &Broker{cfg: Config{TenantScoped: true}}, leases: map[string]time.Time{}}
}

// Kind — вид хранилища (UI предупреждает, что это не Vault).
func (d *DevStore) Kind() string { return "dev-memory" }

// PutSecret сохраняет секрет (копия данных).
func (d *DevStore) PutSecret(_ context.Context, tenantID, ref string, data map[string]any) error {
	ref, err := d.check.checkRef(tenantID, ref)
	if err != nil {
		return err
	}
	if !isKV2(strings.Split(ref, "/")) {
		return fmt.Errorf("%w: only KV v2 paths (<mount>/data/<path>) can be written", ErrBadRef)
	}
	if len(data) == 0 {
		return ErrEmptySecret
	}
	cp := map[string]any{}
	for k, v := range data {
		cp[k] = v
	}
	d.mu.Lock()
	d.secrets[ref] = cp
	d.mu.Unlock()
	return nil
}

// DeleteSecret удаляет секрет.
func (d *DevStore) DeleteSecret(_ context.Context, tenantID, ref string) error {
	ref, err := d.check.checkRef(tenantID, ref)
	if err != nil {
		return err
	}
	d.mu.Lock()
	delete(d.secrets, ref)
	d.mu.Unlock()
	return nil
}

func (d *DevStore) get(ref string) (map[string]any, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	s, ok := d.secrets[ref]
	return s, ok
}

// ReadOnly — те же соглашения, что у Broker.ReadOnly.
func (d *DevStore) ReadOnly(_ context.Context, tenantID, ref string) (discovery.Credential, error) {
	ref, err := d.check.checkRef(tenantID, ref)
	if err != nil {
		return discovery.Credential{}, err
	}
	if s, ok := d.get(ref + "-readonly"); ok {
		c, err := credentialFrom(s)
		return toDiscovery(c), err
	}
	s, ok := d.get(ref)
	if !ok {
		return discovery.Credential{}, ErrNoReadOnly
	}
	sub, ok := s["readonly"].(map[string]any)
	if !ok {
		return discovery.Credential{}, ErrNoReadOnly
	}
	c, err := credentialFrom(sub)
	return toDiscovery(c), err
}

// Lease — учётка исполнения (поля верхнего уровня секрета); без неё — ErrEmptySecret (fail closed).
func (d *DevStore) Lease(_ context.Context, tenantID, _ string, credentialRef string, ttl time.Duration) (gateway.Lease, error) {
	if ttl <= 0 {
		return gateway.Lease{}, errors.New("vault: lease ttl must be positive")
	}
	if ttl > maxLeaseTTL {
		ttl = maxLeaseTTL
	}
	ref, err := d.check.checkRef(tenantID, credentialRef)
	if err != nil {
		return gateway.Lease{}, err
	}
	s, ok := d.get(ref)
	if !ok {
		return gateway.Lease{}, ErrNotFound
	}
	top := map[string]any{}
	for k, v := range s {
		if k != "readonly" {
			top[k] = v
		}
	}
	cred, err := credentialFrom(top)
	if err != nil {
		return gateway.Lease{}, err
	}
	h := newHandle()
	exp := time.Now().Add(ttl)
	d.mu.Lock()
	d.leases[h] = exp
	d.mu.Unlock()
	return gateway.Lease{Handle: h, ExpiresAt: exp, Credential: cred}, nil
}

// Revoke завершает аренду.
func (d *DevStore) Revoke(_ context.Context, l gateway.Lease) error {
	d.mu.Lock()
	delete(d.leases, l.Handle)
	d.mu.Unlock()
	return nil
}
