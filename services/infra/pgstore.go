package infra

import (
	"context"
	"time"

	"github.com/aitmaganbetov/admintwin/pkg/db"
	"github.com/jackc/pgx/v5"
)

// PGStore — записи модуля в таблице infra_state (миграция 0006). Запись — под ролью admintwin_app с tenant
// (RLS), загрузка при старте — платформенной транзакцией (как загрузка tenants).
type PGStore struct {
	DB      *db.DB
	Timeout time.Duration
}

var _ Store = PGStore{}

func (s PGStore) ctx() (context.Context, context.CancelFunc) {
	t := s.Timeout
	if t <= 0 {
		t = 5 * time.Second
	}
	return context.WithTimeout(context.Background(), t)
}

// Save — upsert записи.
func (s PGStore) Save(it StoredItem) error {
	ctx, cancel := s.ctx()
	defer cancel()
	return s.DB.WithTenant(ctx, it.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO infra_state (kind, id, tenant_id, doc, secret_hash, updated_at)
			VALUES ($1, $2, $3::uuid, $4::jsonb, $5, now())
			ON CONFLICT (kind, id) DO UPDATE SET doc = EXCLUDED.doc, secret_hash = EXCLUDED.secret_hash, updated_at = now()`,
			it.Kind, it.ID, it.TenantID, string(it.Doc), it.SecretHash)
		return err
	})
}

// Delete удаляет запись tenant.
func (s PGStore) Delete(kind, tenantID, id string) error {
	ctx, cancel := s.ctx()
	defer cancel()
	return s.DB.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM infra_state WHERE kind = $1 AND id = $2`, kind, id)
		return err
	})
}

// LoadAll — все записи всех tenant (только при старте ядра).
func (s PGStore) LoadAll(ctx context.Context) ([]StoredItem, error) {
	var out []StoredItem
	err := s.DB.Platform(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT kind, id, tenant_id::text, doc::text, secret_hash FROM infra_state ORDER BY updated_at`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var it StoredItem
			var doc string
			if err := rows.Scan(&it.Kind, &it.ID, &it.TenantID, &doc, &it.SecretHash); err != nil {
				return err
			}
			it.Doc = []byte(doc)
			out = append(out, it)
		}
		return rows.Err()
	})
	return out, err
}
