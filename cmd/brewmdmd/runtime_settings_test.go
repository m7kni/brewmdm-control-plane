package main

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// saveRuntimeSetting stores a runtime setting value as an Owner's change
// would, so a composition test proves the handler reads the persisted value.
func saveRuntimeSetting(ctx context.Context, t *testing.T, pool *pgxpool.Pool, key, value string) {
	t.Helper()
	owner := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO users(id, role, state, created_at) VALUES ($1, 'owner', 'active', clock_timestamp())`, owner); err != nil {
		t.Fatalf("seed setting owner: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO runtime_settings(key, value, revision, updated_by_user_id, updated_by_session_id, updated_at)
VALUES ($1, $2::jsonb, 1, $3, $4, clock_timestamp())
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, revision = runtime_settings.revision + 1`, key, value, owner, uuid.New()); err != nil {
		t.Fatalf("save runtime setting %s: %v", key, err)
	}
}
