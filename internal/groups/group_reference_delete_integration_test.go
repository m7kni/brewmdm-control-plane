package groups

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestGroupReferenceDeleteInterlock(t *testing.T) {
	t.Parallel()
	f, service, owner := startInventory(t)
	pool := f.h.ApplicationPool()
	create := func(t *testing.T, name string) string {
		t.Helper()
		created, err := service.Create(t.Context(), CreateInput{
			UserID: owner.UserID, SessionID: owner.ID, Name: name,
			IdempotencyDigest: testDigest(name), RequestFingerprint: testDigest("body-" + name),
		})
		if err != nil {
			t.Fatal(err)
		}
		return created.Group.ID
	}
	save := func(ctx context.Context, dependent, source string) error {
		return service.SetRule(ctx, SetRuleInput{
			UserID: owner.UserID, SessionID: owner.ID, GroupID: dependent,
			Rule: not(predicateRule("device_group", "present", source)),
		})
	}

	t.Run("fixed_snapshot_cannot_miss_committed_rule", func(t *testing.T) {
		source, dependent := create(t, "Snapshot source"), create(t, "Snapshot dependent")
		// Both fixed-snapshot isolation levels need the FK cross-check. Use
		// Repeatable Read here to rule out an incidental Serializable SSI
		// abort on the unprotected schema. The mounted apply uses Serializable.
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(f.ctx) }()
		var snapshot string
		if err := tx.QueryRow(ctx, `SELECT pg_current_snapshot()::text`).Scan(&snapshot); err != nil || snapshot == "" {
			t.Fatalf("establish delete snapshot: %q, %v", snapshot, err)
		}
		if err := save(ctx, dependent, source); err != nil {
			t.Fatalf("save after the delete snapshot: %v", err)
		}
		_, err = tx.Exec(ctx, `SELECT fleet_config_delete_resource('group',$1)`, source)
		var postgres *pgconn.PgError
		if !errors.As(err, &postgres) {
			t.Fatalf("delete with older snapshot: wanted a PostgreSQL refusal, got %v", err)
		}
		if postgres.Code != "40001" {
			if postgres.Code != "23001" || postgres.ConstraintName != "device_group_rule_references_source_fk" {
				t.Fatalf("delete with older snapshot: wanted the source foreign key to refuse, got %v", err)
			}
			if !errors.Is(RuleReferenceDeleteError(err), ErrGroupInUse) {
				t.Fatalf("delete with older snapshot: wanted the source restriction mapped to group in use, got %v", err)
			}
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := service.Read(ctx, owner.UserID, owner.ID, source); err != nil {
			t.Fatalf("refused deletion did not preserve source: %v", err)
		}
	})

	t.Run("source_lock_refuses_later_save_without_waiting", func(t *testing.T) {
		source, dependent := create(t, "Locked source"), create(t, "Locked dependent")
		tx, err := pool.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(f.ctx) }()
		// Hold the source row lock taken by deletion and apply's namespace
		// pass, but do not yet take the separate cohort table fence.
		var locked string
		if err := tx.QueryRow(t.Context(), `SELECT id::text FROM device_groups WHERE id=$1 FOR UPDATE`, source).Scan(&locked); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		if err := save(ctx, dependent, locked); !errors.Is(err, ErrUnavailable) || ctx.Err() != nil {
			t.Fatalf("save against an in-flight delete: wanted immediate refusal, got %v (context %v)", err, ctx.Err())
		}
		if _, err := tx.Exec(t.Context(), `SELECT fleet_config_delete_resource('group',$1)`, locked); err != nil {
			t.Fatalf("earlier delete should still be able to proceed: %v", err)
		}
		if err := tx.Commit(t.Context()); err != nil {
			t.Fatal(err)
		}
		var saved bool
		if err := pool.QueryRow(t.Context(), `SELECT EXISTS (SELECT FROM device_group_rules WHERE group_id=$1)`, dependent).Scan(&saved); err != nil || saved {
			t.Fatalf("refused save left a rule: exists=%t, err=%v", saved, err)
		}
	})
}
