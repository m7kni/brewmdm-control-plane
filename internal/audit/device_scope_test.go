package audit_test

import (
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
)

func TestDeviceScopeAuditPersistsEmptyAndFleetSeparately(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pool := startPreauthorizedAuditSchema(t).ApplicationPool()
	actor, subject := uuid.New(), uuid.New()
	first := uuid.MustParse("00000000-0000-4000-8000-000000000001")
	second := uuid.MustParse("00000000-0000-4000-8000-000000000002")
	appender := audit.NewPostgresAppender()
	for _, tc := range []struct {
		name   string
		groups []uuid.UUID
		want   string
	}{
		{"fleet", nil, `null`},
		{"empty", []uuid.UUID{}, `[]`},
		{"groups", []uuid.UUID{second, first}, `["` + first.String() + `","` + second.String() + `"]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entry, err := audit.NewUserDeviceScopeChanged(actor, subject, tc.groups, time.Now().UTC())
			if err != nil {
				t.Fatal(err)
			}
			tx, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			if err := appender.Append(ctx, tx, entry); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			var found int
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='access.user.device-scope.changed'
				AND actor_user_id=$1 AND subject_id=$2 AND actor_device_id IS NULL
				AND data=jsonb_build_object('schemaVersion',1,'deviceGroupIds',$3::jsonb)`, actor, subject, tc.want).Scan(&found); err != nil || found != 1 {
				t.Fatalf("persisted events with deviceGroupIds=%s: %d, want one: %v", tc.want, found, err)
			}
		})
	}
	for _, groups := range [][]uuid.UUID{{first, second, first}, {uuid.Nil}} {
		if _, err := audit.NewUserDeviceScopeChanged(actor, subject, groups, time.Now().UTC()); err == nil {
			t.Errorf("accepted invalid group IDs: %v", groups)
		}
	}
	for _, payload := range []string{`{"schemaVersion":1}`, `{"schemaVersion":1,"deviceGroupIds":["name"]}`, `{"schemaVersion":1,"deviceGroupIds":[],"extra":true}`} {
		_, err := pool.Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data)
			VALUES('access.user.device-scope.changed',$1,$2,now(),$3::jsonb)`, actor, subject, payload)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.ConstraintName != "audit_events_device_scope_check" {
			t.Fatalf("invalid scope %s: %v", payload, err)
		}
	}
}
