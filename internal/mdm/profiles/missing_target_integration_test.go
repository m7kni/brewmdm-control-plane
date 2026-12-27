package profiles

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// Snapshot every MDM table, including queues, documents and receipts, as well
// as audit/outbox rows. Compare contents, not just counts, after a refusal.
func missingTargetEffects(ctx context.Context, t *testing.T, h *testdb.Harness) map[string]string {
	t.Helper()
	rows, err := h.AdminPool().Query(ctx, `SELECT tablename FROM pg_tables WHERE schemaname='public' AND (tablename LIKE 'mdm_%' OR tablename IN ('audit_events','outbox_events')) ORDER BY tablename`)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, name)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		t.Fatal(err)
	}
	result := map[string]string{}
	for _, table := range tables {
		var value string
		if err := h.AdminPool().QueryRow(ctx, `SELECT COALESCE(jsonb_agg(row ORDER BY row::text)::text,'[]') FROM (SELECT to_jsonb(t) AS row FROM `+pgx.Identifier{table}.Sanitize()+` t) rows`).Scan(&value); err != nil {
			t.Fatal(err)
		}
		result[table] = value
	}
	return result
}

func TestMissingTargetProfileMutations(t *testing.T) {
	t.Parallel()
	h := startProfileSchema(t)
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	session := seedProfileOwner(ctx, t, h)
	target := seedProfileDeliveryTarget(ctx, t, h)
	store := NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender())
	validator := fixtureValidator(t)
	service, err := NewService(store, validator)
	if err != nil {
		t.Fatal(err)
	}
	for _, operation := range []string{"upload", "remove", "upload_callback"} {
		t.Run(operation, func(t *testing.T) {
			callbacks := 0
			call := func(callCtx context.Context, id uuid.UUID) error {
				switch operation {
				case "upload":
					_, err := service.Upload(callCtx, session, id.String(), []byte(validProfileXML()), "missing-target-upload")
					return err
				case "remove":
					_, err := service.Remove(callCtx, session, id.String(), "com.example.profile", "missing-target-remove")
					return err
				default:
					command := uuid.NewString()
					payload, err := installProfileCommand(command, []byte(validProfileXML()))
					if err != nil {
						t.Fatal(err)
					}
					_, err = store.storeAndEnqueue(callCtx, session, validator, []byte(validProfileXML()), id.String(), command, payload, "missing-target-callback", "raw_upload", "upload", func(pgx.Tx, Delivery, bool) error { callbacks++; return nil })
					return err
				}
			}
			before := missingTargetEffects(ctx, t, h)
			if err := call(ctx, uuid.New()); !errors.Is(err, ErrNotFound) {
				t.Errorf("missing target: want typed ErrNotFound, got %v", err)
			}
			if callbacks != 0 {
				t.Errorf("refused target invoked callback %d times", callbacks)
			}
			if after := missingTargetEffects(ctx, t, h); !reflect.DeepEqual(before, after) {
				t.Fatal("missing target changed MDM/audit/outbox contents")
			}
			cancelled, stop := context.WithCancel(ctx)
			stop()
			if err := call(cancelled, target); !errors.Is(err, context.Canceled) || errors.Is(err, ErrNotFound) {
				t.Errorf("cancellation classification changed: %v", err)
			}
			if _, err := h.ApplicationPool().Exec(ctx, `UPDATE access_assignments SET role='auditor' WHERE user_id=$1`, session.UserID); err != nil {
				t.Fatal(err)
			}
			authorityErr := call(ctx, target)
			if _, err := h.ApplicationPool().Exec(ctx, `UPDATE access_assignments SET role='owner' WHERE user_id=$1`, session.UserID); err != nil {
				t.Fatal(err)
			}
			if !errors.Is(authorityErr, ErrForbidden) {
				t.Errorf("authority classification changed: %v", authorityErr)
			}
			if _, err := h.AdminPool().Exec(ctx, `REVOKE SELECT ON mdm_enrolments FROM brewmdm_app`); err != nil {
				t.Fatal(err)
			}
			storageErr := call(ctx, target)
			if _, err := h.AdminPool().Exec(ctx, `GRANT SELECT ON mdm_enrolments TO brewmdm_app`); err != nil {
				t.Fatal(err)
			}
			var databaseErr *pgconn.PgError
			if !errors.As(storageErr, &databaseErr) || databaseErr.Code != "42501" || errors.Is(storageErr, ErrNotFound) {
				t.Errorf("storage classification changed: %v", storageErr)
			}
			if after := missingTargetEffects(ctx, t, h); !reflect.DeepEqual(before, after) {
				t.Fatal("non-missing refusal changed MDM/audit/outbox contents")
			}
		})
	}
}
