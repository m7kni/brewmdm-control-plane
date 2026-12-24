package layercompose

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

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

func TestMissingTargetLayerMutations(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	operator := layerSession(t, h, "operator")
	auditor := layerSession(t, h, "auditor")
	target := layerEnrolment(t, h)
	validator, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	a := NewAuthoring(h.ApplicationPool(), validator, nil)
	for _, operation := range []string{"upsert", "retract"} {
		t.Run(operation, func(t *testing.T) {
			callbacks := 0
			call := func(callCtx context.Context, session auth.Session, id uuid.UUID) error {
				if operation == "upsert" {
					_, err := a.UpsertProfile(callCtx, session, id.String(), q4Profile(), "raw_upload", "missing-target-upsert", "", func(pgx.Tx, profiles.Delivery, bool) error { callbacks++; return nil })
					return err
				}
				_, _, err := a.RetractProfile(callCtx, session, id.String(), "com.example.profile", "missing-target-retract")
				return err
			}
			before := missingTargetEffects(ctx, t, h)
			if err := call(ctx, operator, uuid.New()); !errors.Is(err, profiles.ErrNotFound) {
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
			if err := call(cancelled, operator, target); !errors.Is(err, context.Canceled) || errors.Is(err, profiles.ErrNotFound) {
				t.Errorf("cancellation classification changed: %v", err)
			}
			if err := call(ctx, auditor, target); !errors.Is(err, profiles.ErrForbidden) {
				t.Errorf("authority classification changed: %v", err)
			}
			if _, err := h.AdminPool().Exec(ctx, `REVOKE SELECT ON mdm_enrolments FROM brewmdm_app`); err != nil {
				t.Fatal(err)
			}
			storageErr := call(ctx, operator, target)
			if _, err := h.AdminPool().Exec(ctx, `GRANT SELECT ON mdm_enrolments TO brewmdm_app`); err != nil {
				t.Fatal(err)
			}
			var databaseErr *pgconn.PgError
			if !errors.As(storageErr, &databaseErr) || databaseErr.Code != "42501" || errors.Is(storageErr, profiles.ErrNotFound) {
				t.Errorf("storage classification changed: %v", storageErr)
			}
			if after := missingTargetEffects(ctx, t, h); !reflect.DeepEqual(before, after) {
				t.Fatal("non-missing refusal changed MDM/audit/outbox contents")
			}
		})
	}
}
