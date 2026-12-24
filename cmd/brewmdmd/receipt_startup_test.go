package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestReceiptMaintenanceStartupDiagnosticsAreClosedInProduction(t *testing.T) {
	for _, err := range []error{config.ErrReceiptMaintenanceConfiguration, &receiptMaintenanceFailure{reason: "pool-unavailable"}, &receiptMaintenanceFailure{reason: "authority-invalid"}} {
		var logs bytes.Buffer
		newStartupFailureLogger(config.EnvironmentProduction)(&logs, err)
		var event map[string]any
		if json.Unmarshal(logs.Bytes(), &event) != nil || event["error.subsystem"] != "receipt-maintenance" || event["error.reason"] != receiptMaintenanceFailureReason(err) {
			t.Fatalf("receipt prerequisite not observable: %s", logs.String())
		}
		if _, ok := event["error.cause"]; ok {
			t.Fatal("production startup disclosed underlying errors")
		}
	}
}

// This exercises runServer's actual mount before any HTTP worker or auth
// publisher starts, not just the new runner constructor in isolation.
func TestReceiptMaintenanceRunServerRefusesUnsafeJobBeforeServing(t *testing.T) {
	h, process := receiptRuntimeFixture(t)
	if _, err := h.AdminPool().Exec(t.Context(), `INSERT INTO users(id,role) VALUES('11111111-1111-4111-8111-111111111111','owner'); INSERT INTO mdm_update_latest_resolve_receipts VALUES(sha256('column-proof'::bytea),'11111111-1111-4111-8111-111111111111',sha256('body'::bytea),'{}'::bytea,clock_timestamp())`); err != nil {
		t.Fatal(err)
	}
	setFixtureStartupEnvironment(t, h)
	for _, change := range []struct{ name, apply, undo string }{
		{"superuser", `ALTER ROLE brewmdm_receipt_maintenance SUPERUSER`, `ALTER ROLE brewmdm_receipt_maintenance NOSUPERUSER`},
		{"column_select", `GRANT SELECT(response_json) ON public.mdm_update_latest_resolve_receipts TO brewmdm_receipt_maintenance`, `REVOKE SELECT(response_json) ON public.mdm_update_latest_resolve_receipts FROM brewmdm_receipt_maintenance`},
	} {
		t.Run(change.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			if _, err := h.AdminPool().Exec(ctx, change.apply); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := h.AdminPool().Exec(context.Background(), change.undo); err != nil {
					t.Error(err)
				}
			})
			if change.name == "column_select" {
				var login, current string
				var table, column bool
				if err := h.ReceiptMaintenancePool().QueryRow(ctx, `SELECT session_user,current_user,
 has_table_privilege(current_user,'public.mdm_update_latest_resolve_receipts','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'),
 has_column_privilege(current_user,'public.mdm_update_latest_resolve_receipts','response_json','SELECT')`).Scan(&login, &current, &table, &column); err != nil {
					t.Fatal(err)
				}
				if login != "brewmdm_receipt_maintenance" || current != login || table || !column {
					t.Fatalf("not an authenticated column-only grant: login=%s current=%s table=%v column=%v", login, current, table, column)
				}
				var response []byte
				if err := h.ReceiptMaintenancePool().QueryRow(ctx, `SELECT response_json FROM public.mdm_update_latest_resolve_receipts`).Scan(&response); err != nil || string(response) != "{}" {
					t.Fatalf("column grant did not expose real receipt: %v", err)
				}
				t.Log("authenticated job read real receipt body with table privilege=false and column privilege=true")
			}
			if err := runServer(ctx); receiptMaintenanceFailureReason(err) != "authority-invalid" {
				t.Errorf("runServer did not enforce job prerequisite before serving: %v", err)
			}
			if _, err := h.AdminPool().Exec(ctx, change.undo); err != nil {
				t.Fatal(err)
			}
			restored, cleanup, err := newReceiptMaintenanceRuntime(ctx, process, nil)
			defer cleanup()
			if err != nil || restored == nil {
				t.Fatalf("revocation did not restore valid job startup: %v", err)
			}
		})
	}
}

func setFixtureStartupEnvironment(t *testing.T, h *testdb.Harness) {
	t.Helper()
	values := servingEnvironment("https://issuer.example.test")
	values["BREWMDM_DEPLOYMENT_ENVIRONMENT"] = "development"
	authority := func(pool *pgxpool.Pool) string {
		cfg := pool.Config().ConnConfig
		u, err := url.Parse(cfg.ConnString())
		if err != nil {
			t.Fatal(err)
		}
		u.User = url.UserPassword(cfg.User, cfg.Password)
		return u.String()
	}
	values["BREWMDM_DATABASE_URL"] = authority(h.ApplicationPool())
	values["BREWMDM_MIGRATION_DATABASE_URL"] = authority(h.MigrationPool())
	values["BREWMDM_RECEIPT_MAINTENANCE_DATABASE_URL"] = authority(h.ReceiptMaintenancePool())
	for key, value := range values {
		t.Setenv(key, value)
	}
}
