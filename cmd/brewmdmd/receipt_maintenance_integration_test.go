package main

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	limits "github.com/m7kni/brewmdm-protocol/go/maintenance"
)

func receiptRuntimeFixture(t *testing.T) (*testdb.Harness, config.Config) {
	t.Helper()
	files := fstest.MapFS{}
	paths, err := filepath.Glob("../../db/schema/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		raw, err := os.ReadFile(path) // #nosec G304 -- fixed repository-owned schema glob, not caller input.
		if err != nil {
			t.Fatal(err)
		}
		files[filepath.Base(path)] = &fstest.MapFile{Data: raw}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	source, err = appschema.WithMigrations(source, os.DirFS("../../db/migrations"))
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	cfg := h.ReceiptMaintenancePool().Config().ConnConfig
	authority, err := url.Parse(cfg.ConnString())
	if err != nil {
		t.Fatal(err)
	}
	authority.User = url.UserPassword(cfg.User, cfg.Password)
	// testcontainers maps PostgreSQL to a loopback port, the explicitly permitted
	// local development TLS exception. All nonlocal deployments remain verify-full.
	return h, config.Config{Environment: config.EnvironmentDevelopment, ReceiptMaintenanceDatabaseURL: authority.String()}
}

func TestReceiptMaintenanceProductionRunnerSchedulesBoundedPruning(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	h, process := receiptRuntimeFixture(t)
	if _, err := h.AdminPool().Exec(ctx, `INSERT INTO users(id,role) VALUES('11111111-1111-4111-8111-111111111111','owner')`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.AdminPool().Exec(ctx, `INSERT INTO mdm_update_latest_resolve_receipts SELECT sha256(n::text::bytea),'11111111-1111-4111-8111-111111111111',sha256('body'::bytea),'{}'::bytea,clock_timestamp()-make_interval(secs=>$1::double precision) FROM generate_series(1,$2::integer) n`, int64(limits.RetentionMaintenanceV1TransientStateRetentionSeconds)+1, int(limits.RetentionMaintenanceV1TransientMaintenanceBatchSize)+2); err != nil {
		t.Fatal(err)
	}
	if _, err := h.AdminPool().Exec(ctx, `INSERT INTO mdm_update_latest_resolve_receipts VALUES(sha256('recent'::bytea),'11111111-1111-4111-8111-111111111111',sha256('body'::bytea),'{}'::bytea,clock_timestamp())`); err != nil {
		t.Fatal(err)
	}
	lock, err := h.AdminPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Rollback(context.Background()) }()
	if _, err = lock.Exec(ctx, `SELECT 1 FROM mdm_update_latest_resolve_receipts WHERE idempotency_digest=sha256('1'::bytea) FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	service, cleanup, err := newReceiptMaintenanceRuntime(ctx, process, slog.New(slog.NewJSONHandler(&logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	runner := service.(*receiptMaintenanceRunner)
	reached := make(chan time.Duration)
	tick := make(chan bool)
	runner.wait = func(ctx context.Context, d time.Duration) bool {
		select {
		case reached <- d:
		case <-ctx.Done():
			return false
		}
		select {
		case result := <-tick:
			return result
		case <-ctx.Done():
			return false
		}
	}
	done := make(chan error, 1)
	go func() { done <- service.Run(ctx) }()
	wait := func() {
		t.Helper()
		select {
		case cadence := <-reached:
			if cadence != time.Duration(limits.RetentionMaintenanceV1TransientMaintenanceCadenceSeconds)*time.Second {
				t.Fatal("runner cadence not protocol-owned")
			}
		case err := <-done:
			t.Fatalf("runner ended: %v", err)
		case <-time.After(time.Minute):
			t.Fatal("scheduled runner did not reach tick")
		}
	}
	count := func() int {
		t.Helper()
		var n int
		if err := h.AdminPool().QueryRow(ctx, `SELECT count(*) FROM mdm_update_latest_resolve_receipts`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	wait()
	if n := count(); n != 3 {
		t.Fatalf("one scheduled sweep must prune exactly one batch and skip locks: remaining=%d", n)
	}
	tick <- true
	wait()
	if n := count(); n != 2 {
		t.Fatalf("next real runner tick did not drain unlocked backlog: %d", n)
	}
	if err = lock.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	tick <- true
	wait()
	if n := count(); n != 1 {
		t.Fatalf("released old receipt not pruned or recent receipt lost: %d", n)
	}
	tick <- false
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs.String(), `"pruned":`+fmt.Sprint(limits.RetentionMaintenanceV1TransientMaintenanceBatchSize)) {
		t.Fatal("no observable successful bounded sweep")
	}
}

func TestReceiptMaintenanceFailedTickIsObservableAndRecoversNextTick(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	h, process := receiptRuntimeFixture(t)
	var logs bytes.Buffer
	service, cleanup, err := newReceiptMaintenanceRuntime(ctx, process, slog.New(slog.NewJSONHandler(&logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if _, err = h.AdminPool().Exec(ctx, `INSERT INTO users(id,role) VALUES('11111111-1111-4111-8111-111111111111','owner'); INSERT INTO mdm_update_latest_resolve_receipts VALUES(sha256('retry'::bytea),'11111111-1111-4111-8111-111111111111',sha256('body'::bytea),'{}'::bytea,clock_timestamp()-interval '2 days')`); err != nil {
		t.Fatal(err)
	}
	grant := func() {
		t.Helper()
		if _, err := h.AdminPool().Exec(context.Background(), `GRANT EXECUTE ON FUNCTION public.prune_mdm_update_latest_resolve_receipts(integer) TO brewmdm_receipt_maintenance`); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = h.AdminPool().Exec(ctx, `REVOKE EXECUTE ON FUNCTION public.prune_mdm_update_latest_resolve_receipts(integer) FROM brewmdm_receipt_maintenance`); err != nil {
		t.Fatal(err)
	}
	defer grant()
	runner := service.(*receiptMaintenanceRunner)
	ticks := 0
	runner.wait = func(_ context.Context, cadence time.Duration) bool {
		if cadence != time.Duration(limits.RetentionMaintenanceV1TransientMaintenanceCadenceSeconds)*time.Second {
			t.Error("failed tick changed cadence")
		}
		ticks++
		if ticks == 1 {
			if !strings.Contains(logs.String(), "receipt maintenance sweep failed") || strings.Contains(logs.String(), "permission denied") {
				t.Error("failed tick not safely observable")
			}
			grant()
			return true
		}
		return false
	}
	if err = service.Run(ctx); err != nil {
		t.Fatalf("one failed prune must not terminate maintenance supervision: %v", err)
	}
	var remaining int
	if err = h.AdminPool().QueryRow(ctx, `SELECT count(*) FROM mdm_update_latest_resolve_receipts`).Scan(&remaining); err != nil || remaining != 0 || ticks != 2 {
		t.Fatalf("next bounded scheduled tick did not recover: receipts=%d ticks=%d err=%v", remaining, ticks, err)
	}
}

func TestReceiptMaintenanceAuthenticatesAndRejectsAuthorityShortcuts(t *testing.T) {
	h, process := receiptRuntimeFixture(t)
	ctx := t.Context()
	service, cleanup, err := newReceiptMaintenanceRuntime(ctx, process, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	runner := service.(*receiptMaintenanceRunner)
	var login, current string
	if err = runner.pool.QueryRow(ctx, `SELECT session_user,current_user`).Scan(&login, &current); err != nil || login != "brewmdm_receipt_maintenance" || login != current {
		t.Fatalf("not independent authenticated job: login=%s current=%s err=%v", login, current, err)
	}
	for _, pool := range []*pgxpool.Pool{h.ApplicationPool(), h.DeliveryPool(), h.AssetPool()} {
		if err = verifyReceiptMaintenanceAuthority(ctx, pool); err == nil {
			t.Fatal("ordinary role passed job authority check")
		}
		for _, sql := range []string{`SELECT public.prune_mdm_update_latest_resolve_receipts(1)`, `SET ROLE brewmdm_receipt_maintenance`, `DELETE FROM mdm_update_latest_resolve_receipts`, `UPDATE mdm_update_latest_resolve_receipts SET created_at=clock_timestamp()`} {
			if _, err = pool.Exec(ctx, sql); err == nil {
				t.Fatalf("ordinary role acquired maintenance power: %s", sql)
			}
		}
	}
	for _, sql := range []string{`DELETE FROM mdm_update_latest_resolve_receipts`, `SELECT * FROM mdm_update_latest_resolve_receipts`, `INSERT INTO users(id,role) VALUES(gen_random_uuid(),'owner')`, `SET ROLE brewmdm_app`} {
		if _, err = runner.pool.Exec(ctx, sql); err == nil {
			t.Fatalf("job acquired request/direct deletion power: %s", sql)
		}
	}
	for _, change := range []struct{ apply, undo string }{
		{`GRANT brewmdm_app TO brewmdm_receipt_maintenance`, `REVOKE brewmdm_app FROM brewmdm_receipt_maintenance`},
		{`GRANT brewmdm_receipt_maintenance TO brewmdm_app`, `REVOKE brewmdm_receipt_maintenance FROM brewmdm_app`},
		{`ALTER ROLE brewmdm_receipt_maintenance SUPERUSER`, `ALTER ROLE brewmdm_receipt_maintenance NOSUPERUSER`},
	} {
		func() {
			if _, err = h.AdminPool().Exec(ctx, change.apply); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if _, err := h.AdminPool().Exec(ctx, change.undo); err != nil {
					t.Error(err)
				}
			}()
			if err = verifyReceiptMaintenanceAuthority(ctx, runner.pool); err == nil {
				t.Fatalf("unsafe job accepted after %s", change.apply)
			}
			if _, cleanupUnsafe, err := newReceiptMaintenanceRuntime(ctx, process, nil); err == nil {
				cleanupUnsafe()
				t.Fatal("startup accepted unsafe named role")
			}
		}()
	}
	// Column ACLs confer effective authority without setting any table ACL bit.
	// Check each supported column privilege through the authenticated job pool,
	// not just the administrator's GRANT statement or a SET ROLE connection.
	for _, privilege := range []string{"SELECT", "INSERT", "UPDATE", "REFERENCES"} {
		t.Run("column_"+privilege, func(t *testing.T) {
			ctx := t.Context()
			grant := `GRANT ` + privilege + ` (response_json) ON public.mdm_update_latest_resolve_receipts TO brewmdm_receipt_maintenance`
			revoke := `REVOKE ` + privilege + ` (response_json) ON public.mdm_update_latest_resolve_receipts FROM brewmdm_receipt_maintenance`
			if _, err := h.AdminPool().Exec(ctx, grant); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := h.AdminPool().Exec(context.Background(), revoke); err != nil {
					t.Error(err)
				}
			})
			var table, column bool
			if err := runner.pool.QueryRow(ctx, `SELECT
 has_table_privilege(current_user,'public.mdm_update_latest_resolve_receipts','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'),
 has_column_privilege(current_user,'public.mdm_update_latest_resolve_receipts','response_json',$1)`, privilege).Scan(&table, &column); err != nil {
				t.Fatal(err)
			}
			if table || !column {
				t.Fatalf("column-only grant not effective: table=%v column=%v", table, column)
			}
			t.Logf("authenticated job: %s(response_json) effective=%v; any table privilege=%v", privilege, column, table)
			if err := verifyReceiptMaintenanceAuthority(ctx, runner.pool); err == nil {
				t.Error("authority guard accepted effective column-only receipt privilege")
			}
			unsafe, closeUnsafe, err := newReceiptMaintenanceRuntime(ctx, process, nil)
			closeUnsafe()
			if unsafe != nil || receiptMaintenanceFailureReason(err) != "authority-invalid" {
				t.Error("startup accepted effective column-only receipt privilege")
			}
			if _, err := h.AdminPool().Exec(ctx, revoke); err != nil {
				t.Fatal(err)
			}
			if err := runner.pool.QueryRow(ctx, `SELECT has_column_privilege(current_user,'public.mdm_update_latest_resolve_receipts','response_json',$1)`, privilege).Scan(&column); err != nil || column {
				t.Fatalf("column privilege survived revoke: column=%v err=%v", column, err)
			}
			if err := verifyReceiptMaintenanceAuthority(ctx, runner.pool); err != nil {
				t.Fatalf("revoked pool not restored: %v", err)
			}
			restored, closeRestored, err := newReceiptMaintenanceRuntime(ctx, process, nil)
			defer closeRestored()
			if err != nil || restored == nil {
				t.Fatalf("startup refused restored pool: %v", err)
			}
			// The sole intended receipt capability still executes after recovery.
			if err := restored.(*receiptMaintenanceRunner).sweep(ctx); err != nil {
				t.Fatal(err)
			}
		})
	}
	for _, bad := range []string{"NULL", "0", fmt.Sprint(limits.RetentionMaintenanceV1MaintenanceBatchSizeMaximum + 1)} {
		if _, err = runner.pool.Exec(ctx, `SELECT public.prune_mdm_update_latest_resolve_receipts(`+bad+`)`); err == nil {
			t.Fatal("unbounded batch accepted")
		}
	}
}

func TestReceiptMaintenanceStartupFailsClosedAndNeverUsesAppFallback(t *testing.T) {
	t.Parallel()
	h, process := receiptRuntimeFixture(t)
	ctx := t.Context()
	for _, authority := range []string{"", "postgres://sentinel%invalid", h.ApplicationPool().Config().ConnString()} {
		bad := process
		bad.ReceiptMaintenanceDatabaseURL = authority
		service, cleanup, err := newReceiptMaintenanceRuntime(ctx, bad, nil)
		cleanup()
		if err == nil || service != nil || strings.Contains(err.Error(), "sentinel") {
			t.Fatal("missing/wrong/invalid authority not safely refused")
		}
	}
	parsed, err := url.Parse(process.ReceiptMaintenanceDatabaseURL)
	if err != nil {
		t.Fatal(err)
	}
	parsed.User = url.UserPassword("brewmdm_receipt_maintenance", "synthetic-unavailable-receipt-password")
	process.ReceiptMaintenanceDatabaseURL = parsed.String()
	service, cleanup, err := newReceiptMaintenanceRuntime(ctx, process, nil)
	cleanup()
	if err == nil || service != nil || err.Error() != "receipt maintenance database is unavailable" {
		t.Fatalf("unavailable pool not safely refused: %v", err)
	}
}
