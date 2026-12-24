package main

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func subscriptionFleet(t *testing.T, size int) *testdb.Harness {
	t.Helper()
	h := maintenanceSubscriptionFixture(t)
	ctx := t.Context()
	pool := h.MigrationPool()
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation)
 SELECT 'fleet-'||i,'macos','Mac','macOS','27.0',gen_random_uuid() FROM generate_series(1,$1::int) i`, size-1); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally,ddm_client_capabilities)
 SELECT gen_random_uuid(),d.device_channel_id,d.device_channel_id,e.enrolment_type,true,true,e.topic,e.push_magic,e.token_hex,1,e.ddm_client_capabilities
 FROM mdm_devices d CROSS JOIN mdm_enrolments e WHERE d.device_channel_id LIKE 'fleet-%';
 WITH report AS (
 INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation)
 SELECT gen_random_uuid(),e.id,jsonb_build_object('StatusItems',jsonb_build_object('management.client-capabilities',e.ddm_client_capabilities),'Errors','[]'::jsonb),sha256(e.id::text::bytea),d.authentication_generation FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.normalised_id LIKE 'fleet-%' RETURNING id,enrolment_id
 ) INSERT INTO mdm_declaration_status_facts(enrolment_id,status_item,path,value,report_id,observed_at) SELECT e.id,'management.client-capabilities','management.client-capabilities',e.ddm_client_capabilities,r.id,clock_timestamp() FROM report r JOIN mdm_enrolments e ON e.id=r.enrolment_id;
 INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) SELECT id,'test' FROM mdm_enrolments WHERE normalised_id LIKE 'fleet-%'`); err != nil {
		t.Fatal(err)
	}
	return h
}

func TestSubscriptionPageAdvancesAndWraps(t *testing.T) {
	h := subscriptionFleet(t, 1025)
	ctx := t.Context()
	runner := isolationRunner(t, h)
	// Leave the first and last enrolments ready. Paused enrolments still
	// consume page positions, without making this test run thousands of transactions.
	rows, err := h.ApplicationPool().Query(ctx, `SELECT id FROM mdm_enrolments ORDER BY id OFFSET 1 LIMIT 1023`)
	if err != nil {
		t.Fatal(err)
	}
	paused, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range paused {
		for range 3 {
			runner.subscriptions.Record(id, true)
		}
	}
	for tick, want := range []int{1, 2} {
		if err := runner.recomputeStatusSubscriptions(ctx); err != nil {
			t.Fatal(err)
		}
		var got int
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(DISTINCT enrolment_id) FROM mdm_declaration_assignments`).Scan(&got); err != nil || got != want {
			t.Fatalf("tick %d assigned %d enrolments, want %d: %v", tick+1, got, want, err)
		}
	}
	if _, err := h.MigrationPool().Exec(ctx, `DELETE FROM mdm_declaration_assignments WHERE enrolment_id=(SELECT id FROM mdm_enrolments ORDER BY id LIMIT 1)`); err != nil {
		t.Fatal(err)
	}
	if err := runner.recomputeStatusSubscriptions(ctx); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_declaration_assignments`).Scan(&n); err != nil || n != 4 {
		t.Fatalf("after wrap got %d assignments: %v", n, err)
	}
}

func TestSubscriptionPagePreservesUnchangedRows(t *testing.T) {
	h := maintenanceSubscriptionFixture(t)
	ctx := t.Context()
	runner := isolationRunner(t, h)
	versions := func() string {
		t.Helper()
		if err := runner.recomputeStatusSubscriptions(ctx); err != nil {
			t.Fatal(err)
		}
		var v string
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT string_agg(xmin::text,',' ORDER BY identifier) || '/' ||
 (SELECT xmin::text FROM mdm_enrolment_declaration_manifests) FROM mdm_declarations WHERE origin='status_subscription'`).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	if before, after := versions(), versions(); before != after {
		t.Fatalf("unchanged declaration/manifest row versions changed from %s to %s", before, after)
	}
}

func TestSubscriptionPageScanFailureStillRunsLaterJobs(t *testing.T) {
	h := maintenanceSubscriptionFixture(t)
	ctx := t.Context()
	runner := isolationRunner(t, h)
	if _, err := h.MigrationPool().Exec(ctx, `REVOKE SELECT ON mdm_enrolment_declarative_state FROM brewmdm_app`); err != nil {
		t.Fatal(err)
	}
	continued := false
	runner.migrationWaveNotices = func(ctx context.Context) error { continued = ctx.Err() == nil; return nil }
	err := runner.sweep(ctx)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "42501" || !continued {
		t.Fatalf("scan error=%v, later maintenance ran=%t", err, continued)
	}
}
