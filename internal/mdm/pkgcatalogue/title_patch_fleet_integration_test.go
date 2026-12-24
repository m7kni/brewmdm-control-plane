package pkgcatalogue_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
)

type statementCounter struct{ count atomic.Int64 }

func (counter *statementCounter) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	counter.count.Add(1)
	return ctx
}
func (*statementCounter) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// copyMac gives the report copies of one Mac: its enrolment, access rights,
// commands with their answers, app list, assignment and install attempt.
func (f deliveryFixture) copyMac(t *testing.T, mac uuid.UUID, copies int) {
	t.Helper()
	conn, err := f.h.MigrationPool().Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := conn.Exec(f.ctx, sql, args...); err != nil {
			t.Fatalf("%.300s: %v", sql, err)
		}
	}
	exec(`CREATE FUNCTION pg_temp.renamed(source text, ids text[], n int) RETURNS text LANGUAGE plpgsql AS $$
 DECLARE id text; BEGIN FOREACH id IN ARRAY ids LOOP source := replace(source, id, md5(id || n)::uuid::text); END LOOP; RETURN source; END $$`)
	var ids []string
	if err := conn.QueryRow(f.ctx, `SELECT array_agg(DISTINCT id) FROM (
 SELECT $1::text id UNION ALL SELECT authentication_generation::text FROM mdm_devices d JOIN mdm_enrolments e USING(device_channel_id) WHERE e.id=$1::uuid
 UNION ALL SELECT right(device_channel_id,36) FROM mdm_enrolments WHERE id=$1::uuid
 UNION ALL SELECT unnest(ARRAY[q.id::text,c.id::text,c.command_uuid::text]) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1::uuid
 UNION ALL SELECT id::text FROM mdm_enterprise_application_deliveries WHERE enrolment_id=$1::uuid
 UNION ALL SELECT id::text FROM mdm_package_catalogue_delivery_attempts WHERE enrolment_id=$1::uuid
 UNION ALL SELECT id::text FROM mdm_package_catalogue_assignments WHERE enrolment_id=$1::uuid) x`, mac.String()).Scan(&ids); err != nil {
		t.Fatal(err)
	}
	channel := `(SELECT device_channel_id FROM mdm_enrolments WHERE id='` + mac.String() + `')`
	own := `t.enrolment_id='` + mac.String() + `'`
	for _, table := range [][2]string{
		{"mdm_devices", "t.device_channel_id=" + channel}, {"mdm_enrolments", "t.id='" + mac.String() + "'"}, {"mdm_issued_access_rights", own},
		{"mdm_device_os_observations", "t.device_channel_id=" + channel}, {"mdm_commands", "t.id IN (SELECT command_id FROM mdm_enrolment_queue WHERE enrolment_id='" + mac.String() + "')"},
		{"mdm_enrolment_queue", own}, {"mdm_command_results", own}, {"mdm_catalogue_inventory_receipts", own}, {"mdm_package_catalogue_assignments", own},
		{"mdm_enterprise_application_deliveries", own}, {"mdm_package_catalogue_delivery_attempts", own},
	} {
		var columns string
		if err := conn.QueryRow(f.ctx, `SELECT string_agg(quote_ident(attname),',') FROM pg_attribute WHERE attrelid=$1::regclass AND attnum>0 AND NOT attisdropped AND attidentity='' AND attgenerated=''`, table[0]).Scan(&columns); err != nil {
			t.Fatal(err)
		}
		exec(`ALTER TABLE ` + table[0] + ` DISABLE TRIGGER USER`)
		raw := "NULL::bytea"
		if strings.Contains(columns, "raw_payload") {
			raw = "t.raw_payload"
		}
		exec(`INSERT INTO `+table[0]+` (`+columns+`) SELECT `+strings.Replace(columns, "raw_payload", "source_payload", 1)+` FROM (SELECT s.source_payload, (jsonb_populate_record(NULL::`+table[0]+`, pg_temp.renamed(s.j, $1, n)::jsonb)).*
 FROM (SELECT `+raw+` AS source_payload, (to_jsonb(t) - 'raw_payload')::text j FROM `+table[0]+` t WHERE `+table[1]+`) s CROSS JOIN generate_series(1,$2::int) n) copied`, ids, copies)
		exec(`ALTER TABLE ` + table[0] + ` ENABLE TRIGGER USER`)
	}
	exec(`ANALYZE`)
}

func titlePatchEvidence(t *testing.T, f deliveryFixture, pool *pgxpool.Pool, now time.Time) []pkgcatalogue.TitlePatchEvidence {
	t.Helper()
	tx, err := pool.BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(f.ctx)) }()
	evidence, err := pkgcatalogue.ReadTitlePatchEvidence(f.ctx, tx, "", now)
	if err != nil {
		t.Fatal(err)
	}
	return evidence
}

// installedMac is a Mac whose install was sent and acknowledged, and which then
// reported the installed app among others.
func (f deliveryFixture) installedMac(t *testing.T) uuid.UUID {
	t.Helper()
	mac, _ := f.queuedInstall(t)
	installUUID, _ := f.sent(t, mac)
	f.answer(t, mac, installUUID, nil)
	list := []any{tool("1.2.3")}
	for index := range 80 {
		list = append(list, map[string]any{"Identifier": fmt.Sprintf("com.example.other-%d", index), "Name": "Other", "ShortVersion": "1.0", "Version": "1", "Installing": false, "BundleSize": 1000000})
	}
	f.answerStandingInventory(t, mac, map[string]any{"InstalledApplicationList": list})
	return mac
}

// The report asks about all Macs at once: more Macs mean no more statements,
// and each Mac has the evidence that it has alone. BREWMDM_TITLE_PATCH_MACS
// sets another number of Macs, to measure the time.
func TestTitlePatchEvidenceReadsAFleetInAFixedNumberOfStatements(t *testing.T) {
	t.Parallel()
	copies := 40
	if value, err := strconv.Atoi(os.Getenv("BREWMDM_TITLE_PATCH_MACS")); err == nil {
		copies = value - 1
	}
	f, _ := newHostedFixture(t)
	f.ctx = t.Context() // The fixture's own deadline is too short for thousands of Macs.
	mac := f.installedMac(t)
	counter := &statementCounter{}
	config := f.h.ApplicationPool().Config().Copy()
	config.ConnConfig.Tracer = counter
	pool, err := pgxpool.NewWithConfig(f.ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	now := time.Now().UTC()
	alone := titlePatchEvidence(t, f, pool, now)
	statements := counter.count.Swap(0)
	if len(alone) != 1 || len(alone[0].Targets) != 1 || alone[0].Targets[0].InventoryState != "reported" || alone[0].Targets[0].Attempt == nil || alone[0].Targets[0].Desired == nil {
		t.Fatalf("one installed Mac = %+v", alone)
	}
	f.copyMac(t, mac, copies)
	start := time.Now()
	fleet := titlePatchEvidence(t, f, pool, now)
	t.Logf("%d Macs: %s, %d statements", copies+1, time.Since(start), counter.count.Load())
	if got := counter.count.Load(); got != statements {
		t.Errorf("%d Macs took %d statements, one took %d", copies+1, got, statements)
	}
	if len(fleet) != 1 || len(fleet[0].Targets) != copies+1 {
		t.Fatalf("%d titles, want one with %d Macs", len(fleet), copies+1)
	}
	// A copy differs from its Mac in the identifiers alone.
	text := func(target pkgcatalogue.TitlePatchTarget) string {
		target.EnrolmentID = ""
		attempt := *target.Attempt
		attempt.Delivery.ID = ""
		target.Attempt = nil
		raw, err := json.Marshal([]any{target, attempt})
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	previous := ""
	for _, target := range fleet[0].Targets {
		if target.EnrolmentID <= previous {
			t.Fatal("the Macs are not in the order of their enrolments")
		}
		previous = target.EnrolmentID
		if target.Attempt == nil {
			t.Fatalf("%s has no attempt", target.EnrolmentID)
		}
		if got, want := text(target), text(alone[0].Targets[0]); got != want {
			t.Fatalf("a Mac in the fleet has\n%s\nand alone\n%s", got, want)
		}
	}
}
