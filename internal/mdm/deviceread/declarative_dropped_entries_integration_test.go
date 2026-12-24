package deviceread

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/retention"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

type droppedEntriesPolicy struct{}

func (droppedEntriesPolicy) Window(retention.Class) (time.Duration, bool) {
	return 30 * 24 * time.Hour, true
}
func (droppedEntriesPolicy) BatchSize(retention.Class) (int, bool) { return 100, true }

type droppedEntriesAudit struct{}

func (droppedEntriesAudit) AppendRetentionMaintenance(context.Context, pgx.Tx, retention.AuditRecord) error {
	return nil
}

// The device record counts what was left out of the reports applied since the
// last full report was applied. A report sent again counts from when it is
// applied again, not from when it first arrived.
func TestDeclarativeReadCountsEntriesLeftOutInApplicationOrder(t *testing.T) {
	t.Parallel()
	harness := startDeviceReadHarness(t)
	ctx := context.Background()
	mac := seedMacEndpoint(ctx, t, harness, "declarative-read-dropped")
	engine := declarative.NewPostgresEngine(harness.ApplicationPool(), false)
	if err := engine.Enable(ctx, mac.enrolment, "dropped-entries-test"); err != nil {
		t.Fatal(err)
	}
	// A package entry without an identifier cannot be stored, so it is left out.
	report := func(build string, full bool, leftOut int) string {
		entries := strings.TrimSuffix(strings.Repeat("{},", leftOut), ",")
		return fmt.Sprintf(`{"StatusItems":{"device.operating-system.build-version":%q,"package.list":[%s]},"Errors":[],"FullReport":%t}`, build, entries, full)
	}
	expect := func(step string, want int64) {
		t.Helper()
		var result MDMDeclarative
		if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
			var err error
			result, err = readMDMDeclarative(ctx, tx, mac.channel, 10)
			return err
		}); err != nil || len(result.Channels) != 1 {
			t.Fatalf("read: %v %#v", err, result)
		}
		if got := result.Channels[0].StatusEntriesDropped; got != want {
			t.Fatalf("after %s, entries left out = %d, want %d", step, got, want)
		}
	}
	send := func(step, body string, want int64) {
		t.Helper()
		if _, err := engine.Serve(ctx, mac.request("status", []byte(body))); err != nil {
			t.Fatal(err)
		}
		expect(step, want)
	}
	older := report("older-full", true, 2)
	partial := report("partial", false, 3)
	send("a first full report", report("first-full", true, 7), 7)
	send("a later full report", older, 2)
	send("a partial report", partial, 5)
	send("the same partial report again", partial, 5)
	send("a whole full report", report("whole-full", true, 0), 0)
	send("the partial report applied again", partial, 3)
	send("the older full report applied again", older, 2)
	send("a partial report after it", partial, 5)

	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE mdm_declaration_status_reports SET received_at=received_at-interval '40 days' WHERE enrolment_id=$1`, mac.enrolment); err != nil {
		t.Fatal(err)
	}
	result, err := retention.NewService(harness.ApplicationPool(), droppedEntriesAudit{}).Run(ctx, retention.RunInput{RunID: uuid.NewString(), Class: retention.RawInventoryEvidence, Policy: droppedEntriesPolicy{}})
	if err != nil || result.AffectedCount() == 0 {
		t.Fatalf("retention pruned %d reports: %v", result.AffectedCount(), err)
	}
	// The count does not rest on the reports retention empties.
	expect("retention", 5)

	// Reports of an earlier authentication generation are not this device's.
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, mac.channel); err != nil {
		t.Fatal(err)
	}
	expect("a new authentication generation", 0)
	send("its first report, a partial one", report("next-generation", false, 1), 1)
}
