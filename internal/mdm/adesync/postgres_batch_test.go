package adesync

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
)

// Trace only the single caller of commitSync. The interval from the advisory
// lock response to the commit response excludes waiting for the lock and
// includes deferred trigger work. It is a client-side estimate, not a budget.
type commitTrace struct {
	statements          int
	locking             bool
	acquired, committed time.Time
}

func (c *commitTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	c.statements++
	c.locking = q.SQL == syncStateGateExclusive
	return ctx
}

func (c *commitTrace) TraceQueryEnd(_ context.Context, _ *pgx.Conn, q pgx.TraceQueryEndData) {
	if c.locking {
		c.acquired = time.Now()
	}
	if q.CommandTag.String() == "COMMIT" {
		c.committed = time.Now()
	}
}

// Run the same fixture on both revisions with -v to compare commit and gate
// times. Only statement counts and persisted results are deterministic.
func TestPostgresSyncLargeBatch(t *testing.T) {
	t.Parallel()
	h, reader := database(t)
	ctx := t.Context()
	var trace commitTrace
	cfg := h.ApplicationPool().Config()
	cfg.ConnConfig.Tracer = &trace
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	writer, err := NewPostgresStore(pool)
	if err != nil {
		t.Fatal(err)
	}
	binding := Binding{"server", "v1"}
	const fleet = 5000
	for _, full := range []bool{true, false} {
		state, err := reader.prepareSync(ctx, binding)
		if err != nil {
			t.Fatal(err)
		}
		op, date := ade.OperationType("modified"), fixtureNow.Add(time.Second)
		devices := make([]ade.Device, fleet)
		for i := range devices {
			devices[i].SerialNumber = fmt.Sprintf("TEST%05d", i)
			if !full {
				devices[i].OpType, devices[i].OpDate = &op, &date
			}
		}
		var pages []syncPage
		for i := 0; i < fleet; i += 1000 {
			pages = append(pages, syncPage{devices: devices[i : i+1000], until: fixtureNow})
		}
		// Repeat across and within pages. Equal times must apply again; every
		// observation survives, even when an operation document is replaced.
		first, last := devices[0], devices[0]
		profile, status := "test-profile", ade.ProfileStatus("assigned")
		first.ProfileUUID = &profile
		last.ProfileUUID, last.ProfileStatus = &profile, &status
		pages = append(pages, syncPage{devices: []ade.Device{first, last}, until: fixtureNow})
		cursor := Cursor{fmt.Sprintf("full-%t", full), fixtureNow}
		trace = commitTrace{}
		start := time.Now()
		rows, err := writer.commitSync(ctx, state, full, pages, cursor)
		elapsed := time.Since(start)
		if err != nil || rows != fleet+2 {
			t.Fatalf("full=%t rows=%d err=%v", full, rows, err)
		}
		if trace.acquired.IsZero() || !trace.committed.After(trace.acquired) {
			t.Fatal("missing gate or commit response")
		}
		t.Logf("full=%t statements=%d commitSync=%v exclusive=%v", full, trace.statements, elapsed, trace.committed.Sub(trace.acquired))
		limit, operations := 50, 0
		if !full {
			limit, operations = 75, fleet
		}
		if trace.statements >= limit {
			t.Errorf("full=%t: %d statements, want fewer than %d", full, trace.statements, limit)
		}
		var projections, observations, empty, partial, assigned, ops int
		err = h.ApplicationPool().QueryRow(ctx, `WITH head AS (
 SELECT bridge_receipt_id FROM mdm_ade_sync_state WHERE server_id='server' AND cursor_value=$1
 ), observed AS (
 SELECT * FROM mdm_ade_bridge_observations WHERE receipt_id=(SELECT bridge_receipt_id FROM head)
 ) SELECT
 (SELECT count(*) FROM mdm_ade_devices d JOIN mdm_ade_bridge_readbacks r USING(server_id,serial_number)
  WHERE r.receipt_id=(SELECT bridge_receipt_id FROM head) AND d.document->>'serial_number'=d.serial_number
  AND (d.serial_number<>'TEST00000' OR d.document->>'profile_status'='assigned')),
 count(*), count(*) FILTER (WHERE profile_uuid IS NULL AND profile_status IS NULL),
 count(*) FILTER (WHERE serial_number='TEST00000' AND profile_uuid='test-profile' AND profile_status IS NULL),
 count(*) FILTER (WHERE serial_number='TEST00000' AND profile_uuid='test-profile' AND profile_status='assigned'),
 (SELECT count(*) FROM mdm_ade_device_operations o JOIN mdm_ade_devices d USING(server_id,serial_number) WHERE o.document=d.document)
 FROM observed`, cursor.Value).Scan(&projections, &observations, &empty, &partial, &assigned, &ops)
		if err != nil || projections != fleet || observations != fleet+2 || empty != fleet || partial != 1 || assigned != 1 || ops != operations {
			t.Fatalf("full=%t projections=%d observations=%d null=%d partial=%d assigned=%d operations=%d err=%v", full, projections, observations, empty, partial, assigned, ops, err)
		}
	}
}
