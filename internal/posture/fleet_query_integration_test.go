package posture

import (
	"context"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

type fleetQueryCounter struct{ count atomic.Int64 }

func (c *fleetQueryCounter) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	c.count.Add(1)
	return ctx
}
func (*fleetQueryCounter) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// Exercise the public Fleet boundary, including schema-gated User Enrollment
// rules, rather than counting calls to an internal reader or an empty fixture.
func TestPostureFleetQueryCountDoesNotGrow(t *testing.T) {
	original := IOSPolicy.Rules[0].Gate
	IOSPolicy.Rules[0].Gate = &Gate{Family: mdmschema.FamilyCommand, Name: "DeviceInformation", Path: "Queries.QueriesItem.SerialNumber"}
	t.Cleanup(func() { IOSPolicy.Rules[0].Gate = original })
	p := startPosture(t)
	ctx := context.Background()
	counter := &fleetQueryCounter{}
	config := p.h.ApplicationPool().Config()
	config.ConnConfig.Tracer = counter
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	service, err := NewService(pool, p.service.limits)
	if err != nil {
		t.Fatal(err)
	}
	var ids []uuid.UUID
	var one int64
	for _, size := range []int{1, 12} {
		for len(ids) < size {
			id := p.device(deviceSeed{platform: "ios", family: "iPhone", enrolmentType: "user-enrollment-device", lastSeen: time.Hour})
			p.passcode(id, time.Hour, flag(true), flag(false))
			ids = append(ids, id)
		}
		counter.count.Store(0)
		view, err := service.Fleet(ctx, p.reader)
		queries := counter.count.Load()
		if err != nil {
			t.Fatal(err)
		}
		if len(view.Devices) != size {
			t.Fatalf("fixture: got %d devices, want %d", len(view.Devices), size)
		}
		for _, id := range ids {
			device := fleetDevice(t, view, id)
			if device.Verdict.Rules[0].State != RuleNotApplicable || ruleOf(t, device, "passcode-compliance").State != RuleNonCompliant {
				t.Fatalf("lost gate or present false fact: %+v", device.Verdict)
			}
			single, err := service.Device(ctx, p.reader, id.String())
			if err != nil {
				t.Fatal(err)
			}
			// Separate public reads have different database times; compare their
			// verdicts at the Fleet read's time rather than pinning wall-clock timing.
			single.Device.Verdict.EvaluatedAt = device.Verdict.EvaluatedAt
			for i := range single.Device.Verdict.Rules {
				for j := range single.Device.Verdict.Rules[i].Evidence {
					single.Device.Verdict.Rules[i].Evidence[j].AgeSeconds = device.Verdict.Rules[i].Evidence[j].AgeSeconds
				}
			}
			if !reflect.DeepEqual(device.Verdict, single.Device.Verdict) {
				t.Fatalf("Fleet/Device differ: %+v / %+v", device.Verdict, single.Device.Verdict)
			}
		}
		t.Logf("Fleet devices=%d queries=%d", size, queries)
		if size == 1 {
			one = queries
		} else if queries != one {
			t.Fatalf("Fleet query count grew: 1 device=%d, %d devices=%d", one, size, queries)
		}
	}
}

// An exact multiple of the batch size exercises both boundaries and the
// final empty fetch. The contact join should see each row just once.
func TestPostureFleetReadsEachContactOnce(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := t.Context()
	const devices = 24
	seen := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	for range devices {
		id := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Hour})
		p.exec(`INSERT INTO mdm_enrolment_connects(enrolment_id,last_connect_at) VALUES($1,$2)`, id, seen)
	}
	if _, err := p.h.MigrationPool().Exec(ctx, "ANALYZE mdm_enrolment_connects, mdm_enrolments, mdm_devices, mdm_device_os_observations"); err != nil {
		t.Fatal(err)
	}
	// Planning a merge join can fetch the index endpoints to estimate
	// its cost, even when the chosen plan is a sequential scan. Use the
	// same data in one batch as the control, including those probes.
	measure := func(batch uint64) int64 {
		t.Helper()
		p.service.limits.FleetDevices = batch
		var count int
		var before, reads int64
		var last string
		err := p.service.read(ctx, p.reader, func(ctx context.Context, tx pgx.Tx, now time.Time) error {
			const contactReads = `SELECT seq_tup_read + idx_tup_fetch FROM pg_stat_xact_user_tables WHERE relname='mdm_enrolment_connects'`
			if err := tx.QueryRow(ctx, contactReads).Scan(&before); err != nil {
				return err
			}
			switches, err := readSwitches(ctx, tx)
			if err != nil {
				return err
			}
			limits, err := readLimits(ctx, tx)
			if err != nil {
				return err
			}
			if err := p.service.visitEnrolments(ctx, tx, now, switches, limits, func(device Device) error {
				if device.EnrolmentID <= last || device.Verdict.LastSeenAt == nil || !device.Verdict.LastSeenAt.Equal(seen) {
					t.Fatal("out of order or missing latest contact")
				}
				last = device.EnrolmentID
				count++
				return nil
			}); err != nil {
				return err
			}
			return tx.QueryRow(ctx, contactReads).Scan(&reads)
		})
		if err != nil {
			t.Fatal(err)
		}
		reads -= before
		if count != devices || reads < devices {
			t.Fatalf("visited %d devices and read %d contacts, want every device and contact", count, reads)
		}
		return reads
	}
	if one, many := measure(devices+1), measure(3); one != many {
		t.Fatalf("read %d contacts in one batch, %d across batches", one, many)
	}
}
