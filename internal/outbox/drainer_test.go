package outbox_test

import (
	"context"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
)

// Exercise the same dispatcher witness as the three PostgreSQL lease tests.
// Exact injected query brackets make sub-millisecond clock skew deterministic:
// neither a local VM's current offset nor scheduler timing decides the result.
func TestDeadlineDispatcherClockSkew(t *testing.T) {
	for _, skew := range []time.Duration{-750 * time.Microsecond, 750 * time.Microsecond} {
		for _, lateness := range []time.Duration{-200 * time.Microsecond, 0, time.Microsecond, 200 * time.Microsecond} {
			t.Run(fmt.Sprintf("skew=%s/lateness=%s", skew, lateness), func(t *testing.T) {
				databaseClock := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
				leaseUntil := databaseClock.Add(time.Second)
				deadline := leaseUntil.Add(skew).Add(lateness)
				ctx, cancel := context.WithDeadline(context.Background(), deadline)
				defer cancel()
				samples := make([]injectedDeadlineSample, leaseClockSampleCount)
				for index := range samples {
					db := databaseClock.Add(time.Duration(index) * 10 * time.Microsecond)
					samples[index] = injectedDeadlineSample{
						injectedLeaseClock: injectedLeaseClock{leaseUntil: leaseUntil, databaseClock: db},
						before:             db.Add(skew), after: db.Add(skew).Add(2 * time.Microsecond),
					}
				}
				clock := &injectedDeadlineClock{t: t, samples: samples}
				dispatcher := &deadlineDispatcher{maximum: 2 * time.Second, pool: clock, now: clock.Now, witness: &leaseDeadlineWitness{}}
				err := dispatcher.Dispatch(ctx, outbox.Delivery{})
				if lateness > 0 {
					wantError := "dispatch deadline exceeds database lease"
					if lateness <= 2*time.Microsecond {
						wantError = "dispatch deadline clock bound is ambiguous"
					}
					if err == nil || dispatcher.sawDeadline || dispatcher.witness.failure != wantError {
						t.Fatalf("late deadline accepted under skew %s: err=%v sawDeadline=%t witness=%+v", skew, err, dispatcher.sawDeadline, dispatcher.witness)
					}
				} else if err != nil || !dispatcher.sawDeadline {
					t.Fatalf("on-time deadline rejected under skew %s: err=%v sawDeadline=%t witness=%+v", skew, err, dispatcher.sawDeadline, dispatcher.witness)
				}
			})
		}
	}
}

type injectedLeaseClock struct {
	leaseUntil    time.Time
	databaseClock time.Time
}

func (sample injectedLeaseClock) QueryRow(context.Context, string, ...any) pgx.Row {
	return sample
}

func (sample injectedLeaseClock) Scan(destinations ...any) error {
	if len(destinations) != 2 {
		return fmt.Errorf("lease witness must sample both lease and database clock, got %d destinations", len(destinations))
	}
	*destinations[0].(*time.Time) = sample.leaseUntil
	*destinations[1].(*time.Time) = sample.databaseClock
	return nil
}

func TestDeadlineDispatcherIntersectsClockSamples(t *testing.T) {
	for _, scenario := range []struct {
		name      string
		lateness  time.Duration
		wideFirst bool
		shiftLast bool
		wantError string
	}{
		{name: "narrow samples resolve initial ambiguity", lateness: -200 * time.Microsecond, wideFirst: true},
		{name: "late beyond every possible expiry", lateness: 5 * time.Microsecond, wantError: "dispatch deadline exceeds database lease"},
		{name: "still ambiguous must fail", wantError: "dispatch deadline clock bound is ambiguous"},
		{name: "inconsistent samples must fail", lateness: -200 * time.Microsecond, shiftLast: true, wantError: "lease clock bounds are inconsistent"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			base := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
			leaseUntil := base.Add(time.Second)
			skew := 750 * time.Microsecond
			samples := make([]injectedDeadlineSample, 8)
			for index := range samples {
				databaseClock := base.Add(time.Duration(index) * 3 * time.Millisecond)
				localAtSample := databaseClock.Add(skew)
				if scenario.shiftLast && index == len(samples)-1 {
					localAtSample = localAtSample.Add(10 * time.Microsecond)
				}
				uncertainty := time.Microsecond
				if scenario.wideFirst && index == 0 {
					uncertainty = time.Millisecond
				}
				samples[index] = injectedDeadlineSample{
					injectedLeaseClock: injectedLeaseClock{leaseUntil: leaseUntil, databaseClock: databaseClock},
					before:             localAtSample.Add(-uncertainty), after: localAtSample.Add(uncertainty),
				}
			}
			clock := &injectedDeadlineClock{t: t, samples: samples}
			dispatcher := &deadlineDispatcher{maximum: 2 * time.Second, pool: clock, now: clock.Now, witness: &leaseDeadlineWitness{}}
			ctx, cancel := context.WithDeadline(context.Background(), leaseUntil.Add(skew).Add(scenario.lateness))
			defer cancel()
			err := dispatcher.Dispatch(ctx, outbox.Delivery{})
			if scenario.wantError == "" {
				if err != nil || !dispatcher.sawDeadline {
					t.Fatalf("intersected conservative bounds rejected on-time dispatch: err=%v witness=%+v", err, dispatcher.witness)
				}
			} else if err == nil || dispatcher.sawDeadline || dispatcher.witness.failure != scenario.wantError {
				t.Fatalf("err=%v sawDeadline=%t failure=%q; want %q", err, dispatcher.sawDeadline, dispatcher.witness.failure, scenario.wantError)
			}
			if clock.queries != len(samples) {
				t.Fatalf("sampled %d clock brackets, want all %d (including consistency proof)", clock.queries, len(samples))
			}
		})
	}
}

func TestLeaseClockBoundsRejectInvalidSamples(t *testing.T) {
	base := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	valid := leaseClockSample{leaseUntil: base.Add(time.Second), databaseClock: base, before: base, after: base.Add(time.Microsecond)}
	reversed := valid
	reversed.after = reversed.before.Add(-time.Microsecond)
	missingClock := valid
	missingClock.databaseClock = time.Time{}
	changedLease := valid
	changedLease.leaseUntil = changedLease.leaseUntil.Add(time.Microsecond)
	for _, scenario := range []struct {
		name      string
		samples   []leaseClockSample
		wantError string
	}{
		{name: "empty", wantError: "lease clock bounds are empty"},
		{name: "missing timestamps", samples: []leaseClockSample{{}}, wantError: "lease clock sample is invalid"},
		{name: "missing database clock", samples: []leaseClockSample{missingClock}, wantError: "lease clock sample is invalid"},
		{name: "reversed local bracket", samples: []leaseClockSample{reversed}, wantError: "lease clock sample is invalid"},
		{name: "persisted lease changed", samples: []leaseClockSample{valid, changedLease}, wantError: "persisted lease changed while sampling"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			_, _, err := intersectLeaseClockBounds(scenario.samples)
			if err == nil || err.Error() != scenario.wantError {
				t.Fatalf("bounds error=%v, want %q", err, scenario.wantError)
			}
		})
	}
}

type injectedDeadlineSample struct {
	injectedLeaseClock
	before time.Time
	after  time.Time
}

type injectedDeadlineClock struct {
	t        *testing.T
	samples  []injectedDeadlineSample
	queries  int
	nowCalls int
}

func (clock *injectedDeadlineClock) QueryRow(context.Context, string, ...any) pgx.Row {
	clock.t.Helper()
	if clock.queries >= len(clock.samples) {
		clock.t.Fatal("clock witness exceeded bounded query count")
	}
	sample := clock.samples[clock.queries]
	clock.queries++
	return sample.injectedLeaseClock
}

func (clock *injectedDeadlineClock) Now() time.Time {
	clock.t.Helper()
	call := clock.nowCalls
	clock.nowCalls++
	if call == 0 {
		return clock.samples[0].before
	}
	index := (call - 1) / 2
	if index >= len(clock.samples) {
		clock.t.Fatal("clock witness exceeded bounded local sample count")
	}
	if call%2 == 1 {
		return clock.samples[index].before
	}
	return clock.samples[index].after
}

func TestTelemetryVocabularyProjectsOnlyClosedValues(t *testing.T) {
	t.Parallel()

	if got := fmt.Sprint(outbox.TopicAuditEventRecorded); got != "audit.event-recorded" {
		t.Fatalf("known topic = %q", got)
	}
	if got := fmt.Sprint(outbox.TopicReportDigestReady); got != "report.digest-ready" {
		t.Fatalf("known report topic = %q", got)
	}
	if got := fmt.Sprint(outbox.Topic("caller-controlled-topic")); got != "unknown" {
		t.Fatalf("unknown topic = %q, want closed fallback", got)
	}
	for outcome, want := range map[outbox.DeliveryOutcome]string{
		outbox.DeliveryClaimed:                              "claimed",
		outbox.DeliveryDelivered:                            "delivered",
		outbox.DeliveryDispatchFailed:                       "dispatch-failed",
		outbox.DeliveryLeaseLost:                            "lease-lost",
		outbox.DeliveryCanceled:                             "canceled",
		outbox.DeliveryOutcome("caller-controlled-outcome"): "unknown",
	} {
		if got := fmt.Sprint(outcome); got != want {
			t.Fatalf("outcome = %q, want %q", got, want)
		}
	}
}

func TestEventConstructorsRejectNonCanonicalIdentities(t *testing.T) {
	t.Parallel()

	constructors := map[string]func(string) (outbox.Event, error){
		"audit":  outbox.AuditEventRecorded,
		"report": outbox.ReportDigestReady,
	}
	for name, constructor := range constructors {
		constructor := constructor
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if event, err := constructor("123e4567-e89b-42d3-a456-426614174000"); err != nil || event == nil {
				t.Fatalf("canonical constructor result = %#v, %v", event, err)
			}
			for _, invalid := range []string{
				"",
				"00000000-0000-0000-0000-000000000000",
				"123E4567-E89B-42D3-A456-426614174000",
			} {
				if event, err := constructor(invalid); err == nil || event != nil {
					t.Fatalf("constructor(%q) = %#v, %v; want rejection", invalid, event, err)
				}
			}
		})
	}
}

func TestDeliveryTelemetryCannotBePopulatedOutsideOutbox(t *testing.T) {
	t.Parallel()

	typeOfTelemetry := reflect.TypeOf(outbox.DeliveryTelemetry{})
	for index := 0; index < typeOfTelemetry.NumField(); index++ {
		field := typeOfTelemetry.Field(index)
		if field.IsExported() {
			t.Fatalf("DeliveryTelemetry exposes caller-populatable field %q", field.Name)
		}
	}
}
