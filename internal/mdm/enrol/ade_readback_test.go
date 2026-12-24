package enrol

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
	"go.opentelemetry.io/otel/attribute"
)

// ageReadback moves the synced readback receipts of a serial into the past, as
// a sync that has not run for a while leaves them. A receipt covers every
// serial its sync read back, so the whole sync ages with it.
func ageReadback(t *testing.T, f adeMinimumFixture, serial string, seconds int) {
	t.Helper()
	if _, err := f.migration.Exec(f.ctx, `UPDATE mdm_ade_sync_receipts SET sync_started_at=sync_started_at-make_interval(secs=>$2), sync_completed_at=sync_completed_at-make_interval(secs=>$2)
 WHERE receipt_id IN (SELECT receipt_id FROM mdm_ade_bridge_readbacks WHERE serial_number=$1)`, serial, seconds); err != nil {
		t.Fatal(err)
	}
}

// refusalFields returns the attributes of the one refusal span and the one
// refusal log the signals captured.
func refusalFields(t *testing.T, signals *obstest.DeviceSignals) (span, log map[string]any) {
	t.Helper()
	span, log = map[string]any{}, map[string]any{}
	spans, logs := 0, 0
	for _, s := range signals.Traces.GetSpans() {
		set := attribute.NewSet(s.Attributes...)
		if cause, _ := set.Value("error.type"); cause.AsString() == "" {
			continue
		}
		spans++
		for _, kv := range s.Attributes {
			span[string(kv.Key)] = kv.Value.AsInterface()
		}
	}
	for _, r := range signals.Records {
		if r.Body().AsString() != "brewmdm.refusal" {
			continue
		}
		logs++
		r.WalkAttributes(func(kv attribute.KeyValue) bool { log[string(kv.Key)] = kv.Value.AsInterface(); return true })
	}
	if spans != 1 || logs != 1 {
		t.Fatalf("refusal spans=%d logs=%d, want one of each", spans, logs)
	}
	return span, log
}

func TestADEReadbackEvidenceIsAgeAndBound(t *testing.T) {
	t.Parallel()
	f := newADEMinimumFixture(t)
	prepared, err := f.prep.Prepare(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	server := prepared.Facts().ServerID
	prepared.Close()

	fresh := adeReadbackEvidence(f.ctx, f.pool, server, adeMinimumMacSerial)
	if !fresh.HasAge || fresh.AgeSeconds < 0 || fresh.AgeSeconds > 60 || fresh.BoundSeconds != 900 {
		t.Fatalf("fresh readback evidence %+v", fresh)
	}
	ageReadback(t, f, adeMinimumMacSerial, 2000)
	aged := adeReadbackEvidence(f.ctx, f.pool, server, adeMinimumMacSerial)
	if !aged.HasAge || aged.AgeSeconds < 2000 || aged.AgeSeconds > 2060 || aged.BoundSeconds != 900 {
		t.Fatalf("aged readback evidence %+v", aged)
	}
	// One sync receipt covers every serial it read back, so a serial synced in
	// the same pass has the same age.
	if other := adeReadbackEvidence(f.ctx, f.pool, server, adeMinimumPhoneSerial); !other.HasAge || other.AgeSeconds < 2000 || other.AgeSeconds > 2060 {
		t.Fatalf("the same sync's other serial has another age: %+v", other)
	}
	if none := adeReadbackEvidence(f.ctx, f.pool, server, "NO-SUCH-SERIAL"); none.HasAge || none.BoundSeconds != 900 {
		t.Fatalf("a serial with no readback has an age: %+v", none)
	}
	cancelled, cancel := context.WithCancel(f.ctx)
	cancel()
	if unknown := adeReadbackEvidence(cancelled, f.pool, server, adeMinimumMacSerial); unknown.HasAge || unknown.BoundSeconds != 900 {
		t.Fatalf("a failed read produced an age: %+v", unknown)
	}

	// Age is evidence only: a stale readback still names its assigned profile.
	if profile, err := assignedADEProfile(f.ctx, f.pool, server, adeMinimumMacSerial, PlatformMacOS); err != nil || profile == "" {
		t.Fatalf("age admission reintroduced: %q %v", profile, err)
	}
}

func TestADEAssignmentRefusalsRecordTheReadbackAge(t *testing.T) {
	f := newADEMinimumFixture(t)
	prepared, err := f.prep.Prepare(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	server := prepared.Facts().ServerID
	prepared.Close()
	ageReadback(t, f, adeMinimumMacSerial, 2000)

	record := func(t *testing.T, err error) (map[string]any, map[string]any, *obstest.DeviceSignals) {
		t.Helper()
		ctx, signals := obstest.CaptureDeviceSignals(t.Context(), t)
		recordADEEnrolRefusalOf(ctx, adeEnrolRefusal(obs.StepADEEnrolCommit, err), http.StatusServiceUnavailable, err)
		span, log := refusalFields(t, signals)
		return span, log, signals
	}
	t.Run("bridge assignment unproven carries the age and the bound", func(t *testing.T) {
		refused := adeStage(obs.StepADEEnrolBridgeReserve, causeOnly{obs.CauseADEEnrolBridgeAssignmentUnproven})
		err := withADEReadback(f.ctx, f.pool, server, adeMinimumMacSerial, refused)
		requireADERefusal(t, err, obs.StepADEEnrolBridgeReserve, obs.CauseADEEnrolBridgeAssignmentUnproven)
		span, log, signals := record(t, err)
		for name, fields := range map[string]map[string]any{"span": span, "log": log} {
			age, _ := fields["brewmdm.ade.readback_age_seconds"].(int64)
			if age < 2000 || age > 2060 || fields["brewmdm.ade.readback_bound_seconds"] != int64(900) || fields["error.type"] != "bridge-assignment-unproven" {
				t.Errorf("%s fields = %v", name, fields)
			}
		}
		signals.RequireRefusals(t, "ade-enrol", "bridge-reserve/bridge-assignment-unproven")
		signals.AssertPrivate(t, []byte(adeMinimumMacSerial))
	})
	t.Run("device not assigned carries the age of a readback that exists", func(t *testing.T) {
		// A serial the readback no longer assigns: the row is current but the
		// device is deleted, which is the real device-not-assigned refusal.
		if _, err := f.migration.Exec(f.ctx, `UPDATE mdm_ade_devices SET deleted=true WHERE serial_number=$1`, adeMinimumMacSerial); err != nil {
			t.Fatal(err)
		}
		_, refused := assignedADEProfile(f.ctx, f.pool, server, adeMinimumMacSerial, PlatformMacOS)
		requireADERefusal(t, refused, obs.StepADEEnrolAssignmentRead, obs.CauseADEEnrolDeviceNotAssigned)
		err := withADEReadback(f.ctx, f.pool, server, adeMinimumMacSerial, refused)
		span, log, signals := record(t, err)
		for name, fields := range map[string]map[string]any{"span": span, "log": log} {
			age, _ := fields["brewmdm.ade.readback_age_seconds"].(int64)
			if age < 2000 || age > 2060 || fields["brewmdm.ade.readback_bound_seconds"] != int64(900) || fields["error.type"] != "device-not-assigned" {
				t.Errorf("%s fields = %v", name, fields)
			}
		}
		signals.RequireRefusals(t, "ade-enrol", "assignment-read/device-not-assigned")
		signals.AssertPrivate(t, []byte(adeMinimumMacSerial))
	})
	t.Run("an unknown serial records the bound alone", func(t *testing.T) {
		_, refused := assignedADEProfile(f.ctx, f.pool, server, "NO-SUCH-SERIAL", PlatformMacOS)
		span, log, _ := record(t, withADEReadback(f.ctx, f.pool, server, "NO-SUCH-SERIAL", refused))
		for name, fields := range map[string]map[string]any{"span": span, "log": log} {
			if _, ok := fields["brewmdm.ade.readback_age_seconds"]; ok || fields["brewmdm.ade.readback_bound_seconds"] != int64(900) {
				t.Errorf("%s fields = %v", name, fields)
			}
		}
	})
	t.Run("any other refusal is returned untouched and records no age", func(t *testing.T) {
		other := identityRefused(obs.StepADEEnrolProfileSelect, obs.CauseADEEnrolProfileNotDefined)
		var wrapped adeReadbackFailure
		if got := withADEReadback(f.ctx, f.pool, server, adeMinimumMacSerial, other); errors.As(got, &wrapped) || !errors.Is(got, ErrIdentityRefused) {
			t.Fatalf("an unrelated refusal was rewrapped: %v", got)
		}
		if got := withADEReadback(f.ctx, f.pool, server, adeMinimumMacSerial, nil); got != nil {
			t.Fatal("nil became an error")
		}
		span, log, _ := record(t, other)
		for _, fields := range []map[string]any{span, log} {
			for key := range fields {
				if key == "brewmdm.ade.readback_age_seconds" || key == "brewmdm.ade.readback_bound_seconds" {
					t.Fatalf("an unrelated refusal carries %s", key)
				}
			}
		}
	})
	t.Run("the outward refusal is the one it always was", func(t *testing.T) {
		_, refused := assignedADEProfile(f.ctx, f.pool, server, "NO-SUCH-SERIAL", PlatformMacOS)
		wrapped := withADEReadback(f.ctx, f.pool, server, "NO-SUCH-SERIAL", refused)
		if !errors.Is(wrapped, ErrIdentityRefused) || wrapped.Error() != ErrIdentityRefused.Error() {
			t.Fatalf("outward refusal changed: %v", wrapped)
		}
	})
}
