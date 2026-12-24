package posture

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/softwareupdate"
)

func TestPostureIOSUpdateDelayIsAnOwnerOnlyBoundedAuditedValueFreeSetting(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := context.Background()
	maximum := int(p.service.limits.IOSUpdateDelayMaximumDays) // #nosec G115 -- the limits file bounds it below MaxInt32.

	// The setting starts unset: nothing is invented.
	view, err := p.service.Fleet(ctx, p.reader)
	if err != nil {
		t.Fatal(err)
	}
	if got := view.IOSUpdateDelay; got.DelayDays != nil || got.ChangedBy != nil || got.ChangedAt != nil || got.MaximumDays != maximum {
		t.Fatalf("initial setting = %+v", got)
	}

	// Only an Owner session may set it.
	if _, err := p.service.SetIOSUpdateDelay(ctx, p.reader, 7); !errors.Is(err, ErrForbidden) {
		t.Fatalf("operator set = %v", err)
	}
	if _, err := p.service.SetIOSUpdateDelay(ctx, p.session("admin"), 7); !errors.Is(err, ErrForbidden) {
		t.Fatalf("Admin set = %v", err)
	}
	// The limits file bounds it: 0 through the maximum.
	for _, days := range []int{-1, maximum + 1, 1 << 30} {
		if _, err := p.service.SetIOSUpdateDelay(ctx, p.owner, days); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("delay %d = %v", days, err)
		}
	}
	if n := p.count(`SELECT count(*) FROM audit_events WHERE event_type = 'posture.ios-update-delay.set'`) + p.count(`SELECT count(*) FROM posture_ios_update_settings WHERE delay_days IS NOT NULL`); n != 0 {
		t.Fatalf("refused sets wrote %d rows", n)
	}

	result, err := p.service.SetIOSUpdateDelay(ctx, p.owner, 7)
	if err != nil || result.DelayDays == nil || *result.DelayDays != 7 || result.ChangedBy == nil || *result.ChangedBy != p.owner.UserID || result.ChangedAt == nil || result.MaximumDays != maximum {
		t.Fatalf("set 7 = %+v, %v", result, err)
	}
	// Setting the value it already holds is a conflict, never a second
	// audited change.
	if _, err := p.service.SetIOSUpdateDelay(ctx, p.owner, 7); !errors.Is(err, ErrConflict) {
		t.Fatalf("repeat = %v", err)
	}
	// The bounds themselves are allowed.
	for _, days := range []int{0, maximum} {
		if _, err := p.service.SetIOSUpdateDelay(ctx, p.owner, days); err != nil {
			t.Fatalf("delay %d: %v", days, err)
		}
	}
	if n := p.count(`SELECT count(*) FROM audit_events WHERE event_type = 'posture.ios-update-delay.set'`); n != 3 {
		t.Fatalf("audited changes = %d, want 3", n)
	}
	var actor, data string
	var subjectSet bool
	if err := p.h.MigrationPool().QueryRow(ctx, `SELECT actor_user_id::text, subject_id IS NOT NULL, data::text FROM audit_events WHERE event_type = 'posture.ios-update-delay.set' ORDER BY id LIMIT 1`).Scan(&actor, &subjectSet, &data); err != nil {
		t.Fatal(err)
	}
	if actor != p.owner.UserID || subjectSet || data != `{"schemaVersion": 1}` {
		t.Fatalf("delay audit = actor %s subject %v data %s", actor, subjectSet, data)
	}
	// The fleet read shows the setting, to any fleet reader.
	view, err = p.service.Fleet(ctx, p.reader)
	if err != nil {
		t.Fatal(err)
	}
	if got := view.IOSUpdateDelay; got.DelayDays == nil || *got.DelayDays != maximum || got.ChangedBy == nil || *got.ChangedBy != p.owner.UserID || got.MaximumDays != maximum {
		t.Fatalf("fleet setting = %+v", got)
	}
}

// A delay alone is no reference: without the catalogue os-current stays
// reference-missing even with the delay and the OS version fact both present.
func TestPostureIOSCurrencyNeedsTheDelayTheCatalogueAndTheOSVersionFact(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := context.Background()
	phone := p.device(deviceSeed{platform: "ios", family: "iPhone", lastSeen: time.Minute})
	p.osWitness(phone, "iPhone15,2", "27.0.1")
	osCurrent := func() RuleResult {
		t.Helper()
		view, err := p.service.Device(ctx, p.reader, phone.String())
		if err != nil {
			t.Fatal(err)
		}
		return ruleOf(t, view.Device, "os-current")
	}
	if _, err := p.service.SetIOSUpdateDelay(ctx, p.owner, 0); err != nil {
		t.Fatal(err)
	}
	if rule := osCurrent(); rule.State != RuleUnknown || rule.Reason != ReasonReferenceMissing {
		t.Fatalf("delay without a catalogue = %+v", rule)
	}
	p.seedIOSCatalogue()
	if rule := osCurrent(); rule.State != RuleCompliant {
		t.Fatalf("delay, catalogue and OS version = %+v", rule)
	}
	// Zero is a real delay, not unset: dropping the OS version fact leaves the
	// reason about the fact, never about the reference.
	p.exec(`DELETE FROM mdm_device_os_observations`)
	if rule := osCurrent(); rule.State != RuleUnknown || rule.Reason != ReasonFactMissing {
		t.Fatalf("no OS version fact = %+v", rule)
	}
}

// A poller that stalled never records a failure, so only the snapshot's age
// shows it. An old snapshot lacks the newest releases and would lower the
// floor, so it is no reference; the bound is the limits file's.
func TestPostureIOSCurrencyRefusesACatalogueOlderThanTheLimitsBound(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := context.Background()
	phone := p.device(deviceSeed{platform: "ios", family: "iPhone", lastSeen: time.Minute})
	// With no delay 26.7.1 is behind the newest release (27.0.1): inside the
	// bound the verdict is non-compliant, and past it the snapshot is no
	// reference at all.
	p.osWitness(phone, "iPhone15,2", "26.7.1")
	if _, err := p.service.SetIOSUpdateDelay(ctx, p.owner, 0); err != nil {
		t.Fatal(err)
	}
	osCurrent := func() RuleResult {
		t.Helper()
		view, err := p.service.Device(ctx, p.reader, phone.String())
		if err != nil {
			t.Fatal(err)
		}
		return ruleOf(t, view.Device, "os-current")
	}
	maximum := p.service.limits.CatalogueMaxAge
	p.seedIOSCatalogueWith(maximum-time.Hour, 0)
	if rule := osCurrent(); rule.State != RuleNonCompliant {
		t.Fatalf("a snapshot just inside the bound = %+v", rule)
	}
	p.seedIOSCatalogueWith(maximum+time.Minute, 0)
	if rule := osCurrent(); rule.State != RuleUnknown || rule.Reason != ReasonReferenceMissing {
		t.Fatalf("a snapshot past the bound = %+v", rule)
	}
}

// A release Apple has stopped offering is no floor, and when every release
// has expired there is no floor at all. The snapshot is current and parses (a
// release expires after it is posted): it is the expiry alone that leaves no
// reference, so the test first proves the catalogue is read back.
func TestPostureIOSCurrencyIgnoresReleasesPastTheirExpiry(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := context.Background()
	phone := p.device(deviceSeed{platform: "ios", family: "iPhone", lastSeen: time.Minute})
	p.osWitness(phone, "iPhone15,2", "27.0.1")
	if _, err := p.service.SetIOSUpdateDelay(ctx, p.owner, 0); err != nil {
		t.Fatal(err)
	}
	// Every release expires a day after its posting, so all are past expiry.
	p.seedIOSCatalogueWith(0, 1)
	tx, err := p.h.ApplicationPool().BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	catalogue, err := softwareupdate.ReadCurrentIOSCatalogue(ctx, tx, time.Now(), p.service.limits.CatalogueMaxAge)
	if err != nil || catalogue == nil || len(catalogue.Releases) == 0 {
		t.Fatalf("the expired catalogue was not read back: %v %v", catalogue, err)
	}
	view, err := p.service.Device(ctx, p.reader, phone.String())
	if err != nil {
		t.Fatal(err)
	}
	if rule := ruleOf(t, view.Device, "os-current"); rule.State != RuleUnknown || rule.Reason != ReasonReferenceMissing {
		t.Fatalf("every release expired = %+v", rule)
	}
	// The same catalogue without the early expiry is a usable reference.
	p.seedIOSCatalogue()
	view, err = p.service.Device(ctx, p.reader, phone.String())
	if err != nil {
		t.Fatal(err)
	}
	if rule := ruleOf(t, view.Device, "os-current"); rule.State != RuleCompliant {
		t.Fatalf("unexpired catalogue = %+v", rule)
	}
}
