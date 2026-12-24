package pkgcatalogue

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
)

func decisionLimits() Limits {
	limits, err := LimitsV1()
	if err != nil {
		panic(err)
	}
	return limits
}

func attemptWith(revision uuid.UUID, status appinstall.DeliveryStatus) *Attempt {
	a := &Attempt{Number: 1, revision: revision, Delivery: status}
	a.Outcome, a.endedAt = attemptOutcome(status, nil)
	return a
}

func at(t time.Time) *time.Time { return &t }

func version(v string) *string { return &v }

// AC5: an acknowledged install is its own state. However fresh and matching
// the inventory, it never reads as verified while the attempt is in progress,
// and reconcile never queues beside it.
func TestDecideKeepsAcknowledgedApartFromVerified(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	desired := &desiredRevision{id: uuid.New(), targetVersion: "1.2.3"}
	queued := appinstall.DeliveryStatus{Queued: appinstall.QueuedFact{At: now.Add(-time.Hour), Command: "sent"}, Acknowledgement: appinstall.AcknowledgeFact{State: "awaiting"}, Verification: appinstall.VerifyFact{State: "not-started"}}
	acknowledged := queued
	acknowledged.Queued.Command = "answered"
	acknowledged.Acknowledgement = appinstall.AcknowledgeFact{State: "acknowledged", At: at(now.Add(-30 * time.Minute))}
	acknowledged.Verification = appinstall.VerifyFact{State: "checking"}
	matching := Observation{State: "reported", Version: version("1.2.3"), ObservedAt: at(now.Add(-time.Minute))}
	for _, test := range []struct {
		name   string
		status appinstall.DeliveryStatus
		want   string
	}{{"queued", queued, StateQueued}, {"acknowledged", acknowledged, StateAcknowledged}} {
		got := decide(decisionInput{desired: desired, observation: matching, latest: attemptWith(desired.id, test.status), desiredAttempts: 1, now: now, limits: decisionLimits()})
		if got.state != test.want || got.action != "" || got.verifiedBy != "" {
			t.Fatalf("%s attempt with matching inventory = %+v; want %s, no action, not verified", test.name, got, test.want)
		}
	}
	// An attempt for an earlier revision still in progress blocks a new one.
	got := decide(decisionInput{desired: desired, observation: Observation{State: "absent", ObservedAt: at(now)}, latest: attemptWith(uuid.New(), acknowledged), now: now, limits: decisionLimits()})
	if got.state != StateAcknowledged || got.action != "" {
		t.Fatalf("superseded in-progress attempt = %+v; want acknowledged and no overlapping attempt", got)
	}

	verifiedStatus := acknowledged
	verifiedStatus.Verification = appinstall.VerifyFact{State: "installed", At: at(now.Add(-10 * time.Minute))}
	got = decide(decisionInput{desired: desired, observation: Observation{State: "reported", Version: version("1.2.3"), ObservedAt: at(now.Add(-10 * time.Minute))}, latest: attemptWith(desired.id, verifiedStatus), desiredAttempts: 1, now: now, limits: decisionLimits()})
	if got.state != StateVerified || got.verifiedBy != "delivery" || got.action != "" {
		t.Fatalf("delivery verified = %+v; want verified by delivery", got)
	}
	// The enterprise verifier accepts either version field. A verified
	// delivery whose answer reports another version in the item's own field
	// does not satisfy the assignment.
	got = decide(decisionInput{desired: desired, observation: Observation{State: "reported", Version: version("1.2.2"), ObservedAt: at(now.Add(-10 * time.Minute))}, latest: attemptWith(desired.id, verifiedStatus), desiredAttempts: 1, now: now, limits: decisionLimits()})
	if got.state != StateAwaitingInventory || got.action != "" {
		t.Fatalf("delivery verified on another field = %+v; want awaiting inventory and no retry", got)
	}
	got = decide(decisionInput{desired: desired, latest: attemptWith(desired.id, verifiedStatus), desiredAttempts: 1, now: now, limits: decisionLimits()})
	if got.state == StateVerified {
		t.Fatalf("delivery verified with no settled answer = %+v; want not verified", got)
	}
	got = decide(decisionInput{desired: desired, observation: matching, now: now, limits: decisionLimits()})
	if got.state != StateVerified || got.verifiedBy != "inventory" || got.action != "" {
		t.Fatalf("matching inventory without a delivery = %+v; want verified by inventory, nothing queued", got)
	}
}

func TestDecideManualRetryOfWantedRevision(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	desired := &desiredRevision{id: uuid.New(), targetVersion: "1.2.3"}
	limits := Limits{AssignmentAttempts: 2, InventoryFreshness: time.Hour}
	for _, test := range []struct {
		name, outcome, observation string
		attempts                   int
		oldRevision, allow         bool
	}{
		{"spent", "refused", "absent", 2, false, true},
		{"offline", "lost", "unknown", 2, false, true},
		{"not spent", "refused", "absent", 1, false, false},
		{"prior revision", "refused", "absent", 2, true, false},
		{"pending fulfilment", "in-progress", "absent", 2, false, false},
		{"already installed", "refused", "reported", 2, false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			revision := desired.id
			if test.oldRevision {
				revision = uuid.New()
			}
			in := decisionInput{desired: desired, latest: &Attempt{revision: revision, Outcome: test.outcome},
				desiredAttempts: test.attempts, observation: Observation{State: test.observation, ObservedAt: at(now), Version: version("1.2.3")}, now: now, limits: limits}
			got := decide(in)
			// Keep the test buildable on the hosted comparator without the fix.
			reset, supported := any(got).(interface{ canResetBudget(decisionInput) bool })
			if !supported {
				t.Fatal("the assignment decision has no manual retry eligibility")
			}
			if got.action != "" && test.allow {
				t.Fatalf("spent budget decided to queue before a reset: %+v", got)
			}
			if reset.canResetBudget(in) != test.allow {
				t.Fatalf("manual retry from %s should be allowed: %t", got.state, test.allow)
			}
		})
	}
}

func TestDecideQueuesOnlyOnFreshProofWithinTheAttemptBound(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	desired := &desiredRevision{id: uuid.New(), targetVersion: "1.2.3"}
	limits := decisionLimits()
	ended := appinstall.DeliveryStatus{Queued: appinstall.QueuedFact{At: now.Add(-3 * time.Hour), Command: "answered"}, Acknowledgement: appinstall.AcknowledgeFact{State: "acknowledged", At: at(now.Add(-3 * time.Hour))},
		Verification: appinstall.VerifyFact{State: "not-verified", At: at(now.Add(-time.Hour))}}
	refused := appinstall.DeliveryStatus{Queued: appinstall.QueuedFact{At: now.Add(-2 * time.Hour), Command: "failed"}, Acknowledgement: appinstall.AcknowledgeFact{State: "refused"}, Verification: appinstall.VerifyFact{State: "not-started"}}
	for _, test := range []struct {
		name   string
		in     decisionInput
		state  string
		action string
	}{
		{"conflict", decisionInput{conflict: true}, StateConflict, ""},
		{"no active revision", decisionInput{}, StateNoRevision, ""},
		{"ineligible", decisionInput{desired: desired, ineligible: IneligibleRights, observation: Observation{State: "absent", ObservedAt: at(now)}}, StateIneligible, ""},
		{"never observed", decisionInput{desired: desired, observation: Observation{State: "unknown"}}, StateAwaitingInventory, ""},
		{"stale absence", decisionInput{desired: desired, observation: Observation{State: "absent", ObservedAt: at(now.Add(-25 * time.Hour))}}, StateAwaitingInventory, ""},
		{"unknown answer", decisionInput{desired: desired, observation: Observation{State: "unknown", ObservedAt: at(now)}}, StateAwaitingInventory, ""},
		{"fresh absence", decisionInput{desired: desired, observation: Observation{State: "absent", ObservedAt: at(now)}}, StateInstallPending, "install"},
		{"older version", decisionInput{desired: desired, observation: Observation{State: "reported", Version: version("1.2.2"), ObservedAt: at(now)}}, StateUpdatePending, "update"},
		{"newer version", decisionInput{desired: desired, observation: Observation{State: "reported", Version: version("1.10.0"), ObservedAt: at(now)}}, StateNewerInstalled, ""},
		{"shorter older version", decisionInput{desired: desired, observation: Observation{State: "reported", Version: version("1.2"), ObservedAt: at(now)}}, StateUpdatePending, "update"},
		{"incomparable", decisionInput{desired: desired, observation: Observation{State: "reported", Version: version("1.2.beta"), ObservedAt: at(now)}}, StateIncomparable, ""},
		{"ended, observation before the end", decisionInput{desired: desired, latest: attemptWith(desired.id, ended), desiredAttempts: 1, observation: Observation{State: "absent", ObservedAt: at(now.Add(-2 * time.Hour))}}, StateNotVerified, ""},
		{"ended, absent since", decisionInput{desired: desired, latest: attemptWith(desired.id, ended), desiredAttempts: 1, observation: Observation{State: "absent", ObservedAt: at(now.Add(-time.Hour))}}, StateRetryPending, "retry"},
		{"refused, absent since", decisionInput{desired: desired, latest: attemptWith(desired.id, refused), desiredAttempts: 2, observation: Observation{State: "absent", ObservedAt: at(now)}}, StateRetryPending, "retry"},
		{"bound spent", decisionInput{desired: desired, latest: attemptWith(desired.id, ended), desiredAttempts: 3, observation: Observation{State: "absent", ObservedAt: at(now)}}, StateRetryExhausted, ""},
		{"same version, replacement revision", decisionInput{desired: desired, latest: attemptWith(uuid.New(), ended), observation: Observation{State: "reported", Version: version("1.2.3"), ObservedAt: at(now)}}, StateUpdatePending, "update"},
		{"same version, replacement already attempted", decisionInput{desired: desired, latest: attemptWith(desired.id, ended), desiredAttempts: 1, observation: Observation{State: "reported", Version: version("1.2.3"), ObservedAt: at(now)}}, StateVerified, ""},
		{"same version, no attempt at all", decisionInput{desired: desired, observation: Observation{State: "reported", Version: version("1.2.3"), ObservedAt: at(now)}}, StateVerified, ""},
		{"old revision ended, new desired", decisionInput{desired: desired, latest: attemptWith(uuid.New(), ended), observation: Observation{State: "reported", Version: version("1.2.2"), ObservedAt: at(now)}}, StateUpdatePending, "update"},
	} {
		test.in.now, test.in.limits = now, limits
		if got := decide(test.in); got.state != test.state || got.action != test.action {
			t.Errorf("%s = %+v; want state %s action %q", test.name, got, test.state, test.action)
		}
	}
}
