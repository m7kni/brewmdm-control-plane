package pkgcatalogue

import (
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
)

// Assignment status vocabulary (#1132 AC5). Each enrolment an item is
// assigned to is in exactly one state. Acknowledgement is its own state and
// never reads as installed: only "verified" means the desired version was
// observed, and VerifiedBy says by what.
const (
	StateConflict               = "conflict"                  // assignments name different revisions for this enrolment; nothing is queued
	StateNoRevision             = "no-approved-revision"      // follow-approved only, and the item has no active revision yet
	StateIneligible             = "ineligible"                // see TargetStatus.IneligibleReason; nothing is queued
	StateQueued                 = "queued"                    // an attempt is queued or sent; the Mac has not acknowledged it
	StateAcknowledged           = "acknowledged"              // the Mac accepted the install command; installation is not verified
	StateVerified               = "verified"                  // the desired version was observed after the last attempt
	StateNotVerified            = "not-verified"              // the last attempt ended without verification; waiting for fresh inventory
	StateAwaitingInventory      = "awaiting-inventory"        // no fresh, settled observation decides what to do
	StateWaitingPrerequisite    = "waiting-for-prerequisite"  // at least one prerequisite cannot be established
	StateInstallPending         = "install-pending"           // fresh inventory proves the app missing; reconcile queues an install
	StateUpdatePending          = "update-pending"            // fresh inventory shows an older comparable version; reconcile queues an update
	StateRetryPending           = "retry-pending"             // an earlier attempt for this revision ended; fresh inventory supports another
	StateRetryExhausted         = "retry-exhausted"           // the attempt bound for this revision is spent
	StateNotInstalledUpdateOnly = "not-installed-update-only" // settled inventory proves absence; no initial install
	StateWaitingRelease         = "waiting-for-release-delay" // selected release is not yet eligible
	StateWaitingProcessEvidence = "waiting-for-process-evidence"
	StateWaitingAppClose        = "waiting-for-app-to-close"
	StateOtherDelivery          = "other-delivery-in-progress" // another delivery of this bundle (one-off or cohort) is in progress, or a person's request for this item is open; nothing is queued beside it
	StateNewerInstalled         = "newer-installed"            // a newer comparable version is installed; never downgraded
	StateIncomparable           = "incomparable"               // the versions are not comparable; waits

	// Scripts around the package (steps.go). The first four name the stage; the
	// package is not sent in either pre-install state.
	StatePreinstallPending  = "pre-install-pending"    // the pre-install script is about to run or has no result yet
	StatePreinstallFailed   = "pre-install-failed"     // it did not pass; another try may follow, unless the step is retryable
	StatePostinstallPending = "post-install-pending"   // the app is installed; its script has not passed yet
	StatePostinstallFailed  = "post-install-failed"    // the app is installed; its script did not pass
	StateScriptApproval     = "script-approval-needed" // an attached script has a newer revision or was archived
	StateScriptAgent        = "script-agent-needed"    // no agent reports for this Mac that can take signed scripts
)

// Ineligible reasons, reported instead of queueing.
const (
	IneligibleEnrolmentAbsent   = observation.IneligibleEnrolmentAbsent
	IneligibleEnrolmentDisabled = observation.IneligibleEnrolmentDisabled
	IneligibleUserChannel       = observation.IneligibleUserChannel
	IneligiblePlatform          = observation.IneligiblePlatform
	IneligibleRights            = observation.IneligibleRights
	IneligibleGeneration        = observation.IneligibleGeneration
	IneligibleQueueRefused      = "queue-refused"
	IneligibleUpdateOwner       = "unsupported-update-owner"
)

// Observation is the latest settled InstalledApplicationList answer for the
// item's bundle: reported (with the version in the item's version field),
// absent (a complete answer without the bundle) or unknown (no readable
// answer, still installing, ambiguous or without that field).
type Observation struct {
	State          string     `json:"state"`
	Version        *string    `json:"version"`
	ObservedAt     *time.Time `json:"observedAt"`
	ambiguous      bool
	builds         []string // The builds that Version may stand for, when it proves none.
	complete       bool     // Whole-enrolment result, not a verdict about this title.
	inventoryQueue uuid.UUID
	askedAt        *time.Time // When the Mac was given the query, which is what the answer describes.
}

// compare orders the reported version against target with one of the version rules.
func (o Observation) compare(target string, limits Limits, rule func(string, string, Limits) int) int {
	return observation.CompareListed(*o.Version, target, o.builds, limits, rule)
}

// askedAfter reports that the Mac was asked after at. A script answers through the agent,
// so an inventory query from before it ended can still be answered after it.
func (o Observation) askedAfter(at time.Time) bool { return o.askedAt != nil && o.askedAt.After(at) }

// macOS can report the new build and the old short version in the same list
// just after an install. Give the two fields time to settle before treating
// an older version as reason to retry a verified delivery.
const verifiedInventorySettleTime = time.Minute

// olderVersionInventoryAfter returns the earliest send time for a list that
// can establish an older version after verification, or zero if this list can.
func (o Observation) olderVersionInventoryAfter(attempt *Attempt) time.Time {
	if attempt == nil || attempt.Outcome != "verified" || attempt.endedAt == nil {
		return time.Time{}
	}
	after := attempt.endedAt.Add(verifiedInventorySettleTime)
	if o.askedAt != nil && !o.askedAt.Before(after) {
		return time.Time{}
	}
	return after
}

// Attempt is one delivery reconciliation queued, with the delivery's own
// queued, acknowledged and verified facts read exactly as the enterprise
// delivery read reports them. Outcome is in-progress, verified,
// not-verified, refused (the Mac or queue failed it) or lost (parked, or its
// queue entry is gone).
type Attempt struct {
	Number         int                       `json:"number"`
	Reason         string                    `json:"reason"`
	RevisionID     string                    `json:"revisionId"`
	QueuedAt       time.Time                 `json:"queuedAt"`
	Outcome        string                    `json:"outcome"`
	FailureReason  *string                   `json:"failureReason"`
	DispatchedAt   *time.Time                `json:"dispatchedAt,omitempty"`
	DispatchReason string                    `json:"dispatchReason,omitempty"`
	Delivery       appinstall.DeliveryStatus `json:"delivery"`
	id             uuid.UUID
	deadline       *time.Time
	endedAt        *time.Time
	revision       uuid.UUID
}

// attemptOutcome reads an attempt's delivery facts. Only the delivery's own
// correlated verification can make it verified; an acknowledgement keeps it
// in progress.
// terminal is when the queue recorded the command's end (its result, park or
// last change); nil when the queue entry is gone, and then the request time
// is the only time known.
func attemptOutcome(status appinstall.DeliveryStatus, terminal *time.Time) (string, *time.Time) {
	switch status.Verification.State {
	case "installed":
		return "verified", status.Verification.At
	case "not-verified":
		return "not-verified", status.Verification.At
	case "checking":
		return "in-progress", nil
	}
	at := status.Queued.At
	if terminal != nil && terminal.After(at) {
		at = *terminal
	}
	switch {
	case status.Acknowledgement.State == "refused" || status.Queued.Command == "failed":
		return "refused", &at
	case status.Queued.Command == "parked" || status.Queued.Command == "unknown" ||
		status.Queued.Command == "cancelled" || status.Queued.Command == "requester-ended":
		return "lost", &at
	}
	return "in-progress", nil
}

type desiredRevision struct {
	id            uuid.UUID
	number        int64
	targetVersion string
	sha256        [32]byte
	size          int64
	// sourceURL is the revision's versioned vendor URL, "" when it has none.
	sourceURL string
}

type decisionInput struct {
	conflict        bool
	desired         *desiredRevision
	ineligible      string
	observation     Observation
	latest          *Attempt
	desiredAttempts int
	now             time.Time
	limits          Limits
	policy          resolvedUpdatePolicy
}

type decision struct {
	state          string
	verifiedBy     string
	action         string    // "", "install", "update" or "retry"
	updating       bool      // a retry still needs to distinguish an install from an update
	settled        bool      // a fresh observation ends a pending update clock
	inventoryAfter time.Time // defer a follow-up list until inventory can settle
}

// canResetBudget allows the operator to restart a spent budget even while the
// Mac is offline. Deciding to queue a replacement still needs fresh evidence.
func (d decision) canResetBudget(in decisionInput) bool {
	if (d.state != StateRetryExhausted && d.state != StateNotVerified) || in.desiredAttempts < in.limits.AssignmentAttempts ||
		in.desired == nil || in.latest == nil || in.latest.revision != in.desired.id {
		return false
	}
	switch in.latest.Outcome {
	case "refused", "lost", "not-verified":
		return true
	default:
		// A generic delivery may report verification in a different version
		// field. Only a settled observation of missing or older software, as
		// reflected by RetryExhausted, establishes failure in that case.
		return in.latest.Outcome == "verified" && d.state == StateRetryExhausted
	}
}

// decide is the one rule status and reconcile share. It queues only for a
// fresh proof of a missing app or a version that is not newer, never while an
// attempt is in progress (for any revision), never past the attempt bound,
// and after an attempt ends only on an observation made since it ended.
func decide(in decisionInput) decision {
	switch {
	case in.conflict:
		return decision{state: StateConflict}
	case in.desired == nil:
		return decision{state: StateNoRevision}
	case in.ineligible != "":
		return decision{state: StateIneligible}
	}
	latest := in.latest
	if latest != nil && latest.Outcome == "in-progress" {
		if latest.Delivery.Acknowledgement.State == "acknowledged" {
			return decision{state: StateAcknowledged}
		}
		return decision{state: StateQueued}
	}
	window := in.now.Add(-in.limits.InventoryFreshness)
	lastForDesired := latest != nil && latest.revision == in.desired.id
	// A delivery's own verification is never enough on its own: the enterprise
	// verifier accepts either version field, so a verified delivery satisfies
	// the assignment only through a settled answer, made since it ended, that
	// reports the desired version in the item's selected field (below).
	observed := in.observation.ObservedAt
	fresh := observed != nil && !observed.Before(window) && (!in.policy.nondefault() || !observed.After(in.now))
	if fresh && latest != nil && latest.endedAt != nil && observed.Before(*latest.endedAt) {
		fresh = false
	}
	if fresh && in.observation.ambiguous {
		return decision{state: StateIncomparable}
	}
	if !fresh || in.observation.State == "unknown" {
		if lastForDesired && latest.Outcome != "verified" {
			return decision{state: StateNotVerified}
		}
		return decision{state: StateAwaitingInventory}
	}
	need := "install"
	absent := in.observation.State == "absent"
	if absent && in.policy.mode == ModeUpdateOnly {
		return decision{state: StateNotInstalledUpdateOnly, settled: true}
	}
	if in.observation.State == "reported" {
		switch in.observation.compare(in.desired.targetVersion, in.limits, observation.CompareAssignmentVersions) {
		case 0:
			// A different approved revision with the same target version: the
			// match cannot show the changed bytes ran, so the first fresh match
			// after the desired revision moved permits one replacement. The
			// replacement itself is never retried on a match (it names the
			// desired revision, and desiredAttempts is then above zero).
			if !in.policy.nondefault() && latest != nil && !lastForDesired && in.desiredAttempts == 0 {
				return decision{state: StateUpdatePending, action: "update"}
			}
			by := "inventory"
			if lastForDesired && latest.Outcome == "verified" {
				by = "delivery"
			}
			return decision{state: StateVerified, verifiedBy: by, settled: true}
		case 1:
			return decision{state: StateNewerInstalled, settled: true}
		case -1, observation.MayBeOlder:
			if lastForDesired {
				if after := in.observation.olderVersionInventoryAfter(latest); !after.IsZero() {
					return decision{state: StateAwaitingInventory, inventoryAfter: after}
				}
			}
			// A short version that the desired build shares with an older one proves
			// neither, so the package is sent. Its verified delivery then settles it.
			need = "update"
		default:
			return decision{state: StateIncomparable}
		}
	}
	switch {
	case in.desiredAttempts >= in.limits.AssignmentAttempts:
		return decision{state: StateRetryExhausted, settled: absent}
	case in.policy.waitingForRelease(in.now):
		return decision{state: StateWaitingRelease, settled: absent}
	case in.desiredAttempts > 0:
		return decision{state: StateRetryPending, action: "retry", updating: need == "update", settled: absent}
	case need == "install":
		return decision{state: StateInstallPending, action: "install", settled: absent}
	default:
		return decision{state: StateUpdatePending, action: "update", updating: true}
	}
}
