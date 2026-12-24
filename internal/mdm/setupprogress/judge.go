package setupprogress

import (
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
)

const waitsOnManagement = "management"

type verdict struct {
	state, reason string
	at            *time.Time
	waitsOn       string
}

// contacts holds MDM liveness. Endpoint liveness is not bound to the enrolment.
type contacts struct {
	management time.Time
}

// silence turns a task that waits on a device the server has not heard from
// for the bound into no-contact. The bound runs from the later of the contact
// and the evidence the task waits behind, so work queued a moment ago for a
// sleeping Mac is still waiting. A failure or an expiry is never hidden by it.
func silence(v verdict, contact contacts, now time.Time, bound time.Duration) verdict {
	if v.state != StateWaiting || v.waitsOn == "" {
		return v
	}
	heard := &contact.management
	if now.Sub(*later(heard, v.at)) < bound {
		return v
	}
	return verdict{state: StateNoContact, reason: ReasonMacNotInContact, at: heard}
}

func later(left, right *time.Time) *time.Time {
	switch {
	case left == nil:
		return right
	case right == nil || left.After(*right):
		return left
	default:
		return right
	}
}

func earlier(left, right *time.Time) *time.Time {
	switch {
	case left == nil:
		return right
	case right == nil || left.Before(*right):
		return left
	default:
		return right
	}
}

type enrolmentEvidence struct {
	state          string     // active, disabled, checked-out or retired
	startedAt      *time.Time // nil when the current Authenticate has no witness
	lastContact    time.Time
	activatedAt    *time.Time // the first TokenUpdate of this generation issued rights
	setupAssistant bool       // the Mac reports that it waits in Setup Assistant
}

func judgeEnrolment(e enrolmentEvidence) verdict {
	switch {
	case (e.state == "active" || e.state == "disabled") && e.startedAt == nil,
		e.state == "active" && e.activatedAt == nil:
		return verdict{state: StateUnknown, reason: ReasonEnrolmentGenerationUnproven}
	case e.state == "active" && e.setupAssistant:
		return verdict{state: StateDone, reason: ReasonSetupAssistant, at: e.activatedAt}
	case e.state == "active":
		return verdict{state: StateDone, reason: ReasonEnrolled, at: e.activatedAt}
	case e.state == "disabled" && e.activatedAt == nil:
		return verdict{state: StateWaiting, reason: ReasonAwaitingActivation, at: e.startedAt, waitsOn: waitsOnManagement}
	case e.state == "disabled":
		return verdict{state: StateFailed, reason: ReasonEnrolmentDisabled, at: &e.lastContact}
	default:
		return verdict{state: StateFailed, reason: ReasonEnrolmentEnded, at: &e.lastContact}
	}
}

// deliveryQueue is the delivery's queue entry. Authenticate deletes every entry
// of the device channel, so a delivery without one belongs to an earlier
// generation.
type deliveryQueue struct {
	parkReason          string
	endedAt             *time.Time
	expiresAt           time.Time
	overdue             bool // still queued or sent past its expiry
	verificationOverdue bool // acknowledged but not verified before the deadline
}

type deliveryReasons struct {
	absent, waiting, acknowledged, observed, refused, held, expired, notObserved, unverifiable string
}

var agentDeliveryReasons = deliveryReasons{
	absent: ReasonAgentNotSent, waiting: ReasonAgentWaiting, acknowledged: ReasonAgentAcknowledged, observed: ReasonAgentNotConnected,
	refused: ReasonAgentRefused, held: ReasonAgentHeld, expired: ReasonAgentExpired, notObserved: ReasonAgentNotObserved, unverifiable: ReasonAgentUnverifiable,
}

var softwareDeliveryReasons = deliveryReasons{
	absent: ReasonSoftwareNotQueued, waiting: ReasonSoftwareWaiting, acknowledged: ReasonSoftwareAcknowledged, observed: ReasonSoftwareObserved,
	refused: ReasonSoftwareRefused, held: ReasonSoftwareHeld, expired: ReasonSoftwareExpired, notObserved: ReasonSoftwareNotObserved, unverifiable: ReasonSoftwareUnverifiable,
}

// judgeDelivery reads one enterprise delivery. Only its own inventory
// verification is done: a queued, sent or acknowledged install waits.
func judgeDelivery(status appinstall.DeliveryStatus, queue *deliveryQueue, reasons deliveryReasons) verdict {
	if queue == nil {
		return verdict{state: StateWaiting, reason: reasons.absent}
	}
	verification := status.Verification
	switch verification.State {
	case "installed":
		at := verification.ObservedAt
		if at == nil {
			at = verification.At
		}
		return verdict{state: StateDone, reason: reasons.observed, at: at}
	case "not-verified":
		if verification.At != nil && verification.Deadline != nil && !verification.At.Before(*verification.Deadline) {
			return verdict{state: StateExpired, reason: reasons.notObserved, at: verification.Deadline}
		}
		return verdict{state: StateFailed, reason: reasons.unverifiable, at: verification.At}
	case "checking":
		if queue.verificationOverdue {
			return verdict{state: StateExpired, reason: reasons.notObserved, at: verification.Deadline}
		}
		return verdict{state: StateWaiting, reason: reasons.acknowledged, at: status.Acknowledgement.At, waitsOn: waitsOnManagement}
	}
	switch {
	case status.Acknowledgement.State == "refused" || status.Queued.Command == "failed":
		return verdict{state: StateFailed, reason: reasons.refused, at: queue.endedAt}
	case status.Queued.Command == "parked" && queue.parkReason == "expired":
		return verdict{state: StateExpired, reason: reasons.expired, at: queue.endedAt}
	case status.Queued.Command == "parked":
		return verdict{state: StateFailed, reason: reasons.held, at: queue.endedAt}
	case queue.overdue:
		return verdict{state: StateExpired, reason: reasons.expired, at: &queue.expiresAt}
	}
	return verdict{state: StateWaiting, reason: reasons.waiting, at: &status.Queued.At, waitsOn: waitsOnManagement}
}

type agentEvidence struct {
	required        bool
	matchConflict   bool
	endpoint        bool
	endpointActive  bool
	contactedAt     *time.Time
	policyAppliedAt *time.Time
	delivery        *agentDelivery
	// held is the reason a requested agent package is held for Homebrew
	// (#3418), empty when none is held in this generation.
	held string
}

// agentDelivery is the latest agent package request on the enrolment, whatever
// generation it was made in.
type agentDelivery struct {
	current     bool
	requestedAt time.Time
	status      *appinstall.DeliveryStatus // command route
	queue       *deliveryQueue
	declared    *appinstall.AgentPackageStatus // declaration route
}

// judgeAgent preserves current package progress without treating it as agent
// contact. A match or package result cannot bind contact to this generation.
func judgeAgent(a agentEvidence) verdict {
	switch {
	case !a.required:
		return verdict{state: StateNotRequired, reason: ReasonAgentNotRequired}
	case a.matchConflict:
		return verdict{state: StateFailed, reason: ReasonAgentMatchConflict}
	case a.endpoint && !a.endpointActive:
		return verdict{state: StateFailed, reason: ReasonAgentRevoked}
	case a.contactedAt != nil:
		return verdict{state: StateDone, reason: ReasonAgentContacted, at: a.contactedAt}
	}
	switch a.held {
	case appinstall.SequenceHomebrewFailed:
		return verdict{state: StateFailed, reason: ReasonAgentHomebrewFailed}
	case appinstall.SequenceWaitingForHomebrew:
		return verdict{state: StateWaiting, reason: ReasonAgentWaitingForHomebrew, waitsOn: waitsOnManagement}
	}
	unproven := verdict{state: StateUnknown, reason: ReasonAgentGenerationUnproven}
	installed := verdict{state: StateUnknown, reason: ReasonAgentNotConnected}
	if a.delivery == nil || !a.delivery.current {
		return unproven
	}
	if declared := a.delivery.declared; declared != nil {
		switch {
		case declared.PackageState != nil && *declared.PackageState == "failed":
			return verdict{state: StateFailed, reason: ReasonAgentRefused, at: declared.ObservedAt}
		case declared.InstalledVersion != nil && *declared.InstalledVersion == declared.DeclaredVersion:
			return installed
		}
		return verdict{state: StateWaiting, reason: ReasonAgentWaiting, at: later(&a.delivery.requestedAt, declared.ObservedAt), waitsOn: waitsOnManagement}
	}
	if a.delivery.status == nil || a.delivery.queue == nil {
		return unproven
	}
	v := judgeDelivery(*a.delivery.status, a.delivery.queue, agentDeliveryReasons)
	if v.state == StateDone {
		return installed
	}
	return v
}

// policyEvidence is what the Mac has answered through its MDM channel.
type policyEvidence struct {
	wanted       bool // configuration is assigned or was sent
	acknowledged *time.Time
	refused      *time.Time
	expired      *time.Time
	queued       *time.Time
}

// judgePolicy uses management evidence for an MDM-only Mac. Agent policy stays
// separate from package delivery, which does not establish agent contact or policy.
func judgePolicy(agent agentEvidence, p policyEvidence) (verdict, string) {
	if agent.required {
		if agent.endpointActive && !agent.matchConflict && agent.policyAppliedAt != nil {
			return verdict{state: StateDone, reason: ReasonPolicyAcknowledged, at: agent.policyAppliedAt}, SourceAgent
		}
		return verdict{state: StateUnknown, reason: ReasonPolicyGenerationUnproven}, ""
	}
	after := func(at, other *time.Time) bool { return at != nil && (other == nil || !other.After(*at)) }
	switch {
	case p.acknowledged != nil:
		return verdict{state: StateDone, reason: ReasonPolicyAcknowledged, at: p.acknowledged}, SourceManagement
	case after(p.refused, p.queued) && after(p.refused, p.expired):
		return verdict{state: StateFailed, reason: ReasonPolicyRefused, at: p.refused}, SourceManagement
	case after(p.expired, p.queued):
		return verdict{state: StateExpired, reason: ReasonPolicyExpired, at: p.expired}, SourceManagement
	case p.wanted:
		return verdict{state: StateWaiting, reason: ReasonPolicyWaiting, at: p.queued, waitsOn: waitsOnManagement}, SourceManagement
	}
	return verdict{state: StateNotRequired, reason: ReasonPolicyNotAssigned}, SourceManagement
}

// softwareCandidate is one required item.
type softwareCandidate struct {
	name, bundle       string
	expected, observed *string
	source             string
	verdict            verdict
}

// judgeCatalogue reads one assigned catalogue item. queue is the latest
// attempt's queue entry.
func judgeCatalogue(item pkgcatalogue.RequiredSoftware, queue *deliveryQueue) verdict {
	status := item.Status
	if item.Observed {
		return verdict{state: StateDone, reason: ReasonSoftwareObserved, at: status.Observation.ObservedAt}
	}
	latest := status.LatestAttempt
	switch status.State {
	case pkgcatalogue.StateConflict:
		return verdict{state: StateFailed, reason: ReasonSoftwareConflict}
	case pkgcatalogue.StateNoRevision:
		return verdict{state: StateWaiting, reason: ReasonSoftwareNoRevision}
	case pkgcatalogue.StateIneligible:
		return verdict{state: StateFailed, reason: ReasonSoftwareIneligible}
	case pkgcatalogue.StateAwaitingHostedDelivery:
		return verdict{state: StateWaiting, reason: ReasonSoftwareHosted}
	case pkgcatalogue.StateWaitingPrerequisite:
		// The catalogue status holds the requirement and its evidence.
		return verdict{state: StateWaiting, reason: ReasonSoftwareNotQueued}
	case pkgcatalogue.StateOtherDelivery:
		return verdict{state: StateWaiting, reason: ReasonSoftwareOther, waitsOn: waitsOnManagement}
	case pkgcatalogue.StateIncomparable:
		return verdict{state: StateFailed, reason: ReasonSoftwareIncomparable, at: status.Observation.ObservedAt}
	case pkgcatalogue.StatePreinstallPending, pkgcatalogue.StatePostinstallPending:
		return verdict{state: StateWaiting, reason: ReasonSoftwareScriptWaiting}
	case pkgcatalogue.StatePreinstallFailed, pkgcatalogue.StatePostinstallFailed, pkgcatalogue.StateScriptApproval, pkgcatalogue.StateScriptAgent:
		return verdict{state: StateFailed, reason: ReasonSoftwareScript}
	case pkgcatalogue.StateRetryExhausted:
		return verdict{state: StateFailed, reason: ReasonSoftwareSpent, at: status.Observation.ObservedAt}
	case pkgcatalogue.StateQueued, pkgcatalogue.StateAcknowledged:
		if latest != nil {
			return judgeDelivery(latest.Delivery, queue, softwareDeliveryReasons)
		}
	}
	// The desired revision's last attempt ended without the version being
	// observed: say how, until another is queued.
	if latest != nil && status.Desired != nil && latest.RevisionID == status.Desired.RevisionID && latest.Outcome != "verified" {
		return judgeDelivery(latest.Delivery, queue, softwareDeliveryReasons)
	}
	if status.State == pkgcatalogue.StateAwaitingInventory || status.State == pkgcatalogue.StateNotVerified {
		return verdict{state: StateWaiting, reason: ReasonSoftwareInventory, at: status.Observation.ObservedAt, waitsOn: waitsOnManagement}
	}
	return verdict{state: StateWaiting, reason: ReasonSoftwareNotQueued, at: status.Observation.ObservedAt}
}

// softwareRank orders candidates least advanced first.
var softwareRank = map[string]int{StateFailed: 0, StateExpired: 1, StateNoContact: 2, StateWaiting: 3, StateDone: 4}

// leastAdvanced picks the candidate that most needs attention, the earliest
// required on a tie, and counts the observed ones.
func leastAdvanced(candidates []softwareCandidate) (int, int) {
	picked, observed := -1, 0
	for index, candidate := range candidates {
		if candidate.verdict.state == StateDone {
			observed++
		}
		if picked < 0 || softwareRank[candidate.verdict.state] < softwareRank[candidates[picked].verdict.state] {
			picked = index
		}
	}
	return picked, observed
}

// softwareNextStep sends a one-off delivery's problem to that delivery.
func softwareNextStep(v verdict, source string) string {
	step := nextSteps[v.reason]
	if step == NextReviewCatalogue && source == SourceDelivery {
		return NextReviewDelivery
	}
	return step
}
