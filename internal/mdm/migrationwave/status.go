package migrationwave

import (
	"time"

	"github.com/google/uuid"
)

// State is where one device of a wave stands.
type State string

// The three states. A device has exactly one.
const (
	StateWaiting State = "waiting"
	StateMoved   State = "moved"
	StateFailed  State = "failed"
)

// States lists the closed vocabulary for the API description.
func States() []State { return []State{StateWaiting, StateMoved, StateFailed} }

// Reason says why a device is in its state. The set is closed, and each reason
// belongs to one state.
type Reason string

// The reasons, in the order the status rules are tried.
const (
	ReasonSeveralEnrolments       Reason = "several-enrolments"
	ReasonManagedMigration        Reason = "managed-migration"
	ReasonAutomatedEnrolment      Reason = "automated-enrolment"
	ReasonEnrolledByHand          Reason = "enrolled-by-hand"
	ReasonAppleReportedFailure    Reason = "apple-reported-failure"
	ReasonEnrolmentRefused        Reason = "enrolment-refused"
	ReasonAppleRefusedRequest     Reason = "apple-refused-request"
	ReasonAppleRequestUnconfirmed Reason = "apple-request-unconfirmed"
	ReasonProfileAssignmentFailed Reason = "profile-assignment-failed"
	ReasonDeadlinePassed          Reason = "deadline-passed"
	ReasonAppleStateUnknown       Reason = "apple-state-unknown"
	ReasonNotInAppleBusiness      Reason = "not-in-apple-business"
	ReasonMigrating               Reason = "migrating"
	ReasonScheduled               Reason = "scheduled"
	ReasonNoEnrolmentProfile      Reason = "no-enrolment-profile"
	ReasonAssignedAwaiting        Reason = "assigned-awaiting-enrolment"
	ReasonNotEligible             Reason = "not-eligible-for-managed-migration"
	ReasonNotScheduled            Reason = "not-scheduled"
)

var reasonStates = []struct {
	reason Reason
	state  State
}{
	{ReasonSeveralEnrolments, StateFailed},
	{ReasonManagedMigration, StateMoved},
	{ReasonAutomatedEnrolment, StateMoved},
	{ReasonEnrolledByHand, StateMoved},
	{ReasonAppleReportedFailure, StateFailed},
	{ReasonEnrolmentRefused, StateFailed},
	{ReasonAppleRefusedRequest, StateFailed},
	{ReasonAppleRequestUnconfirmed, StateFailed},
	{ReasonProfileAssignmentFailed, StateFailed},
	{ReasonDeadlinePassed, StateFailed},
	{ReasonAppleStateUnknown, StateWaiting},
	{ReasonNotInAppleBusiness, StateWaiting},
	{ReasonMigrating, StateWaiting},
	{ReasonScheduled, StateWaiting},
	{ReasonNoEnrolmentProfile, StateWaiting},
	{ReasonAssignedAwaiting, StateWaiting},
	{ReasonNotEligible, StateWaiting},
	{ReasonNotScheduled, StateWaiting},
}

// Reasons lists the closed vocabulary for the API description.
func Reasons() []Reason {
	reasons := make([]Reason, len(reasonStates))
	for index, entry := range reasonStates {
		reasons[index] = entry.reason
	}
	return reasons
}

// StateOf returns the state a reason belongs to, or "" for an unknown reason.
func StateOf(reason Reason) State {
	for _, entry := range reasonStates {
		if entry.reason == reason {
			return entry.state
		}
	}
	return ""
}

// Flag marks something an administrator should notice about a device beyond
// its state. The set is closed.
type Flag string

// The flags.
const (
	// FlagExpectedAutomated is a device enrolled by hand although Apple lists
	// it against this service: its user can remove management, and it may not
	// be supervised.
	FlagExpectedAutomated Flag = "expected-automated"
	// FlagAgentInstalled is a device Apple Business does not list that already
	// runs the BrewMDM agent.
	FlagAgentInstalled Flag = "agent-installed"
)

// Flags lists the closed vocabulary for the API description.
func Flags() []Flag { return []Flag{FlagExpectedAutomated, FlagAgentInstalled} }

// Setup is where a device that arrived by managed migration is with the
// settings and apps it was held for at Setup Assistant.
type Setup string

// The setup states. SetupIncomplete is a device let go when the hold reached
// its time limit, before everything it was waiting for had arrived.
const (
	SetupHeld       Setup = "held"
	SetupReady      Setup = "ready"
	SetupIncomplete Setup = "incomplete"
)

// Setups lists the closed vocabulary for the API description.
func Setups() []Setup { return []Setup{SetupHeld, SetupReady, SetupIncomplete} }

// source is what is known about Apple's lists as a whole.
type source struct {
	now             time.Time
	connected       bool // Apple Business is connected now
	listingComplete bool // a complete read of the organisation's devices exists
	linkageComplete bool // a complete read of this service's devices exists
	overdueGrace    time.Duration
}

// enrolmentFacts describe the one current enrolment that reports the serial.
type enrolmentFacts struct {
	id      uuid.UUID
	movedAt time.Time // when a managed migration was activated, else when it first enrolled
	bridge  bool      // it came through Automated Device Enrolment
	setup   Setup     // set only when it came by managed migration
}

// orgFacts describe Apple Business's record of the device.
type orgFacts struct {
	id                string
	family            string
	linkedHere        bool // in the latest complete read of this service's devices
	capable           bool
	capabilityUnknown bool   // Apple's detail did not say, so capable means nothing
	status            string // "", REQUESTED, STARTED, SUCCESS or FAILED
	deadline          *time.Time
	observedAt        *time.Time // the last read of capable, status and deadline
}

// adeFacts describe this service's Automated Device Enrolment record.
type adeFacts struct {
	family     string
	profile    string // the assigned profile, "" for none
	assignment string // the state of the latest profile assignment, "" for none
}

type refusalFacts struct {
	stage, cause string
	at           time.Time
}

// pendingSettles is how long a request with no recorded outcome may still be on
// its way to Apple. Until then a read from Apple does not show its effect.
const pendingSettles = 15 * time.Minute

type activityFacts struct {
	outcome, cause string
	at             time.Time // when it was resolved, or made while it is pending
}

// facts are everything known about one serial number of a wave.
type facts struct {
	serial     string
	note       *string
	addedAt    time.Time
	enrolments []enrolmentFacts
	org        []orgFacts // from the latest complete listing
	ade        *adeFacts
	refusal    *refusalFacts  // the latest
	activity   *activityFacts // the latest a wave submitted
	agent      bool           // an active BrewMDM agent reports the serial
}

// apple returns Apple's record when there is exactly one.
func (f facts) apple() *orgFacts {
	if len(f.org) != 1 {
		return nil
	}
	return &f.org[0]
}

// requested reports whether a wave has asked Apple about the device since Apple
// was last read for it, so that what is stored does not show the answer yet.
func (f facts) requested(now time.Time) bool {
	if f.activity == nil {
		return false
	}
	apple := f.apple()
	if apple == nil || apple.observedAt == nil {
		return true
	}
	after := f.activity.at
	if f.activity.outcome == "pending" {
		// Time passing cannot make a read taken during the request authoritative.
		after = after.Add(pendingSettles)
		if now.Before(after) {
			return true
		}
	}
	return apple.observedAt.Before(after)
}

// family is the product family Apple gives the device, or "".
func (f facts) family() string {
	if apple := f.apple(); apple != nil && apple.family != "" {
		return apple.family
	}
	if f.ade != nil {
		return f.ade.family
	}
	return ""
}

// derive returns a device's reason, and so its state: the first rule that
// matches wins. An enrolment here outranks everything Apple says, because
// Apple's lists lag and the enrolment is this server's own.
func derive(f facts, from source) (Reason, []Flag) {
	apple := f.apple()
	linkedHere := apple != nil && apple.linkedHere
	switch {
	case len(f.enrolments) > 1:
		return ReasonSeveralEnrolments, nil
	case len(f.enrolments) == 1 && f.enrolments[0].setup != "":
		return ReasonManagedMigration, nil
	case len(f.enrolments) == 1 && f.enrolments[0].bridge:
		return ReasonAutomatedEnrolment, nil
	case len(f.enrolments) == 1 && linkedHere:
		return ReasonEnrolledByHand, []Flag{FlagExpectedAutomated}
	case len(f.enrolments) == 1:
		return ReasonEnrolledByHand, nil
	case apple != nil && apple.status == "FAILED":
		return ReasonAppleReportedFailure, nil
	case f.refusal != nil && f.refusal.at.After(f.addedAt):
		return ReasonEnrolmentRefused, nil
	}
	if f.requested(from.now) {
		switch f.activity.outcome {
		case "refused":
			return ReasonAppleRefusedRequest, nil
		case "unknown", "pending":
			return ReasonAppleRequestUnconfirmed, nil
		}
	}
	var deadline *time.Time
	if apple != nil {
		deadline = apple.deadline
	}
	switch {
	case f.ade != nil && (f.ade.assignment == "FAILED" || f.ade.assignment == "NOT_ACCESSIBLE"):
		return ReasonProfileAssignmentFailed, nil
	case deadline != nil && from.now.After(deadline.Add(from.overdueGrace)):
		return ReasonDeadlinePassed, nil
	case !from.connected || !from.listingComplete || len(f.org) > 1:
		return ReasonAppleStateUnknown, nil
	case apple == nil && f.agent:
		return ReasonNotInAppleBusiness, []Flag{FlagAgentInstalled}
	case apple == nil:
		return ReasonNotInAppleBusiness, nil
	case apple.observedAt == nil:
		return ReasonAppleStateUnknown, nil
	case apple.status == "STARTED":
		return ReasonMigrating, nil
	case apple.status == "REQUESTED" || deadline != nil:
		return ReasonScheduled, nil
	case linkedHere && f.ade != nil && f.ade.profile == "":
		return ReasonNoEnrolmentProfile, nil
	case linkedHere:
		return ReasonAssignedAwaiting, nil
	case apple.capabilityUnknown:
		return ReasonAppleStateUnknown, nil
	case !apple.capable:
		return ReasonNotEligible, nil
	default:
		return ReasonNotScheduled, nil
	}
}

// ScheduleObstacle says why a request to schedule, reschedule or cancel a
// migration leaves a device out. The set is closed.
type ScheduleObstacle string

// The obstacles, in the order they are tried.
const (
	ObstacleAppleStateUnknown  ScheduleObstacle = "apple-state-unknown"
	ObstacleNotInAppleBusiness ScheduleObstacle = "not-in-apple-business"
	// ObstacleAlreadyRequested is a device a wave has asked Apple about since
	// Apple was last read for it.
	ObstacleAlreadyRequested ScheduleObstacle = "already-requested"
	ObstacleMigrationPending ScheduleObstacle = "migration-pending"
	ObstacleAssignedHere     ScheduleObstacle = "assigned-here"
	ObstacleNotEligible      ScheduleObstacle = "not-eligible-for-managed-migration"
	// ObstacleNoPendingMigration is a device with no migration to this service
	// to reschedule or cancel.
	ObstacleNoPendingMigration ScheduleObstacle = "no-pending-migration"
	ObstacleAlreadyMoved       ScheduleObstacle = "already-moved"
)

// ScheduleObstacles lists the closed vocabulary for the API description.
func ScheduleObstacles() []ScheduleObstacle {
	return []ScheduleObstacle{ObstacleAppleStateUnknown, ObstacleNotInAppleBusiness, ObstacleAlreadyRequested, ObstacleMigrationPending, ObstacleAssignedHere, ObstacleNotEligible, ObstacleNoPendingMigration, ObstacleAlreadyMoved}
}

// readObstacle returns what keeps any request from being made for the device:
// too little known about it, or an earlier request not yet read back.
func readObstacle(f facts, from source) ScheduleObstacle {
	apple := f.apple()
	switch {
	case !from.connected || !from.listingComplete || !from.linkageComplete || len(f.org) > 1:
		return ObstacleAppleStateUnknown
	case apple == nil:
		return ObstacleNotInAppleBusiness
	case f.requested(from.now):
		return ObstacleAlreadyRequested
	case apple.observedAt == nil:
		return ObstacleAppleStateUnknown
	default:
		return ""
	}
}

// scheduleObstacle applies the rule the Apple Business activity service admits
// a new migration by (activityCandidates in internal/mdm/applebusiness), or
// returns "" for a device that can be scheduled.
func scheduleObstacle(f facts, from source) ScheduleObstacle {
	if found := readObstacle(f, from); found != "" {
		return found
	}
	apple := f.apple()
	switch {
	case apple.status == "REQUESTED" || apple.status == "STARTED":
		return ObstacleMigrationPending
	case apple.linkedHere:
		return ObstacleAssignedHere
	case platformOf(apple.family) == "":
		return ObstacleNotEligible
	case apple.capabilityUnknown:
		return ObstacleAppleStateUnknown
	case !apple.capable:
		return ObstacleNotEligible
	default:
		return ""
	}
}

// manageObstacle is scheduleObstacle for changing the deadline of a pending
// migration or cancelling it.
func manageObstacle(f facts, from source) ScheduleObstacle {
	if found := readObstacle(f, from); found != "" {
		return found
	}
	apple := f.apple()
	switch {
	case !apple.linkedHere || apple.status != "REQUESTED" && apple.status != "STARTED":
		return ObstacleNoPendingMigration
	case platformOf(apple.family) == "":
		return ObstacleNotEligible
	default:
		return ""
	}
}

// platformOf maps Apple's product family to the platform an enrolment profile
// is for, or "" for a product this service does not enrol.
func platformOf(family string) string {
	switch family {
	case "Mac":
		return "macos"
	case "iPhone":
		return "ios"
	case "iPad":
		return "ipados"
	default:
		return ""
	}
}
