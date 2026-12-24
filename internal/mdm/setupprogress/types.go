// Package setupprogress reads the expected setup tasks of one managed Mac from
// evidence other services keep: the MDM authentication generation,
// authenticated agent contact, acknowledgements and observed software. It stores
// nothing, so a reopened view is always the enrolment's
// current progress, and it publishes no overall readiness verdict.
package setupprogress

import (
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
)

var (
	ErrInvalid     = errors.New("setup progress input is invalid")
	ErrForbidden   = errors.New("setup progress authority is unavailable")
	ErrNotFound    = errors.New("setup progress enrolment not found")
	ErrUnavailable = errors.New("setup progress is unavailable")
)

// Task names, in the order they are always listed.
const (
	TaskEnrolment = "enrolment"
	TaskAgent     = "agent"
	TaskPolicy    = "policy"
	TaskSoftware  = "software"
)

// Task states. Failed, expired and no-contact are separate: the Mac or the
// server refused it, its time ran out, or the Mac has not been heard from.
const (
	StateDone        = "done"
	StateWaiting     = "waiting"
	StateFailed      = "failed"
	StateExpired     = "expired"
	StateNoContact   = "no-contact"
	StateNotRequired = "not-required"
	StateUnknown     = "unknown"
)

// Evidence sources a task names when more than one could have decided it.
const (
	SourceAgent      = "agent"
	SourceManagement = "management"
	SourceCatalogue  = "catalogue"
	SourceDelivery   = "delivery"
)

// Reasons, one closed code per evidenced situation.
const (
	ReasonEnrolled                    = "enrolled"
	ReasonSetupAssistant              = "enrolled-in-setup-assistant"
	ReasonAwaitingActivation          = "enrolment-awaiting-activation"
	ReasonEnrolmentDisabled           = "enrolment-disabled"
	ReasonEnrolmentEnded              = "enrolment-ended"
	ReasonEnrolmentGenerationUnproven = "enrolment-generation-unproven"
	ReasonWaitingForEnrolment         = "waiting-for-enrolment"
	ReasonMacNotInContact             = "mac-not-in-contact"
	ReasonAgentNotInContact           = "agent-not-in-contact"
	ReasonAgentContacted              = "agent-contacted"
	ReasonAgentNotRequired            = "agent-not-required"
	ReasonAgentGenerationUnproven     = "agent-generation-unproven"
	ReasonAgentMatchConflict          = "agent-match-conflict"
	ReasonAgentRevoked                = "agent-revoked"
	ReasonAgentNotSent                = "agent-package-not-sent"
	ReasonAgentWaiting                = "agent-package-waiting"
	ReasonAgentAcknowledged           = "agent-package-acknowledged"
	ReasonAgentRefused                = "agent-package-refused"
	ReasonAgentHeld                   = "agent-package-held"
	ReasonAgentExpired                = "agent-package-expired"
	ReasonAgentNotObserved            = "agent-package-not-observed"
	ReasonAgentUnverifiable           = "agent-package-unverifiable"
	ReasonAgentNotConnected           = "agent-not-connected"
	ReasonAgentWaitingForHomebrew     = "agent-package-waiting-for-homebrew"
	ReasonAgentHomebrewFailed         = "agent-package-homebrew-failed"
	ReasonPolicyNotAssigned           = "policy-not-assigned"
	ReasonPolicyAcknowledged          = "policy-acknowledged"
	ReasonPolicyWaiting               = "policy-waiting"
	ReasonPolicyWaitingAgent          = "policy-waiting-for-agent"
	ReasonPolicyGenerationUnproven    = "policy-generation-unproven"
	ReasonPolicyRefused               = "policy-refused"
	ReasonPolicyExpired               = "policy-expired"
	ReasonSoftwareNotAssigned         = "software-not-assigned"
	ReasonSoftwareObserved            = "software-observed"
	ReasonSoftwareWaiting             = "software-waiting"
	ReasonSoftwareAcknowledged        = "software-acknowledged"
	ReasonSoftwareNotQueued           = "software-not-queued"
	ReasonSoftwareInventory           = "software-awaiting-inventory"
	ReasonSoftwareHosted              = "software-awaiting-hosted-delivery"
	ReasonSoftwareOther               = "software-other-delivery"
	ReasonSoftwareNoRevision          = "software-no-approved-revision"
	ReasonSoftwareRefused             = "software-refused"
	ReasonSoftwareHeld                = "software-held"
	ReasonSoftwareExpired             = "software-expired"
	ReasonSoftwareNotObserved         = "software-not-observed"
	ReasonSoftwareUnverifiable        = "software-unverifiable"
	ReasonSoftwareSpent               = "software-attempts-spent"
	ReasonSoftwareIneligible          = "software-ineligible"
	ReasonSoftwareConflict            = "software-conflict"
	ReasonSoftwareIncomparable        = "software-incomparable"
	ReasonSoftwareScript              = "software-script-stopped"
	ReasonSoftwareScriptWaiting       = "software-script-waiting"
)

// Next steps, one closed code per action a person can take.
const (
	NextNone                 = "none"
	NextWait                 = "wait"
	NextFinishSetupAssistant = "finish-setup-assistant"
	NextReEnrol              = "re-enrol"
	NextCheckConnection      = "check-connection"
	NextCheckAgent           = "check-agent"
	NextReviewMatch          = "review-match"
	NextSendAgentPackage     = "send-agent-package"
	NextReviewAgentPackage   = "review-agent-package"
	NextApproveAgent         = "approve-agent"
	NextReviewConfiguration  = "review-configuration"
	NextReviewPolicy         = "review-policy"
	NextRequestInventory     = "request-inventory"
	NextReviewDelivery       = "review-delivery"
	NextReviewCatalogue      = "review-catalogue"
)

// nextSteps gives every reason its next step. A policy refusal is the one
// reason whose step depends on its source (see policyNextStep), and a software
// reason raised for a one-off delivery points at that delivery instead of the
// catalogue (see softwareNextStep).
var nextSteps = map[string]string{
	ReasonEnrolled: NextNone, ReasonSetupAssistant: NextFinishSetupAssistant, ReasonAwaitingActivation: NextWait,
	ReasonEnrolmentDisabled: NextReEnrol, ReasonEnrolmentEnded: NextReEnrol, ReasonWaitingForEnrolment: NextWait,
	ReasonEnrolmentGenerationUnproven: NextCheckConnection, ReasonMacNotInContact: NextCheckConnection, ReasonAgentNotInContact: NextCheckAgent,
	ReasonAgentContacted: NextNone, ReasonAgentNotRequired: NextNone, ReasonAgentGenerationUnproven: NextCheckAgent, ReasonAgentMatchConflict: NextReviewMatch, ReasonAgentRevoked: NextReEnrol,
	ReasonAgentNotSent: NextSendAgentPackage, ReasonAgentWaiting: NextWait, ReasonAgentAcknowledged: NextWait,
	ReasonAgentRefused: NextReviewAgentPackage, ReasonAgentHeld: NextReviewAgentPackage, ReasonAgentExpired: NextSendAgentPackage,
	ReasonAgentNotObserved: NextReviewAgentPackage, ReasonAgentUnverifiable: NextReviewAgentPackage, ReasonAgentNotConnected: NextApproveAgent,
	ReasonAgentWaitingForHomebrew: NextWait, ReasonAgentHomebrewFailed: NextReviewAgentPackage,
	ReasonPolicyNotAssigned: NextNone, ReasonPolicyAcknowledged: NextNone, ReasonPolicyWaiting: NextWait, ReasonPolicyWaitingAgent: NextWait,
	ReasonPolicyRefused: NextReviewConfiguration, ReasonPolicyExpired: NextReviewConfiguration, ReasonPolicyGenerationUnproven: NextReviewPolicy,
	ReasonSoftwareNotAssigned: NextNone, ReasonSoftwareObserved: NextNone, ReasonSoftwareWaiting: NextWait, ReasonSoftwareAcknowledged: NextWait,
	ReasonSoftwareNotQueued: NextReviewCatalogue, ReasonSoftwareInventory: NextRequestInventory, ReasonSoftwareHosted: NextReviewCatalogue,
	ReasonSoftwareOther: NextReviewDelivery, ReasonSoftwareNoRevision: NextReviewCatalogue, ReasonSoftwareRefused: NextReviewCatalogue,
	ReasonSoftwareHeld: NextReviewCatalogue, ReasonSoftwareExpired: NextReviewCatalogue, ReasonSoftwareNotObserved: NextReviewCatalogue,
	ReasonSoftwareUnverifiable: NextReviewCatalogue, ReasonSoftwareSpent: NextReviewCatalogue, ReasonSoftwareIneligible: NextReviewCatalogue,
	ReasonSoftwareConflict: NextReviewCatalogue, ReasonSoftwareIncomparable: NextReviewCatalogue,
	ReasonSoftwareScript: NextReviewCatalogue, ReasonSoftwareScriptWaiting: NextWait,
}

// TaskNames, States, Sources, Reasons and NextSteps are the closed vocabularies.
func TaskNames() []string { return []string{TaskEnrolment, TaskAgent, TaskPolicy, TaskSoftware} }
func States() []string {
	return []string{StateDone, StateWaiting, StateFailed, StateExpired, StateNoContact, StateNotRequired, StateUnknown}
}
func Sources() []string {
	return []string{SourceAgent, SourceManagement, SourceCatalogue, SourceDelivery}
}
func Reasons() []string { return slices.Sorted(maps.Keys(nextSteps)) }
func NextSteps() []string {
	return []string{
		NextNone, NextWait, NextFinishSetupAssistant, NextReEnrol, NextCheckConnection, NextCheckAgent, NextReviewMatch,
		NextSendAgentPackage, NextReviewAgentPackage, NextApproveAgent, NextReviewConfiguration, NextReviewPolicy,
		NextRequestInventory, NextReviewDelivery, NextReviewCatalogue,
	}
}

// Progress is one enrolment's setup tasks in its current authentication
// generation. Generation and GenerationStartedAt are null when the current
// Authenticate cannot be established from the persisted witness.
type Progress struct {
	EnrolmentID         string     `json:"enrolmentId"`
	Generation          *string    `json:"generation"`
	GenerationStartedAt *time.Time `json:"generationStartedAt"`
	ReadAt              time.Time  `json:"readAt"`
	LastContactAt       time.Time  `json:"lastContactAt"`
	AgentLastContactAt  *time.Time `json:"agentLastContactAt"` // null without generation-bound contact
	AgentRequired       bool       `json:"agentRequired"`
	Tasks               []Task     `json:"tasks"`
	// HomebrewSequence is where the Mac stands in the fresh-Mac sequence
	// (preparation package, Homebrew, agent) in this generation, and why a
	// held step waits. It is null when neither the preparation package nor
	// Homebrew was asked for in this generation.
	HomebrewSequence []appinstall.SequenceStepStatus `json:"homebrewSequence"`
}

// Task is one expected setup task: its latest evidenced state, when that
// evidence was made (null when there is none yet) and what to do next.
type Task struct {
	Task        string     `json:"task"`
	State       string     `json:"state"`
	Reason      string     `json:"reason"`
	NextStep    string     `json:"nextStep"`
	EvidencedAt *time.Time `json:"evidencedAt"`
	Source      *string    `json:"source"`
	Software    *Software  `json:"software"`
}

// Software is the one required item the software task reports: the least
// advanced of those required. Required and Observed count the items evaluated;
// Truncated says more are required than were evaluated.
type Software struct {
	Name             string  `json:"name"`
	BundleIdentifier string  `json:"bundleIdentifier"`
	ExpectedVersion  *string `json:"expectedVersion"`
	ObservedVersion  *string `json:"observedVersion"`
	Required         int     `json:"required"`
	Observed         int     `json:"observed"`
	Truncated        bool    `json:"truncated"`
}
