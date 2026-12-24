package thirdpartypatcher

import (
	"crypto/sha256"
	"strings"
	"time"

	"github.com/google/uuid"
)

// RolloutMac identifies the current authenticated generation of a Mac enrolment.
type RolloutMac struct {
	Enrolment  uuid.UUID
	Generation int64
}

func (m RolloutMac) valid() bool {
	return m.Enrolment != uuid.Nil && m.Generation > 0
}

// RolloutInstallerPin identifies the patcher installer, not a title update.
type RolloutInstallerPin struct {
	Release string
	SHA256  [sha256.Size]byte
}

func (p RolloutInstallerPin) valid() bool {
	return p.Release != "" && p.SHA256 != [sha256.Size]byte{}
}

// RolloutIntent binds one effective assignment to the exact published profiles,
// reviewed label revision and patcher installer. Identical intent from several
// current device or group matches is one assignment; distinct intent conflicts.
type RolloutIntent struct {
	Publication   int64
	Revision      int64
	LabelRevision int64
	Profiles      ProfileDigests
	Installer     RolloutInstallerPin
}

func (i RolloutIntent) valid() bool {
	return i.Publication > 0 && i.Revision > 0 && i.LabelRevision > 0 && i.Profiles.Preferences != "" && i.Installer.valid()
}

// RolloutInstallation classifies an observed installation. The zero value
// is unknown, not evidence that the patcher is absent.
type RolloutInstallation string

const (
	RolloutInstallationAbsent      RolloutInstallation = "absent"
	RolloutInstallationManaged     RolloutInstallation = "managed"
	RolloutInstallationIndependent RolloutInstallation = "independent"
)

// RolloutRequirements are positive server verdicts for the current Mac and
// publication. This policy does not discover rights, inspect packages or render
// profiles. Unknown evidence must not be supplied as a positive verdict.
type RolloutRequirements struct {
	SupportedOS       bool
	IssuedRights      bool
	ReleaseCompatible bool
	SelectedFeatures  bool
	ManagedOnly       bool
	Installation      RolloutInstallation
}

// RolloutCustody describes BrewMDM's existing management of the patcher on one
// enrolment. Unknown custody is not evidence that BrewMDM owns nothing.
type RolloutCustody string

const (
	RolloutCustodyNone     RolloutCustody = "none"
	RolloutCustodyManaged  RolloutCustody = "managed"
	RolloutCustodyStopping RolloutCustody = "stopping"
)

// RolloutReportedState distinguishes missing status from a positive report.
type RolloutReportedState string

const (
	RolloutReportedEnabled  RolloutReportedState = "enabled"
	RolloutReportedDisabled RolloutReportedState = "disabled"
)

// RolloutStatusRef identifies one immutable status receipt in the named
// enrolment and generation.
type RolloutStatusRef struct {
	Mac     RolloutMac
	Receipt uuid.UUID
}

// RolloutObservation contains server-validated status from the named receipt.
// ObservedAt must be the trusted time of the observation, not the delivery time
// of a delayed report. A profile acknowledgement does not report patcher state.
// WorkDrained is affirmative evidence from this status source that staged and
// in-flight work has drained. Missing progress or an empty pending list is not
// a drain observation.
type RolloutObservation struct {
	Status        RolloutStatusRef
	ObservedAt    time.Time
	State         RolloutReportedState
	Profiles      ProfileDigests
	Installer     RolloutInstallerPin
	LabelRevision int64
	WorkDrained   bool
}

// RolloutInput is a snapshot for one enrolment. OptedIn is the effective value
// of runtimesettings.AppAutoPatchRolloutOptIn from the same read. ScopeKnown
// means Matches is the complete set of authorised device and group matches
// for the current publication, including exclusions. Custody comes from this
// enrolment's server state. StopRequestedAt and StopInstaller come from its
// recorded stop request, not the current assignment or incoming status.
// SignedInstaller is zero unless the server has verified the signature of the
// patcher package identified by this exact release and digest. LatestStatus is
// the current authoritative receipt selected by the status source in this same
// snapshot, not the last arrival or a reference copied from Observation. Leave
// it zero if the source cannot establish the latest receipt. No production
// status source is wired to this policy.
type RolloutInput struct {
	Mac             RolloutMac
	AsOf            time.Time
	OptedIn         bool
	ScopeKnown      bool
	Matches         []RolloutIntent
	Requirements    RolloutRequirements
	SignedInstaller RolloutInstallerPin
	Custody         RolloutCustody
	StopRequestedAt time.Time
	StopInstaller   RolloutInstallerPin
	LatestStatus    RolloutStatusRef
	Observation     RolloutObservation
}

// RolloutState is the server's policy decision, not evidence of applied work.
type RolloutState string

const (
	RolloutHeld              RolloutState = "held"
	RolloutUnassigned        RolloutState = "unassigned"
	RolloutEligible          RolloutState = "eligible"
	RolloutWithdrawalPending RolloutState = "withdrawal-pending"
	RolloutWithdrawn         RolloutState = "withdrawn"
)

// RolloutSelection is the exact desired intent and generation to recheck, not an
// execution token or an acknowledgement. A retry of unchanged intent is equal.
type RolloutSelection struct {
	Mac    RolloutMac
	Intent RolloutIntent
}

// RolloutDecision keeps desired policy, observed versions and refusal separate.
// Only an eligible decision has a selection that may be rechecked.
type RolloutDecision struct {
	State     RolloutState
	Desired   RolloutIntent
	Observed  RolloutObservation
	Refusal   string
	selection RolloutSelection
}

// Selection returns zero unless the snapshot has one eligible assignment.
func (d RolloutDecision) Selection() RolloutSelection { return d.selection }

// EvaluateRollout evaluates dormant server policy. It does not persist a
// transition, enqueue an action or change what any Mac is running.
func EvaluateRollout(in RolloutInput) RolloutDecision {
	d := RolloutDecision{State: RolloutHeld}
	if !in.Mac.valid() || in.AsOf.IsZero() {
		d.Refusal = "unknown-enrolment"
		return d
	}
	if o := in.Observation; in.LatestStatus.Mac == in.Mac && in.LatestStatus.Receipt != uuid.Nil &&
		o.Status == in.LatestStatus && !o.ObservedAt.IsZero() && !o.ObservedAt.After(in.AsOf) {
		d.Observed = o
	}
	if in.Custody == RolloutCustodyStopping {
		// Reassignment cannot cancel a pending stop. Require an exact receipt
		// from the current generation after this withdrawal was requested.
		d.State = RolloutWithdrawalPending
		d.Refusal = "awaiting-stop-and-drain"
		if !in.StopRequestedAt.IsZero() && in.StopInstaller.valid() && d.Observed.Installer == in.StopInstaller &&
			d.Observed.State == RolloutReportedDisabled && d.Observed.WorkDrained && d.Observed.ObservedAt.After(in.StopRequestedAt) {
			d.State = RolloutWithdrawn
			d.Refusal = ""
		}
		return d
	}
	if in.Custody != RolloutCustodyNone && in.Custody != RolloutCustodyManaged {
		d.Refusal = "unknown-custody"
		return d
	}
	if !in.OptedIn {
		d.Refusal = "rollout-disabled"
		if in.Custody == RolloutCustodyManaged {
			d.State = RolloutWithdrawalPending
			d.Refusal = "awaiting-stop-and-drain"
		}
		return d
	}
	if !in.ScopeKnown {
		d.Refusal = "unknown-scope"
		return d
	}
	if len(in.Matches) == 0 {
		d.State = RolloutUnassigned
		if in.Custody == RolloutCustodyManaged {
			d.State = RolloutWithdrawalPending
			d.Refusal = "awaiting-stop-and-drain"
		}
		return d
	}
	intent := in.Matches[0]
	for _, match := range in.Matches[1:] {
		if match != intent {
			d.Refusal = "conflicting-assignments"
			return d
		}
	}
	d.Desired = intent
	d.Refusal = rolloutRefusal(intent, in)
	if d.Refusal == "" {
		d.State = RolloutEligible
		d.selection = RolloutSelection{Mac: in.Mac, Intent: intent}
	}
	return d
}

func rolloutRefusal(i RolloutIntent, in RolloutInput) string {
	r := in.Requirements
	switch {
	case !i.valid():
		return "unknown-publication"
	case r.Installation == RolloutInstallationIndependent:
		return "independently-managed"
	case r.Installation != RolloutInstallationAbsent &&
		(r.Installation != RolloutInstallationManaged || in.Custody != RolloutCustodyManaged):
		return "unknown-installation-custody"
	case !r.SupportedOS:
		return "unsupported-os"
	case !r.IssuedRights:
		return "insufficient-rights"
	case !r.ReleaseCompatible:
		return "incompatible-release"
	case !r.SelectedFeatures:
		return "unsupported-features"
	case !r.ManagedOnly:
		return "unproven-managed-only-configuration"
	case in.SignedInstaller != i.Installer:
		return "unverified-installer-pin"
	default:
		return ""
	}
}

// RecheckRollout compares a planned selection with newly read policy. It is the
// same check for the hypothetical queue and send decisions; a selection is not
// proof that either real path invokes it.
func RecheckRollout(in RolloutInput, selected RolloutSelection) bool {
	d := EvaluateRollout(in)
	return d.State == RolloutEligible && d.Selection() == selected
}

// RolloutTitleGrant is a reviewed managed label's assignment to a title and
// publisher. Selection binds it to one enrolment, publication and label revision.
type RolloutTitleGrant struct {
	Selection RolloutSelection
	BundleID  string
	TeamID    string
}

// RolloutPublisherEvidence is the trusted assessment of one candidate build.
// The policy consumes this verdict; it does not verify a signature or notarisation.
type RolloutPublisherEvidence struct {
	BundleID  string
	TeamID    string
	Notarised bool
}

// RolloutTitleClaims is a complete server read for one generation and canonical
// bundle ID. Include an existing provider hold even if group membership no
// longer supplies its assignment. An unreadable or historical claim is not
// evidence of absence. A zero or mismatched key means the read was unavailable.
type RolloutTitleClaims struct {
	Mac            RolloutMac
	BundleID       string
	PatcherHeld    bool
	NativeAssigned bool
	StoreAssigned  bool
}

// RolloutTitleInput binds the provider claims and publisher evidence to one
// title on the Mac being evaluated.
type RolloutTitleInput struct {
	Rollout  RolloutInput
	BundleID string
	Claims   RolloutTitleClaims
	Grant    RolloutTitleGrant
	Build    RolloutPublisherEvidence
}

// RolloutTitleOwner is the one server-side owner, if known and uncontested.
type RolloutTitleOwner string

const (
	RolloutTitlePatcher RolloutTitleOwner = "patcher"
	RolloutTitleNative  RolloutTitleOwner = "native"
	RolloutTitleStore   RolloutTitleOwner = "licensed-store"
)

// RolloutTitleDecision separates custody from admission. A retained patcher
// claim can block native and store while no new patcher work is allowed.
type RolloutTitleDecision struct {
	Owner          RolloutTitleOwner
	PatcherAllowed bool
	Refusal        string
}

// EvaluateRolloutTitle arbitrates claims for one canonical title on one Mac.
// It does not issue an action for any of the providers.
func EvaluateRolloutTitle(in RolloutTitleInput) RolloutTitleDecision {
	c := in.Claims
	if !in.Rollout.Mac.valid() || c.Mac != in.Rollout.Mac || !rolloutBundleID(in.BundleID) || !sameRolloutBundle(c.BundleID, in.BundleID) {
		return RolloutTitleDecision{Refusal: "unknown-title-claims"}
	}
	d := EvaluateRollout(in.Rollout)
	if d.Refusal == "unknown-custody" || d.Refusal == "unknown-enrolment" {
		return RolloutTitleDecision{Refusal: d.Refusal}
	}
	granted := d.State == RolloutEligible && in.Grant.Selection == d.Selection() &&
		sameRolloutBundle(in.Grant.BundleID, in.BundleID) && in.Grant.TeamID != ""
	switch {
	case c.PatcherHeld && d.State != RolloutWithdrawn:
		retained := RolloutTitleDecision{Owner: RolloutTitlePatcher, Refusal: "patcher-claim-retained"}
		if c.NativeAssigned || c.StoreAssigned {
			retained.Refusal = "conflicting-title-claims"
			return retained
		}
		if !granted {
			return retained
		}
	case granted && (c.NativeAssigned || c.StoreAssigned), c.NativeAssigned && c.StoreAssigned:
		return RolloutTitleDecision{Refusal: "conflicting-title-claims"}
	case c.NativeAssigned:
		return RolloutTitleDecision{Owner: RolloutTitleNative}
	case c.StoreAssigned:
		return RolloutTitleDecision{Owner: RolloutTitleStore}
	case !granted:
		return RolloutTitleDecision{Refusal: "no-current-title-grant"}
	}
	if in.Rollout.Requirements.Installation != RolloutInstallationManaged ||
		d.Observed.State != RolloutReportedEnabled || d.Observed.Profiles != d.Desired.Profiles ||
		d.Observed.LabelRevision != d.Desired.LabelRevision || d.Observed.Installer != d.Desired.Installer {
		return RolloutTitleDecision{Owner: RolloutTitlePatcher, Refusal: "unproven-applied-configuration"}
	}
	if !in.Build.Notarised || in.Build.TeamID != in.Grant.TeamID || !sameRolloutBundle(in.Build.BundleID, in.BundleID) {
		return RolloutTitleDecision{Owner: RolloutTitlePatcher, Refusal: "unverified-title-publisher"}
	}
	return RolloutTitleDecision{Owner: RolloutTitlePatcher, PatcherAllowed: true}
}

func sameRolloutBundle(actual, canonical string) bool {
	return rolloutBundleID(actual) && strings.EqualFold(actual, canonical)
}

func rolloutBundleID(s string) bool {
	if s == "" || strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") || strings.Contains(s, "..") {
		return false
	}
	for _, c := range s {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '.' {
			return false
		}
	}
	return true
}
