// Package adeprofile defines Automated Device Enrolment profiles and assigns
// them to devices for an administrator at the console (#1700). It owns the
// request, its durable record and its audit events. Definition, validation,
// binding and assignment stay with the adesync service the host command uses;
// this package never calls the provider itself, holds no credential, and
// confers no enrolment authority.
package adeprofile

import (
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
)

// WriteCapability admits defining and assigning profiles: the authority over
// the organisation's enrolment account. Reading them needs ReadCapability.
const (
	WriteCapability = authz.ManageADECredential
	// ApplyCapability admits a definition that a fleet configuration apply asks
	// for. Such a change publishes a new profile and moves no device or default.
	ApplyCapability = authz.FleetConfigApply
	ReadCapability  = authz.FleetRead
)

// Errors are closed classifications and never carry provider or database text.
var (
	ErrInvalid                  = errors.New("ADE profile request invalid")
	ErrNonRemovableUnsupervised = errors.New("ADE profile that cannot be removed must be supervised")
	ErrForbidden                = errors.New("ADE profile request forbidden")
	ErrNotFound                 = errors.New("ADE profile record not found")
	ErrNoToken                  = errors.New("no ADE server token is stored")
	ErrBusy                     = errors.New("an ADE profile change is already in progress")
	ErrConflict                 = errors.New("ADE profile change identifier already used")
	ErrProfileInUse             = errors.New("ADE profile is assigned or has an unsettled assignment")
	ErrProfileIsDefault         = errors.New("ADE profile is the configured platform default")
	ErrUnknownDevice            = errors.New("a selected device is not in the last ADE sync")
	ErrUnavailable              = errors.New("ADE profiles unavailable")
	// ErrAccountChanged is a connector's answer when the stored token no longer
	// belongs to the account the change was recorded for.
	ErrAccountChanged = errors.New("ADE account changed")
)

// Change kinds, outcomes and per-device results. Every value is closed.
const (
	KindDefine = "define"
	KindAssign = "assign"

	OutcomePending   = "pending"
	OutcomeCompleted = "completed"
	OutcomePartial   = "partial"
	OutcomeRefused   = "refused"
	OutcomeUnknown   = "unknown"

	ResultAssigned      = "assigned"
	ResultThrottled     = "throttled"
	ResultNotAccessible = "not-accessible"
	ResultFailed        = "failed"
	ResultUnanswered    = "unanswered"
	ResultNotSent       = "not-sent"
)

// Closed causes of an outcome other than completed.
const (
	CauseAuthorityLost     = "authority-lost"
	CauseAccountChanged    = "account-changed"
	CauseCredential        = "credential"
	CauseTermsNotSigned    = "terms-not-signed"
	CauseSyncFailed        = "sync-failed"
	CauseInvalid           = "invalid"
	CauseDeviceUnavailable = "device-unavailable"
	CauseRejected          = "rejected"
	CauseNoDeviceAccepted  = "no-device-accepted"
	CauseUpstream          = "upstream"
	CauseInvalidResponse   = "invalid-response"
	CauseCancelled         = "cancelled"
	CauseStorage           = "storage"
	CauseInterrupted       = "interrupted"
)

// Causes is the closed cause vocabulary in a stable order.
func Causes() []string {
	return []string{CauseAuthorityLost, CauseAccountChanged, CauseCredential, CauseTermsNotSigned, CauseSyncFailed, CauseInvalid, CauseDeviceUnavailable, CauseRejected, CauseNoDeviceAccepted, CauseUpstream, CauseInvalidResponse, CauseCancelled, CauseStorage, CauseInterrupted}
}

// Results is the closed per-device result vocabulary in a stable order.
func Results() []string {
	return []string{ResultAssigned, ResultThrottled, ResultNotAccessible, ResultFailed, ResultUnanswered, ResultNotSent}
}

// DefineInput is one profile definition. OmittedContact names the contact
// fields the administrator left to the organisation's support contact.
type DefineInput struct {
	RequireSignIn, PrefillPrimaryAccount, LockPrimaryAccount bool
	ChangeID                                                 uuid.UUID
	Target                                                   adesync.Target
	Profile                                                  ade.ProfileDefinition
	OmittedContact                                           []string
	// BackupDigest and BackupDestination pin a definitions-only restore to
	// the reviewed resource and locally registered account. Ordinary defines
	// leave both unset.
	BackupDigest      string
	BackupDestination string
}

// AssignInput names one recorded profile and the devices to assign it to.
type AssignInput struct {
	ChangeID    uuid.UUID
	ProfileUUID string
	Serials     []string
}

// Page is an as-of read of the local records. Status no-token means no server
// token is stored; it says nothing about what Apple holds.
type Page struct {
	Status                 string           `json:"status"`
	AsOf                   time.Time        `json:"asOf"`
	DevicesPerAssignment   int              `json:"devicesPerAssignment"`
	DefaultEligibleDevices map[string]int64 `json:"defaultEligibleDevices,omitempty"`
	Profiles               []Profile        `json:"profiles"`
	NextCursor             *string          `json:"nextCursor"`
	Unmatched              []Unmatched      `json:"unmatched"`
	Changes                []Change         `json:"changes"`
}

// Profile is one recorded definition. ObservedDevices counts the devices whose
// last sync reported this profile assigned or pushed.
type Profile struct {
	RequireSignIn         bool     `json:"requireSignIn,omitempty"`
	PrefillPrimaryAccount bool     `json:"prefillPrimaryAccount,omitempty"`
	LockPrimaryAccount    bool     `json:"lockPrimaryAccount,omitempty"`
	ID                    string   `json:"id"`
	ProfileUUID           string   `json:"profileUuid"`
	Platform              string   `json:"platform"`
	OSMajor               int      `json:"osMajor"`
	OSMinor               int      `json:"osMinor"`
	DefinedHere           bool     `json:"definedHere"`
	IsDefault             bool     `json:"isDefault,omitempty"`
	ProfileName           string   `json:"profileName"`
	IsSupervised          bool     `json:"isSupervised"`
	IsMandatory           bool     `json:"isMandatory"`
	IsMDMRemovable        bool     `json:"isMdmRemovable"`
	AwaitDeviceConfigured bool     `json:"awaitDeviceConfigured"`
	SkipSetupItems        []string `json:"skipSetupItems"`
	Department            *string  `json:"department"`
	SupportEmailAddress   *string  `json:"supportEmailAddress"`
	SupportPhoneNumber    *string  `json:"supportPhoneNumber"`
	ObservedDevices       int      `json:"observedDevices"`
	Retired               bool     `json:"retired,omitempty"`
	AutoAdvanceSetup      *bool    `json:"autoAdvanceSetup,omitempty"`
	Language              *string  `json:"language,omitempty"`
	Region                *string  `json:"region,omitempty"`
	// DefaultOwnership is set once an apply from Git has chosen the default of
	// this profile's platform.
	DefaultOwnership   *codeownership.Metadata `json:"defaultOwnership,omitempty"`
	DefaultOwnershipID *string                 `json:"defaultOwnershipResourceId,omitempty"`
}

// Unmatched is a profile the last sync reported on devices that has no
// recorded definition here, for example one another server defined.
type Unmatched struct {
	ProfileUUID     string `json:"profileUuid"`
	ObservedDevices int    `json:"observedDevices"`
}

// Change is one recorded request. A pending change that has started is being
// carried out; only completed means everything asked for was accepted.
type Change struct {
	ID            string     `json:"id"`
	Kind          string     `json:"kind"`
	ProfileUUID   *string    `json:"profileUuid"`
	ProfileName   *string    `json:"profileName"`
	Outcome       string     `json:"outcome"`
	Started       bool       `json:"started"`
	Automatic     bool       `json:"automatic,omitempty"`
	Cause         *string    `json:"cause"`
	DeviceCount   int        `json:"deviceCount"`
	AssignedCount *int       `json:"assignedCount"`
	Readback      *Readback  `json:"readback"`
	RequestedAt   time.Time  `json:"requestedAt"`
	ResolvedAt    *time.Time `json:"resolvedAt"`
}

// Readback is how many accepted devices a later sync had confirmed when the
// change resolved. It is last-known local evidence.
type Readback struct {
	Current    int `json:"current"`
	NotCurrent int `json:"notCurrent"`
}

// ChangeDetail adds the selected devices of an assignment.
type ChangeDetail struct {
	Change
	Devices []ChangeDevice `json:"devices"`
}

// ChangeDevice is one selected device: what the provider answered for it in
// this change, and what the last sync reports now. UnansweredRequest is true
// while any assignment request that named the device has no recorded answer.
type ChangeDevice struct {
	ID                    string  `json:"id"`
	Serial                string  `json:"serial"`
	Result                *string `json:"result"`
	ObservedProfileUUID   *string `json:"observedProfileUuid"`
	ObservedProfileStatus *string `json:"observedProfileStatus"`
	UnansweredRequest     bool    `json:"unansweredRequest"`
}

// Options are the Setup Assistant panes a profile for one platform and release
// may skip.
type Options struct {
	Platform          string      `json:"platform"`
	OSMajor           int         `json:"osMajor"`
	OSMinor           int         `json:"osMinor"`
	SetupItems        []SetupItem `json:"setupItems"`
	OffersAutoAdvance bool        `json:"offersAutoAdvance,omitempty"`
}

// ReleaseCatalogue lists the known Setup Assistant releases, newest first.
type ReleaseCatalogue struct {
	Platform string    `json:"platform"`
	Releases []Release `json:"releases"`
}

// Release is a public OS release or a point release where pane support changes.
type Release struct {
	OSMajor int `json:"osMajor"`
	OSMinor int `json:"osMinor"`
}

// SetupItem is one Setup Assistant pane and what a person sees when it is kept.
type SetupItem struct {
	Key         string `json:"key"`
	Label       string `json:"label"`
	Description string `json:"description"`
}
