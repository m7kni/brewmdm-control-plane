// Package devicemessage stores and serves display-only notices and receipts.
// It cannot start operations or change policy.
package devicemessage

import (
	"errors"
	"time"

	wire "github.com/m7kni/brewmdm-protocol/go/companionnotices"
)

var (
	ErrInvalid     = errors.New("device message input is invalid")
	ErrForbidden   = errors.New("device message authority is unavailable")
	ErrNotFound    = errors.New("device message resource is unavailable")
	ErrQuota       = errors.New("device message receipt quota is spent")
	ErrRetry       = errors.New("device message device authority must retry")
	ErrUnavailable = errors.New("device message service is unavailable")
)

// DeviceMessage is one message as one local user of a device reads it.
type DeviceMessage struct {
	ID           string    `json:"id"`
	Title        string    `json:"title"`
	Body         string    `json:"body"`
	DeadlineText *string   `json:"deadlineText"`
	SentAt       time.Time `json:"sentAt"`
	ExpiresAt    time.Time `json:"expiresAt"`
	Displayed    bool      `json:"displayed"`
	Acknowledged bool      `json:"acknowledged"`
}

// What is known of the device's enforced OS updates.
const (
	OSUpdatesKnown = string(wire.CompanionNoticesOSUpdateStateV1Known)
	// OSUpdatesUnknown: an enforcement could not be read, so the list may be short.
	OSUpdatesUnknown = string(wire.CompanionNoticesOSUpdateStateV1Unknown)
	// OSUpdatesNotEnrolled: the device has no one verified MDM enrolment.
	OSUpdatesNotEnrolled = string(wire.CompanionNoticesOSUpdateStateV1NotEnrolled)
)

// OSUpdate is one enforced update the device does not report as installed.
// DeadlineLocal is the device's own wall clock, with no offset.
type OSUpdate struct {
	TargetOSVersion    string  `json:"targetOsVersion"`
	TargetBuildVersion *string `json:"targetBuildVersion"`
	DeadlineLocal      string  `json:"deadlineLocal"`
}

// The states of a pending Homebrew operation.
const (
	OperationScheduled = "scheduled"
	OperationQueued    = "queued"
	OperationRunning   = "running"
)

// Operation is one Homebrew operation the device has yet to finish. NotBefore is
// set only for a scheduled one, whose window closes at ExpiresAt.
type Operation struct {
	ID              string     `json:"id"`
	Action          string     `json:"action"`
	PackageKind     string     `json:"packageKind"`
	PackageIdentity string     `json:"packageIdentity"`
	State           string     `json:"state"`
	NotBefore       *time.Time `json:"notBefore"`
	ExpiresAt       time.Time  `json:"expiresAt"`
}

// PendingChanges is what is about to change on the device.
type PendingChanges struct {
	OSUpdateState       string      `json:"osUpdateState"`
	OSUpdates           []OSUpdate  `json:"osUpdates"`
	Operations          []Operation `json:"operations"`
	OperationsTruncated bool        `json:"operationsTruncated"`
}

// Notices is everything the companion shows for one local user.
type Notices struct {
	Messages          []DeviceMessage `json:"messages"`
	MessagesTruncated bool            `json:"messagesTruncated"`
	PendingChanges    PendingChanges  `json:"pendingChanges"`
}

// The events a device reports.
const (
	EventDisplayed    = string(wire.CompanionNoticesReceiptEventV1Displayed)
	EventAcknowledged = string(wire.CompanionNoticesReceiptEventV1Acknowledged)
)

// ReceiptInput is one reported event of one local user.
type ReceiptInput struct {
	MessageID string
	Event     string
	LocalUID  int64
}

// Receipt is what is now recorded for that local user. The first report of each
// event stands.
type Receipt struct {
	MessageID      string     `json:"messageId"`
	DisplayedAt    time.Time  `json:"displayedAt"`
	AcknowledgedAt *time.Time `json:"acknowledgedAt"`
}

// DeviceMessageReceipt is one local user's recorded display and acknowledgement
// for a message sent to a device.
type DeviceMessageReceipt struct {
	LocalUID       int64      `json:"localUid"`
	DisplayedAt    time.Time  `json:"displayedAt"`
	AcknowledgedAt *time.Time `json:"acknowledgedAt"`
}

// DeviceMessageRecord is one message sent to a device, with its delivery time
// and each local user's recorded display and acknowledgement receipts.
type DeviceMessageRecord struct {
	ID              string                 `json:"id"`
	Title           string                 `json:"title"`
	Body            string                 `json:"body"`
	DeadlineText    *string                `json:"deadlineText"`
	SentAt          time.Time              `json:"sentAt"`
	ExpiresAt       time.Time              `json:"expiresAt"`
	WithdrawnAt     *time.Time             `json:"withdrawnAt"`
	DeliveredAt     *time.Time             `json:"deliveredAt"`
	Recipients      int64                  `json:"recipients"`
	ExcludedMembers int64                  `json:"excludedMembers"`
	Receipts        []DeviceMessageReceipt `json:"receipts"`
	// ReadAt is when an iPhone or iPad's management app reported it read.
	ReadAt *time.Time `json:"readAt,omitempty"`
}
