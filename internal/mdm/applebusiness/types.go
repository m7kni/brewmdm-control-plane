// Package applebusiness is the Apple Business API integration (#367): the
// typed client, the file custody resolver, the read-only organisation device
// sync and its enrolment correlation, and the operator activity service. It
// is composed whenever its credential reference, version and server ID are
// configured (#1566).
package applebusiness

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"
)

// InstanceID identifies the trusted instance owning a client.
type InstanceID string

// CredentialPath is an opaque reference interpreted only by the resolver.
type CredentialPath string

// Format redacts the path in diagnostic output.
func (CredentialPath) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, "[credential path]") }

// CredentialResolver authorises the exact instance and path together and
// returns an immutable snapshot of the current credentials. It must support
// concurrent calls and honour context cancellation. Versions must never be
// reused for that binding, including after revocation or expiry changes.
type CredentialResolver interface {
	Resolve(ctx context.Context, instance InstanceID, path CredentialPath) (CredentialMaterial, error)
}

// CredentialMaterial is for the resolver-to-client boundary only. No field is
// safe to log. ExpiresAt is the configured custody expiry, not the OAuth TTL.
type CredentialMaterial struct {
	Version       string    `json:"-"`
	ClientID      string    `json:"-"`
	KeyID         string    `json:"-"`
	PrivateKeyPEM string    `json:"-"`
	ExpiresAt     time.Time `json:"-"`
}

// Format redacts the resolver snapshot in diagnostic output.
func (CredentialMaterial) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "[credential material]")
}

// CredentialStatus contains the only resolver metadata meant for the caller.
type CredentialStatus struct{ ExpiresAt time.Time }

// Errors are safe to classify and log: they never include upstream or resolver text.
var (
	ErrInvalidInput          = errors.New("apple business: invalid input")
	ErrCredentialUnavailable = errors.New("apple business: credential unavailable")
	ErrCredentialInvalid     = errors.New("apple business: credential invalid")
	ErrCredentialExpired     = errors.New("apple business: credential expired")
	ErrCredentialChanged     = errors.New("apple business: credential changed during operation")
	ErrUntrustedReference    = errors.New("apple business: reference is not current for this client")
	ErrUnauthorized          = errors.New("apple business: request unauthorized")
	ErrForbidden             = errors.New("apple business: request forbidden")
	ErrNotFound              = errors.New("apple business: resource not found")
	ErrRateLimited           = errors.New("apple business: rate limited")
	ErrUpstream              = errors.New("apple business: upstream request failed")
	ErrInvalidResponse       = errors.New("apple business: invalid response")
	ErrRejected              = errors.New("apple business: request rejected")
	ErrConflict              = errors.New("apple business: request conflicts with resource state")
	ErrDeadlineOutOfBounds   = errors.New("apple business: migration deadline outside Apple's bounds")
)

// OrgDeviceID is an Apple resource ID, not proof of an enrolment binding.
type OrgDeviceID string

// MDMServerID is an Apple device management service resource ID.
type MDMServerID string

// DeviceRef relates an org device to the client and credential version that
// observed it. It is not durable and must not be reconstructed from a serial.
type DeviceRef struct {
	id      OrgDeviceID
	owner   *Client
	version string
}

// ID returns the Apple resource ID without its client or credential binding.
func (r DeviceRef) ID() OrgDeviceID { return r.id }

// Format redacts the reference and its credential lineage in diagnostics.
func (DeviceRef) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, "[org device reference]") }

// PageCursor is a continuation bound to the client and credential version.
// Its zero value requests the first page.
type PageCursor struct {
	value   string
	owner   *Client
	version string
	// scope is empty for the organisation listing and names the server for a
	// server's device linkage, so one listing's cursor never pages another.
	scope string
}

// HasNext reports whether the cursor can be passed back to the listing that
// returned it.
func (p PageCursor) HasNext() bool { return p.value != "" }

// Format redacts the continuation and its credential lineage in diagnostics.
func (PageCursor) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, "[page cursor]") }

// OrgDevicePage is one bounded page, not a complete organisation sync.
type OrgDevicePage struct {
	Devices []OrgDevice
	Next    PageCursor
}

// OrgDevice is an Apple Business observation, not an enrolment. The listing
// does not request migration fields. Unless Apple provides them explicitly,
// nil capability or deadline and empty status mean unknown.
type OrgDevice struct {
	Ref               DeviceRef
	SerialNumber      string
	ProductFamily     string
	ObservedAt        time.Time
	MigrationCapable  *bool
	MigrationStatus   MigrationStatus
	MigrationDeadline *time.Time
}

// MigrationStatus is the observed state of a device management migration.
type MigrationStatus string

// Migration states documented by Apple; an empty value means not observed.
const (
	MigrationRequested MigrationStatus = "REQUESTED"
	MigrationStarted   MigrationStatus = "STARTED"
	MigrationSuccess   MigrationStatus = "SUCCESS"
	MigrationFailed    MigrationStatus = "FAILED"
)

// ActivationLockObservation is read from Apple's separate status endpoint.
// Nil Locked means Apple did not report a state. ObservedAt is the local
// receipt time, not when the lock state changed.
type ActivationLockObservation struct {
	Device     DeviceRef
	Locked     *bool
	LockType   ActivationLockType
	ObservedAt time.Time
}

// ActivationLockType describes the owner of a lock, if reported.
type ActivationLockType string

// Lock types documented by Apple; an empty value means the type was omitted.
const (
	ActivationLockNone ActivationLockType = "NONE"
	ActivationLockMDM  ActivationLockType = "MDM"
	ActivationLockUser ActivationLockType = "USER"
)
