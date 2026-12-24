// Package aderead projects local ADE observations and signed-claim issuance
// lineage. It never authorizes enrollment, changes lifecycle state or calls Apple.
package aderead

import (
	"encoding/base64"
	"errors"
	"time"
)

var (
	ErrInvalid     = errors.New("invalid ADE read")
	ErrForbidden   = errors.New("ADE read forbidden")
	ErrNotFound    = errors.New("ADE record not found")
	ErrUnavailable = errors.New("ADE read unavailable")
)

// Page is an as-of, non-authorizing snapshot. No token means no registered ADE
// credential in this snapshot; it says nothing about historical enrollments.
type Page struct {
	Status     string    `json:"status"`
	AsOf       time.Time `json:"asOf"`
	Sync       Sync      `json:"sync"`
	Devices    []Device  `json:"devices"`
	NextCursor *string   `json:"nextCursor"`
}
type Detail struct {
	Status string    `json:"status"`
	AsOf   time.Time `json:"asOf"`
	Sync   Sync      `json:"sync"`
	Device *Device   `json:"device"`
}
type Sync struct {
	Status      string     `json:"status"`
	StartedAt   *time.Time `json:"startedAt"`
	CompletedAt *time.Time `json:"completedAt"`
}
type Operation struct {
	Type string    `json:"type"`
	Date time.Time `json:"date"`
}
type Refusal struct {
	Stage     string    `json:"stage"`
	Cause     string    `json:"cause"`
	RefusedAt time.Time `json:"refusedAt"`
}
type SignIn struct {
	State      string     `json:"state"`
	Reason     *string    `json:"reason"`
	StartedAt  time.Time  `json:"startedAt"`
	SignedInAt *time.Time `json:"signedInAt"`
	User       *string    `json:"user"`
}
type Device struct {
	LastRefusal       *Refusal   `json:"lastRefusal,omitempty"`
	SignIn            *SignIn    `json:"signIn,omitempty"`
	ID                string     `json:"id"`
	Serial            string     `json:"serial"`
	Model             *string    `json:"model"`
	ProfileStatus     *string    `json:"profileStatus"`
	ProfileUUID       *string    `json:"profileUuid"`
	ProfileName       *string    `json:"profileName,omitempty"`
	AssignedByDefault bool       `json:"assignedByDefault,omitempty"`
	AssignedDate      *time.Time `json:"assignedDate"`
	MigrationDeadline *time.Time `json:"migrationDeadline"`
	LastSyncOp        *Operation `json:"lastSyncOp"`
	AssignmentState   string     `json:"assignmentState"`
	Enrollment        Enrollment `json:"enrollment"`
}

// Enrollment separates the primary active lineage from a possible same-origin
// pending attempt. No bridge means unknown, never proof no MDM enrollment exists.
type Enrollment struct {
	State   string    `json:"state"`
	Active  *Active   `json:"active"`
	Pending *Pending  `json:"pending"`
	History []History `json:"history"`
}
type Active struct {
	EnrolmentID string    `json:"enrolmentId"`
	ActivatedAt time.Time `json:"activatedAt"`
	Agent       Agent     `json:"agent"`
}
type Agent struct {
	Status   string  `json:"status"`
	DeviceID *string `json:"deviceId"`
}
type Pending struct {
	State      string    `json:"state"`
	ReservedAt time.Time `json:"reservedAt"`
	Deadline   time.Time `json:"deadline"`
}
type History struct {
	State       string    `json:"state"`
	At          time.Time `json:"at"`
	EnrolmentID *string   `json:"enrolmentId"`
}

// Record selectors encode only a public provider serial, never challenge or
// device-channel identifiers. Canonical base64url avoids path delimiter aliases.
func RecordID(serial string) string { return base64.RawURLEncoding.EncodeToString([]byte(serial)) }
func Serial(id string) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(id)
	if err != nil || len(raw) == 0 || RecordID(string(raw)) != id {
		return "", ErrInvalid
	}
	for _, b := range raw {
		if b < '!' || b > '~' {
			return "", ErrInvalid
		}
	}
	return string(raw), nil
}
