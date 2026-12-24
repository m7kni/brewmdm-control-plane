// Package ade implements the offline-testable Apple ADE transport boundary.
// It does not supply credential import, service orchestration or enrollment authority.
package ade

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"time"
)

type CredentialCoordinates struct {
	Reference string
	Version   string
}

func (CredentialCoordinates) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[ADE coordinates redacted]")
}

// TokenSource.Load returns a detached, caller-owned token on every successful
// load. Its mutable buffers must not alias a source cache or another caller's
// token: the caller may Clear it without affecting future or concurrent loads.
// The caller is responsible for clearing each returned token after use.
type TokenSource interface {
	Load(context.Context, CredentialCoordinates) (*ServerToken, error)
}
type API interface {
	FetchDevices(context.Context, string) (DevicePage, error)
	SyncDevices(context.Context, string) (DevicePage, error)
	DefineProfile(context.Context, ProfileDefinition) (string, error)
	FetchProfile(context.Context, string) (ProfileDefinition, error)
	AssignProfile(context.Context, string, []string) (AssignmentResponse, error)
}
type ClientConfig struct {
	// BeforeExchange rechecks operation authority immediately before every HTTP
	// dispatch. It runs under the client lock and must not reenter this client.
	BeforeExchange func(context.Context) error
	Transport      http.RoundTripper
	UserAgent      string
	Now            func() time.Time
	Random         io.Reader
	Timeout        time.Duration
}
type OperationType string
type ProfileStatus string
type AssignmentState string
type Device struct {
	SerialNumber         string         `json:"serial_number"`
	DeviceFamily         *string        `json:"device_family,omitempty"`
	Model                *string        `json:"model,omitempty"`
	OS                   *string        `json:"os,omitempty"`
	DeviceAssignedDate   *time.Time     `json:"device_assigned_date,omitempty"`
	OpType               *OperationType `json:"op_type,omitempty"`
	OpDate               *time.Time     `json:"op_date,omitempty"`
	ProfileUUID          *string        `json:"profile_uuid,omitempty"`
	ProfileStatus        *ProfileStatus `json:"profile_status,omitempty"`
	ProfileAssignTime    *time.Time     `json:"profile_assign_time,omitempty"`
	ProfilePushTime      *time.Time     `json:"profile_push_time,omitempty"`
	MDMMigrationDeadline *time.Time     `json:"mdm_migration_deadline,omitempty"`
}
type DevicePage struct {
	devices      []Device
	cursor       string
	fetchedUntil time.Time
	moreToFollow bool
}

func (DevicePage) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, "[ADE page redacted]") }
func (p DevicePage) DeviceCount() int         { return len(p.devices) }
func (p DevicePage) Cursor() string           { return p.cursor }

type ProfileDefinition struct {
	ConfigurationWebURL       string   `json:"configuration_web_url,omitempty"`
	ProfileName               string   `json:"profile_name"`
	URL                       string   `json:"url"`
	IsMandatory               bool     `json:"is_mandatory"`
	IsSupervised              bool     `json:"is_supervised"`
	IsMDMRemovable            bool     `json:"is_mdm_removable"`
	AwaitDeviceConfigured     bool     `json:"await_device_configured"`
	SkipSetupItems            []string `json:"skip_setup_items"`
	AutoAdvanceSetup          *bool    `json:"auto_advance_setup,omitempty"`
	Language                  *string  `json:"language,omitempty"`
	Region                    *string  `json:"region,omitempty"`
	Department                *string  `json:"department,omitempty"`
	SupportPhoneNumber        *string  `json:"support_phone_number,omitempty"`
	SupportEmailAddress       *string  `json:"support_email_address,omitempty"`
	DoNotUseProfileFromBackup *bool    `json:"do_not_use_profile_from_backup,omitempty"`
	IsReturnToService         *bool    `json:"is_return_to_service,omitempty"`
	IsMultiUser               *bool    `json:"is_multi_user,omitempty"`
}
type AssignmentResponse struct {
	ProfileUUID       string            `json:"profile_uuid"`
	Devices           map[string]string `json:"devices"`
	RetryAfterSeconds *int64            `json:"retry_after_seconds,omitempty"`
}
