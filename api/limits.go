// Package adminapi owns the generated-at-runtime Owner API bounds source.
package adminapi

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"math"

	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

//go:embed admin-api-limits.v1.json
var limitsV1Source []byte

type Limits struct {
	CompliancePageItems              uint64
	PageItems                        uint64
	CursorUTF8Bytes                  uint64
	ResponseBytes                    uint64
	CustodianLabelUTF8Bytes          uint64
	HomebrewClearanceReasonUTF8Bytes uint64
	NoteBodyUTF8Bytes                uint64
	DeviceDetailImportRows           uint64
	DeviceGroupNameUTF8Bytes         uint64
	DeviceGroupDescriptionUTF8Bytes  uint64
	EndpointRetirementMaximumDevices uint64
	// The owner-set inactivity threshold for retiring idle MDM enrolments is
	// valid only inside [Minimum, Maximum] days; zero means the feature is off.
	InactiveEnrolmentRetirementMinimumDays  uint64
	InactiveEnrolmentRetirementMaximumDays  uint64
	OperationScheduleMaximumLeadSeconds     uint64
	OperationScheduleMaximumWindowSeconds   uint64
	MDMSecretRevealFreshnessSeconds         uint64
	MDMSecretRevealAssertionLifetimeSeconds uint64
	// OIDCStepUpAuthTimeLeewaySeconds is the clock-skew allowance on an
	// identity provider's auth_time during step-up: auth_time may be this much
	// earlier than the step-up attempt began, or later than the server's now.
	OIDCStepUpAuthTimeLeewaySeconds uint64
	// SoftwareUpdateLatestMaximumDelayDays bounds an enforce-latest delay: 0 through this value.
	SoftwareUpdateLatestMaximumDelayDays uint64
	// DeclarationDisplayNameUTF8Bytes is the inclusive upper bound of an
	// operator-chosen declaration display name; the lower bound is one byte.
	DeclarationDisplayNameUTF8Bytes uint64
	// DeclarationProtectedValueItems bounds the protected header entries of one
	// declaration save; the other two bound one header name and one value.
	DeclarationProtectedValueItems      uint64
	DeclarationProtectedHeaderUTF8Bytes uint64
	DeclarationProtectedValueUTF8Bytes  uint64
	// DeclarationAssetBytes bounds a hosted asset file a device parses whole: a
	// credential document, or a com.apple.asset.data file of a JSON, property
	// list, XML or text media type. It is also the largest file the JSON save
	// carries. DeclarationArchiveAssetBytes bounds any other com.apple.asset.data
	// file, such as a service or background-task archive, which the binary
	// upload route carries.
	DeclarationAssetBytes        uint64
	DeclarationArchiveAssetBytes uint64
	// MDMBaselineBindingRequestBytes caps the body of one write-only baseline
	// tenant binding save.
	MDMBaselineBindingRequestBytes uint64
	// ProfileRefusalParameterCharacters is the inclusive upper bound, in
	// characters, of the key path a typed profile refusal (supervision, platform,
	// OS removal or unknown key) may echo as `parameter`. The path comes from the
	// uploaded profile; a longer one is omitted, never truncated.
	ProfileRefusalParameterCharacters uint64
	// FileVaultRotationIntervalMinimumMonths and ...MaximumMonths bound the
	// scheduled recovery key rotation interval an Owner sets on a FileVault
	// document, in whole months; no interval is off (BMC-0385).
	FileVaultRotationIntervalMinimumMonths uint64
	FileVaultRotationIntervalMaximumMonths uint64
	// SessionIdleTimeout... and SessionAbsoluteLifetime... bound, in whole
	// seconds, the console session idle timeout and absolute lifetime an Owner
	// sets in Settings (#1567). The shipped defaults are the protocol's browser
	// authentication lifetimes, which must lie inside them.
	SessionIdleTimeoutMinimumSeconds      uint64
	SessionIdleTimeoutMaximumSeconds      uint64
	SessionAbsoluteLifetimeMinimumSeconds uint64
	SessionAbsoluteLifetimeMaximumSeconds uint64
	// SystemShutdownDrainSecondsMaximum is the inclusive upper bound, in
	// seconds, of how long a stopping node keeps answering requests after it
	// fails readiness, so a load balancer can stop routing to it (#4362).
	SystemShutdownDrainSecondsMaximum uint64
}

type limitsDocument struct {
	CompliancePageItems                     uint64 `json:"compliancePageItems"`
	FormatVersion                           uint64 `json:"formatVersion"`
	PageItems                               uint64 `json:"pageItems"`
	CursorUTF8Bytes                         uint64 `json:"cursorUtf8Bytes"`
	ResponseBytes                           uint64 `json:"responseBytes"`
	CustodianLabelUTF8Bytes                 uint64 `json:"custodianLabelUtf8Bytes"`
	HomebrewClearanceReasonUTF8Bytes        uint64 `json:"homebrewClearanceReasonUtf8Bytes"`
	NoteBodyUTF8Bytes                       uint64 `json:"noteBodyUtf8Bytes"`
	DeviceDetailImportRows                  uint64 `json:"deviceDetailImportRows"`
	DeviceGroupNameUTF8Bytes                uint64 `json:"deviceGroupNameUtf8Bytes"`
	DeviceGroupDescriptionUTF8Bytes         uint64 `json:"deviceGroupDescriptionUtf8Bytes"`
	EndpointRetirementMaximumDevices        uint64 `json:"endpointRetirementMaximumDevices"`
	InactiveEnrolmentRetirementMinimumDays  uint64 `json:"inactiveEnrolmentRetirementMinimumDays"`
	InactiveEnrolmentRetirementMaximumDays  uint64 `json:"inactiveEnrolmentRetirementMaximumDays"`
	OperationScheduleMaximumLeadSeconds     uint64 `json:"operationScheduleMaximumLeadSeconds"`
	OperationScheduleMaximumWindowSeconds   uint64 `json:"operationScheduleMaximumWindowSeconds"`
	MDMSecretRevealFreshnessSeconds         uint64 `json:"mdmSecretRevealFreshnessSeconds"`
	MDMSecretRevealAssertionLifetimeSeconds uint64 `json:"mdmSecretRevealAssertionLifetimeSeconds"`
	OIDCStepUpAuthTimeLeewaySeconds         uint64 `json:"oidcStepUpAuthTimeLeewaySeconds"`
	SoftwareUpdateLatestMaximumDelayDays    uint64 `json:"softwareUpdateLatestMaximumDelayDays"`
	DeclarationDisplayNameUTF8Bytes         uint64 `json:"declarationDisplayNameUtf8Bytes"`
	DeclarationProtectedValueItems          uint64 `json:"declarationProtectedValueItems"`
	DeclarationProtectedHeaderUTF8Bytes     uint64 `json:"declarationProtectedHeaderUtf8Bytes"`
	DeclarationProtectedValueUTF8Bytes      uint64 `json:"declarationProtectedValueUtf8Bytes"`
	DeclarationAssetBytes                   uint64 `json:"declarationAssetBytes"`
	DeclarationArchiveAssetBytes            uint64 `json:"declarationArchiveAssetBytes"`
	MDMBaselineBindingRequestBytes          uint64 `json:"mdmBaselineBindingRequestBytes"`
	ProfileRefusalParameterCharacters       uint64 `json:"profileRefusalParameterCharacters"`
	FileVaultRotationIntervalMinimumMonths  uint64 `json:"fileVaultRotationIntervalMinimumMonths"`
	FileVaultRotationIntervalMaximumMonths  uint64 `json:"fileVaultRotationIntervalMaximumMonths"`
	SessionIdleTimeoutMinimumSeconds        uint64 `json:"sessionIdleTimeoutMinimumSeconds"`
	SessionIdleTimeoutMaximumSeconds        uint64 `json:"sessionIdleTimeoutMaximumSeconds"`
	SessionAbsoluteLifetimeMinimumSeconds   uint64 `json:"sessionAbsoluteLifetimeMinimumSeconds"`
	SessionAbsoluteLifetimeMaximumSeconds   uint64 `json:"sessionAbsoluteLifetimeMaximumSeconds"`
	SystemShutdownDrainSecondsMaximum       uint64 `json:"systemShutdownDrainSecondsMaximum"`
}

func LimitsV1() (Limits, error) { return parseLimits(limitsV1Source) }

func parseLimits(source []byte) (Limits, error) {
	decoder := json.NewDecoder(bytes.NewReader(source))
	decoder.DisallowUnknownFields()
	var document limitsDocument
	if err := decoder.Decode(&document); err != nil {
		return Limits{}, errors.New("admin API limits are invalid")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return Limits{}, errors.New("admin API limits are invalid")
	}
	if document.FormatVersion != 1 || document.PageItems == 0 ||
		document.CompliancePageItems < document.PageItems || document.CompliancePageItems >= uint64(math.MaxInt32) || document.CursorUTF8Bytes == 0 || document.ResponseBytes == 0 ||
		document.CustodianLabelUTF8Bytes == 0 || document.NoteBodyUTF8Bytes == 0 || document.HomebrewClearanceReasonUTF8Bytes == 0 || document.DeviceDetailImportRows == 0 || document.DeviceDetailImportRows >= uint64(math.MaxInt32) || document.DeviceGroupNameUTF8Bytes == 0 || document.DeviceGroupDescriptionUTF8Bytes == 0 ||
		document.EndpointRetirementMaximumDevices == 0 ||
		document.DeclarationDisplayNameUTF8Bytes == 0 || document.DeclarationDisplayNameUTF8Bytes >= uint64(math.MaxInt32) ||
		document.DeclarationProtectedValueItems == 0 || document.DeclarationProtectedValueItems >= uint64(math.MaxInt32) ||
		document.DeclarationProtectedHeaderUTF8Bytes == 0 || document.DeclarationProtectedHeaderUTF8Bytes >= uint64(math.MaxInt32) ||
		document.DeclarationProtectedValueUTF8Bytes == 0 || document.DeclarationProtectedValueUTF8Bytes >= uint64(math.MaxInt32) ||
		document.DeclarationAssetBytes == 0 || document.DeclarationArchiveAssetBytes < document.DeclarationAssetBytes || document.DeclarationArchiveAssetBytes >= uint64(math.MaxInt32) ||
		document.InactiveEnrolmentRetirementMinimumDays == 0 || document.InactiveEnrolmentRetirementMaximumDays < document.InactiveEnrolmentRetirementMinimumDays ||
		document.InactiveEnrolmentRetirementMaximumDays > math.MaxInt32 ||
		document.OperationScheduleMaximumLeadSeconds == 0 || document.OperationScheduleMaximumWindowSeconds == 0 ||
		document.MDMSecretRevealFreshnessSeconds == 0 || document.MDMSecretRevealAssertionLifetimeSeconds == 0 ||
		document.OIDCStepUpAuthTimeLeewaySeconds == 0 || document.OIDCStepUpAuthTimeLeewaySeconds > uint64(browserauth.BrowserAuthFreshAuthenticationLifetimeSeconds) ||
		document.SoftwareUpdateLatestMaximumDelayDays == 0 || document.SoftwareUpdateLatestMaximumDelayDays >= uint64(math.MaxInt32) ||
		document.MDMBaselineBindingRequestBytes == 0 || document.MDMBaselineBindingRequestBytes >= uint64(math.MaxInt32) ||
		document.ProfileRefusalParameterCharacters == 0 || document.ProfileRefusalParameterCharacters >= uint64(math.MaxInt32) ||
		document.FileVaultRotationIntervalMinimumMonths == 0 || document.FileVaultRotationIntervalMaximumMonths < document.FileVaultRotationIntervalMinimumMonths ||
		document.FileVaultRotationIntervalMaximumMonths > 24 ||
		document.PageItems >= uint64(math.MaxInt64) || document.CursorUTF8Bytes >= uint64(math.MaxInt64) || document.ResponseBytes >= uint64(math.MaxInt64) ||
		document.CustodianLabelUTF8Bytes >= uint64(math.MaxInt64) || document.NoteBodyUTF8Bytes >= uint64(math.MaxInt64) || document.HomebrewClearanceReasonUTF8Bytes >= uint64(math.MaxInt64) ||
		document.DeviceGroupNameUTF8Bytes >= uint64(math.MaxInt64) || document.DeviceGroupDescriptionUTF8Bytes >= uint64(math.MaxInt64) ||
		document.EndpointRetirementMaximumDevices >= uint64(math.MaxInt64) ||
		document.OperationScheduleMaximumLeadSeconds >= uint64(math.MaxInt64) || document.OperationScheduleMaximumWindowSeconds >= uint64(math.MaxInt64) ||
		document.MDMSecretRevealFreshnessSeconds > uint64(browserauth.BrowserAuthFreshAuthenticationLifetimeSeconds) ||
		document.MDMSecretRevealAssertionLifetimeSeconds > uint64(browserauth.BrowserAuthWebauthnChallengeLifetimeSeconds) ||
		document.SystemShutdownDrainSecondsMaximum == 0 || document.SystemShutdownDrainSecondsMaximum >= uint64(math.MaxInt32) ||
		!validSessionLifetimeBounds(document) {
		return Limits{}, errors.New("admin API limits are invalid")
	}
	return Limits{
		CompliancePageItems: document.CompliancePageItems, PageItems: document.PageItems, CursorUTF8Bytes: document.CursorUTF8Bytes, ResponseBytes: document.ResponseBytes,
		CustodianLabelUTF8Bytes: document.CustodianLabelUTF8Bytes, HomebrewClearanceReasonUTF8Bytes: document.HomebrewClearanceReasonUTF8Bytes,
		NoteBodyUTF8Bytes: document.NoteBodyUTF8Bytes, DeviceDetailImportRows: document.DeviceDetailImportRows,
		DeviceGroupNameUTF8Bytes: document.DeviceGroupNameUTF8Bytes, DeviceGroupDescriptionUTF8Bytes: document.DeviceGroupDescriptionUTF8Bytes,
		EndpointRetirementMaximumDevices:        document.EndpointRetirementMaximumDevices,
		InactiveEnrolmentRetirementMinimumDays:  document.InactiveEnrolmentRetirementMinimumDays,
		InactiveEnrolmentRetirementMaximumDays:  document.InactiveEnrolmentRetirementMaximumDays,
		OperationScheduleMaximumLeadSeconds:     document.OperationScheduleMaximumLeadSeconds,
		OperationScheduleMaximumWindowSeconds:   document.OperationScheduleMaximumWindowSeconds,
		MDMSecretRevealFreshnessSeconds:         document.MDMSecretRevealFreshnessSeconds,
		MDMSecretRevealAssertionLifetimeSeconds: document.MDMSecretRevealAssertionLifetimeSeconds,
		OIDCStepUpAuthTimeLeewaySeconds:         document.OIDCStepUpAuthTimeLeewaySeconds,
		SoftwareUpdateLatestMaximumDelayDays:    document.SoftwareUpdateLatestMaximumDelayDays,
		DeclarationDisplayNameUTF8Bytes:         document.DeclarationDisplayNameUTF8Bytes,
		DeclarationProtectedValueItems:          document.DeclarationProtectedValueItems,
		DeclarationProtectedHeaderUTF8Bytes:     document.DeclarationProtectedHeaderUTF8Bytes,
		DeclarationProtectedValueUTF8Bytes:      document.DeclarationProtectedValueUTF8Bytes,
		DeclarationAssetBytes:                   document.DeclarationAssetBytes,
		DeclarationArchiveAssetBytes:            document.DeclarationArchiveAssetBytes,
		MDMBaselineBindingRequestBytes:          document.MDMBaselineBindingRequestBytes,
		ProfileRefusalParameterCharacters:       document.ProfileRefusalParameterCharacters,
		FileVaultRotationIntervalMinimumMonths:  document.FileVaultRotationIntervalMinimumMonths,
		FileVaultRotationIntervalMaximumMonths:  document.FileVaultRotationIntervalMaximumMonths,
		SessionIdleTimeoutMinimumSeconds:        document.SessionIdleTimeoutMinimumSeconds,
		SessionIdleTimeoutMaximumSeconds:        document.SessionIdleTimeoutMaximumSeconds,
		SessionAbsoluteLifetimeMinimumSeconds:   document.SessionAbsoluteLifetimeMinimumSeconds,
		SessionAbsoluteLifetimeMaximumSeconds:   document.SessionAbsoluteLifetimeMaximumSeconds,
		SystemShutdownDrainSecondsMaximum:       document.SystemShutdownDrainSecondsMaximum,
	}, nil
}

// validSessionLifetimeBounds holds the console session bounds to the protocol's
// browser authority: each range contains the shipped default, the shortest idle
// timeout is no shorter than a fresh passkey proof lasts, the longest is no
// longer than the longest absolute lifetime, and every value fits a whole
// number of seconds the settings registry can hold.
func validSessionLifetimeBounds(document limitsDocument) bool {
	idleDefault := uint64(browserauth.BrowserAuthGeneralSessionIdleLifetimeSeconds)
	absoluteDefault := uint64(browserauth.BrowserAuthGeneralSessionAbsoluteLifetimeSeconds)
	return document.SessionIdleTimeoutMinimumSeconds >= uint64(browserauth.BrowserAuthFreshAuthenticationLifetimeSeconds) &&
		document.SessionIdleTimeoutMinimumSeconds <= idleDefault && idleDefault <= document.SessionIdleTimeoutMaximumSeconds &&
		document.SessionAbsoluteLifetimeMinimumSeconds > 0 &&
		document.SessionAbsoluteLifetimeMinimumSeconds <= absoluteDefault && absoluteDefault <= document.SessionAbsoluteLifetimeMaximumSeconds &&
		document.SessionIdleTimeoutMaximumSeconds <= document.SessionAbsoluteLifetimeMaximumSeconds &&
		document.SessionAbsoluteLifetimeMaximumSeconds <= math.MaxInt32
}
