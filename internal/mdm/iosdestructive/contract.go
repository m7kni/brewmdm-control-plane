// Package iosdestructive is the server-side iPhone and iPad half of the
// BMC-0118.01 Lock and Erase contract, plus ClearPasscode: closed request
// shapes, target eligibility, issued-right checks, generated-schema-validated
// command construction and secret-free audit options.
//
// It enqueues nothing and exposes no route itself: internal/mdm/destructive
// queues these commands under the device.destructive capability with typed
// confirmation and audit, not the structural Owner role, so that Admins and
// custom roles can be given it. It materialises
// ClearPasscode at delivery. The designs are
// docs/design/ios-lock-erase-clearpasscode.md and
// docs/design/destructive-mdm-commands.md.
package iosdestructive

import (
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/micromdm/plist"
)

const (
	CommandDeviceLock    = "DeviceLock"
	CommandEraseDevice   = "EraseDevice"
	CommandClearPasscode = "ClearPasscode"
)

// MaximumFieldLength bounds each operator-entered Lock string, matching the
// Lost Mode and remote-operation bound.
const MaximumFieldLength = 255

// MaximumUnlockTokenLength bounds the escrowed UnlockToken copied into a
// ClearPasscode body. Apple documents no length; the bound only refuses a
// corrupt or hostile escrow row before it is serialised.
const MaximumUnlockTokenLength = 4096

// ReturnToServiceEnabled records the ordinary erase builder's closed material
// gate; it is not a runtime switch. BuildEraseDevice refuses every non-nil
// ReturnToService request before reading material. An authorised ADE handoff
// instead uses MaterialiseADEReturn at signed delivery.
const ReturnToServiceEnabled = false

// Audit option values.
const (
	ReturnToServiceNotRequested = "not-requested"
	UnlockTokenFromEscrow       = "escrow"
)

// AppleDocumentedKeys is the complete key set of each command dictionary in
// Apple's Device Management documentation (fetched 2026-10-25; quoted in the
// design). The builders may emit only a subset of these, and every emitted key
// must also pass the pinned generated schema for the target.
var AppleDocumentedKeys = map[string][]string{
	CommandDeviceLock:    {"Message", "PhoneNumber", "PIN", "RequestRequiresNetworkTether"},
	CommandEraseDevice:   {"DisallowProximitySetup", "ObliterationBehavior", "PIN", "PreserveDataPlan", "RequestRequiresNetworkTether", "ReturnToService"},
	CommandClearPasscode: {"RequestRequiresNetworkTether", "UnlockToken"},
}

// Code is a stable, secret-free refusal reason.
type Code string

const (
	CodeInvalidRequest         Code = "invalid_request"
	CodeInvalidTarget          Code = "invalid_target"
	CodeUnsupportedPlatform    Code = "unsupported_platform"
	CodeUserChannel            Code = "user_channel_unsupported"
	CodeUserEnrollment         Code = "unsupported_enrolment"
	CodeSharedIPad             Code = "shared_ipad_unsupported"
	CodeCommandUnavailable     Code = "command_unavailable"
	CodeOptionUnavailable      Code = "option_unavailable"
	CodeAccessRightMissing     Code = "access_right_missing"
	CodeReturnToServiceGated   Code = "return_to_service_gated"
	CodeUnlockTokenUnavailable Code = "unlock_token_unavailable"
	CodeEnrolmentInactive      Code = "enrolment_inactive"
)

// Refusal is the only error the contract returns for a policy decision. Its
// text is the code alone, so no request value or secret can reach a log or an
// error body through it.
type Refusal struct{ Code Code }

func (r *Refusal) Error() string { return "iOS destructive command refused: " + string(r.Code) }

// Is matches another *Refusal with the same code.
func (r *Refusal) Is(target error) bool {
	other, ok := target.(*Refusal)
	return ok && other.Code == r.Code
}

func refuse(code Code) error { return &Refusal{Code: code} }

// LockRequest is the closed iOS Lock body. PIN is macOS-only and has no field.
type LockRequest struct {
	Message     string
	PhoneNumber string
}

// EraseRequest is the closed iOS Erase body. PIN and ObliterationBehavior are
// macOS-only and have no field.
type EraseRequest struct {
	PreserveDataPlan       bool
	DisallowProximitySetup bool
	// ReturnToService is never accepted by BuildEraseDevice. An ADE return
	// uses the separately bound materialiser, not the ordinary erase path.
	ReturnToService *ReturnToServiceMaterial
}

// ReturnToServiceMaterial holds EraseDevice.ReturnToService secrets. It never
// formats, logs or JSON-encodes its values.
type ReturnToServiceMaterial struct {
	WiFiProfileData       []byte
	MDMProfileData        []byte
	BootstrapToken        []byte
	ShouldRetryEnrollment bool
}

const redacted = "[redacted iOS destructive material]"

func (ReturnToServiceMaterial) String() string               { return redacted }
func (ReturnToServiceMaterial) GoString() string             { return redacted }
func (ReturnToServiceMaterial) Format(f fmt.State, _ rune)   { _, _ = f.Write([]byte(redacted)) }
func (ReturnToServiceMaterial) LogValue() slog.Value         { return slog.StringValue(redacted) }
func (ReturnToServiceMaterial) MarshalJSON() ([]byte, error) { return nil, errSecretEncoding }
func (ReturnToServiceMaterial) MarshalText() ([]byte, error) { return nil, errSecretEncoding }

var errSecretEncoding = errors.New("iOS destructive secret material cannot be encoded")

// AuditOptions is the complete secret-free option record for audit and
// receipts: server-selected public enums and booleans only. It never carries
// Lock text, an unlock token or any Return to Service material.
type AuditOptions struct {
	Command                string `json:"command"`
	MessageIncluded        bool   `json:"messageIncluded,omitempty"`
	PhoneNumberIncluded    bool   `json:"phoneNumberIncluded,omitempty"`
	PreserveDataPlan       bool   `json:"preserveDataPlan,omitempty"`
	DisallowProximitySetup bool   `json:"disallowProximitySetup,omitempty"`
	ReturnToService        string `json:"returnToService,omitempty"`
	UnlockTokenSource      string `json:"unlockTokenSource,omitempty"`
}

// Eligible is the platform, channel and enrolment gate for one command. The
// explicit checks give stable codes before the generated schema is consulted;
// the schema still decides version and remaining support axes.
func Eligible(command string, target schema.Target) error {
	switch command {
	case CommandDeviceLock, CommandEraseDevice, CommandClearPasscode:
	default:
		return refuse(CodeInvalidRequest)
	}
	// Persisted targets always carry the discriminator; a legacy or partial
	// tuple fails closed rather than being treated as an iPhone.
	if target.OS != "iOS" || target.Platform != "ios" || (target.ModelFamily != "iPhone" && target.ModelFamily != "iPad") {
		return refuse(CodeUnsupportedPlatform)
	}
	if err := schema.ValidateTarget(target); err != nil {
		return refuse(CodeInvalidTarget)
	}
	if target.Channel != "device" || target.Scope != "system" {
		return refuse(CodeUserChannel)
	}
	if target.Enrollment == "user" && command != CommandDeviceLock {
		return refuse(CodeUserEnrollment)
	}
	if target.SharedIPad && command == CommandClearPasscode {
		return refuse(CodeSharedIPad)
	}
	if err := schema.Validate(schema.FamilyCommand, command, target); err != nil {
		if errors.Is(err, schema.ErrUserEnrollmentForbidden) {
			return refuse(CodeUserEnrollment)
		}
		return refuse(CodeCommandUnavailable)
	}
	return nil
}

// RequireIssuedAccessRight checks the rights mask issued with the active
// enrolment, never a later configuration: AllowPasscodeRemovalAndLock for Lock
// and ClearPasscode, AllowDeviceErase for Erase.
func RequireIssuedAccessRight(command string, target schema.Target, issued int64) error {
	if err := Eligible(command, target); err != nil {
		return err
	}
	right, err := schema.RequiredAccessRight(command, target)
	if err != nil || right == "" {
		// Each of the three commands names a right; an empty answer would mean
		// the pinned schema changed and must fail closed.
		return refuse(CodeAccessRightMissing)
	}
	if err = schema.CheckAccessRight(issued, right); err != nil {
		return refuse(CodeAccessRightMissing)
	}
	return nil
}

func validField(value string) bool {
	return utf8.ValidString(value) && utf8.RuneCountInString(value) <= MaximumFieldLength &&
		strings.TrimSpace(value) == value && !strings.ContainsFunc(value, unicode.IsControl)
}

func validKey(command, key string, target schema.Target) error {
	if err := schema.ValidateKey(schema.FamilyCommand, command, key, target); err != nil {
		if errors.Is(err, schema.ErrUserEnrollmentForbidden) {
			return refuse(CodeUserEnrollment)
		}
		return refuse(CodeOptionUnavailable)
	}
	return nil
}

func marshalCommand(commandUUID uuid.UUID, fields map[string]any) ([]byte, error) {
	raw, err := plist.Marshal(map[string]any{"CommandUUID": commandUUID.String(), "Command": fields})
	if err != nil {
		// The encoder error may quote a value; never return it.
		clear(raw)
		return nil, refuse(CodeInvalidRequest)
	}
	return raw, nil
}

// BuildDeviceLock returns the iOS DeviceLock body. It holds operator-entered
// public Lock Screen text only, so it may be persisted as an ordinary queued
// payload; the text is command data and never audit data.
func BuildDeviceLock(target schema.Target, commandUUID uuid.UUID, r LockRequest) ([]byte, AuditOptions, error) {
	if commandUUID == uuid.Nil || !validField(r.Message) || !validField(r.PhoneNumber) {
		return nil, AuditOptions{}, refuse(CodeInvalidRequest)
	}
	if err := Eligible(CommandDeviceLock, target); err != nil {
		return nil, AuditOptions{}, err
	}
	// Apple: neither value applies to a Shared iPad. Refuse rather than send
	// text the device will not show.
	if target.SharedIPad && (r.Message != "" || r.PhoneNumber != "") {
		return nil, AuditOptions{}, refuse(CodeOptionUnavailable)
	}
	fields := map[string]any{"RequestType": CommandDeviceLock}
	audit := AuditOptions{Command: CommandDeviceLock}
	for _, option := range []struct {
		key, value string
		included   *bool
	}{{"Message", r.Message, &audit.MessageIncluded}, {"PhoneNumber", r.PhoneNumber, &audit.PhoneNumberIncluded}} {
		if option.value == "" {
			continue
		}
		if err := validKey(CommandDeviceLock, option.key, target); err != nil {
			return nil, AuditOptions{}, err
		}
		fields[option.key] = option.value
		*option.included = true
	}
	raw, err := marshalCommand(commandUUID, fields)
	if err != nil {
		return nil, AuditOptions{}, err
	}
	return raw, audit, nil
}

// BuildEraseDevice returns the iOS EraseDevice body. A boolean option is
// emitted only when true; omission is Apple's documented false default. No
// PIN, ObliterationBehavior or ReturnToService key can be produced.
func BuildEraseDevice(target schema.Target, commandUUID uuid.UUID, r EraseRequest) ([]byte, AuditOptions, error) {
	if commandUUID == uuid.Nil {
		return nil, AuditOptions{}, refuse(CodeInvalidRequest)
	}
	if err := Eligible(CommandEraseDevice, target); err != nil {
		return nil, AuditOptions{}, err
	}
	if r.ReturnToService != nil {
		// The gate is checked before any material is read, and the refusal
		// carries nothing from it. See ReturnToServiceEnabled.
		return nil, AuditOptions{}, refuse(CodeReturnToServiceGated)
	}
	fields := map[string]any{"RequestType": CommandEraseDevice}
	audit := AuditOptions{Command: CommandEraseDevice, ReturnToService: ReturnToServiceNotRequested}
	if r.PreserveDataPlan {
		if err := validKey(CommandEraseDevice, "PreserveDataPlan", target); err != nil {
			return nil, AuditOptions{}, err
		}
		fields["PreserveDataPlan"] = true
		audit.PreserveDataPlan = true
	}
	if r.DisallowProximitySetup {
		if err := validKey(CommandEraseDevice, "DisallowProximitySetup", target); err != nil {
			return nil, AuditOptions{}, err
		}
		// Apple: "Prior to iOS 14, don't use this option with any other option."
		if r.PreserveDataPlan && versionBefore(target.OSVersion, 14) {
			return nil, AuditOptions{}, refuse(CodeOptionUnavailable)
		}
		fields["DisallowProximitySetup"] = true
		audit.DisallowProximitySetup = true
	}
	raw, err := marshalCommand(commandUUID, fields)
	if err != nil {
		return nil, AuditOptions{}, err
	}
	return raw, audit, nil
}

// versionBefore reports whether a validated dotted version's major component
// is below major. ValidateTarget has already proven the version numeric.
func versionBefore(version string, major uint64) bool {
	head, _, _ := strings.Cut(version, ".")
	value, err := strconv.ParseUint(head, 10, 32)
	return err != nil || value < major
}

// Materialised is a secret-bearing command body built in memory at delivery
// time. Only Bytes exposes it; every formatting, logging and encoding path is
// redacted or refused. Destroy zeroes the retained copy.
type Materialised struct{ body *[]byte }

// Bytes returns the plaintext body for the authenticated MDM response only, or
// nil after Destroy. The caller must clear its copy after writing it.
func (m Materialised) Bytes() []byte {
	if m.body == nil || *m.body == nil {
		return nil
	}
	return append([]byte(nil), (*m.body)...)
}

// Destroy zeroes and releases the retained body.
func (m Materialised) Destroy() {
	if m.body != nil {
		clear(*m.body)
		*m.body = nil
	}
}

func (Materialised) String() string               { return redacted }
func (Materialised) GoString() string             { return redacted }
func (Materialised) Format(f fmt.State, _ rune)   { _, _ = f.Write([]byte(redacted)) }
func (Materialised) LogValue() slog.Value         { return slog.StringValue(redacted) }
func (Materialised) MarshalJSON() ([]byte, error) { return nil, errSecretEncoding }
func (Materialised) MarshalText() ([]byte, error) { return nil, errSecretEncoding }

// MaterialiseClearPasscode builds the ClearPasscode body from the escrowed
// UnlockToken (the value the device sent in TokenUpdate). The body is a
// secret: it must be built at delivery time and never stored in
// mdm_commands.raw_payload, a read model or a log. The caller's token is not
// retained or modified.
func MaterialiseClearPasscode(target schema.Target, commandUUID uuid.UUID, unlockToken []byte) (Materialised, AuditOptions, error) {
	if commandUUID == uuid.Nil {
		return Materialised{}, AuditOptions{}, refuse(CodeInvalidRequest)
	}
	if err := Eligible(CommandClearPasscode, target); err != nil {
		return Materialised{}, AuditOptions{}, err
	}
	if len(unlockToken) == 0 || len(unlockToken) > MaximumUnlockTokenLength {
		return Materialised{}, AuditOptions{}, refuse(CodeUnlockTokenUnavailable)
	}
	if err := validKey(CommandClearPasscode, "UnlockToken", target); err != nil {
		return Materialised{}, AuditOptions{}, err
	}
	token := append([]byte(nil), unlockToken...)
	raw, err := marshalCommand(commandUUID, map[string]any{"RequestType": CommandClearPasscode, "UnlockToken": token})
	clear(token)
	if err != nil {
		return Materialised{}, AuditOptions{}, err
	}
	return Materialised{body: &raw}, AuditOptions{Command: CommandClearPasscode, UnlockTokenSource: UnlockTokenFromEscrow}, nil
}
