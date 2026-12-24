// Package destructive queues the MDM Lock, Erase and ClearPasscode commands for
// one enrolled Mac, iPhone or iPad under the device.destructive capability
// (not the structural Owner role, so that Admins and custom roles can be
// given it): typed confirmation, idempotency and a closed
// audit record, with no per-action passkey step-up. The iOS command shapes and
// eligibility are internal/mdm/iosdestructive's; this file adds the macOS half
// of the BMC-0118.01 contract (docs/design/ios-lock-erase-clearpasscode.md and
// docs/design/destructive-mdm-commands.md).
package destructive

import (
	"errors"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/iosdestructive"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/micromdm/plist"
)

const (
	CommandDeviceLock    = iosdestructive.CommandDeviceLock
	CommandEraseDevice   = iosdestructive.CommandEraseDevice
	CommandClearPasscode = iosdestructive.CommandClearPasscode
)

// Commands is the closed destructive command set.
var Commands = []string{CommandDeviceLock, CommandEraseDevice, CommandClearPasscode}

// MaximumFieldLength bounds operator-entered Lock Screen text.
const MaximumFieldLength = iosdestructive.MaximumFieldLength

// PINLength is Apple's six-character Find My PIN for a Mac Lock.
const PINLength = 6

// MacOSFloor is the product floor for Mac Lock and Erase (BMC-0118.01). macOS
// 27 runs only on Apple silicon, where Erase needs no PIN.
const MacOSFloor = 27

// MacObliterationBehavior is the only Erase fallback BrewMDM ever sends to a
// Mac: never obliterate when Erase All Content and Settings cannot run.
const MacObliterationBehavior = "DoNotObliterate"

var (
	ErrInvalid      = errors.New("invalid destructive command request")
	ErrConfirmation = errors.New("destructive command confirmation does not match")
	ErrForbidden    = errors.New("destructive command requires fresh device.destructive authority")
	ErrConflict     = errors.New("destructive command conflicts with current state")
	ErrIneligible   = errors.New("destructive command target is ineligible")
	ErrUnavailable  = errors.New("destructive command dependency is unavailable")
)

// Request is the closed request body. PIN is the operator-chosen Mac Lock PIN;
// it is command data only and is never stored in clear, audited, logged,
// fingerprinted or returned.
type Request struct {
	Command                string
	Confirmation           string
	ConfirmationSerial     string
	Message                string
	PhoneNumber            string
	PIN                    string
	PreserveDataPlan       bool
	DisallowProximitySetup bool
	ReturnToService        *ReturnToServiceIntent
}

const (
	ReturnToServiceADE     = "ade"
	ReturnToServiceProfile = "profile"
)

// ReturnToServiceIntent references a stored profile. It cannot carry Wi-Fi,
// MDM profile or bootstrap material. A confirmed intent is not approval to
// erase until delivery and re-enrolment can be bound to the same handoff.
type ReturnToServiceIntent struct {
	Mode          string
	WiFiProfileID uuid.UUID
}

// String and GoString never render the PIN, Lock text or confirmation serial.
func (r Request) String() string   { return "destructive.Request{" + r.Command + "}" }
func (r Request) GoString() string { return r.String() }

// ConfirmationPhrase binds the command to one exact enrolment: the verb and
// the full canonical enrolment UUID. It is compared byte for byte.
func ConfirmationPhrase(command string, enrolment uuid.UUID) string {
	switch command {
	case CommandDeviceLock:
		return "LOCK " + enrolment.String()
	case CommandEraseDevice:
		return "ERASE " + enrolment.String()
	case CommandClearPasscode:
		return "CLEAR PASSCODE " + enrolment.String()
	default:
		return ""
	}
}

// ReturnToServiceConfirmationPhrase cannot be reused to authorise an
// ordinary erase, even on the same enrolment.
func ReturnToServiceConfirmationPhrase(enrolment uuid.UUID) string {
	return "RETURN TO SERVICE " + enrolment.String()
}

// ValidRequest checks the closed shape before any database read: per-command
// fields, text bounds and the PIN format. Platform rules are applied against
// the canonical target under locks.
func ValidRequest(r Request) bool {
	if r.Confirmation == "" || len(r.Confirmation) > 64 {
		return false
	}
	if intent := r.ReturnToService; intent != nil && (r.Command != CommandEraseDevice ||
		intent.WiFiProfileID == uuid.Nil || (intent.Mode != ReturnToServiceADE && intent.Mode != ReturnToServiceProfile)) {
		return false
	}
	switch r.Command {
	case CommandDeviceLock:
		return validField(r.Message) && validField(r.PhoneNumber) && (r.PIN == "" || validPIN(r.PIN)) && !r.PreserveDataPlan && !r.DisallowProximitySetup
	case CommandEraseDevice:
		return r.Message == "" && r.PhoneNumber == "" && r.PIN == ""
	case CommandClearPasscode:
		return r.Message == "" && r.PhoneNumber == "" && r.PIN == "" && !r.PreserveDataPlan && !r.DisallowProximitySetup
	default:
		return false
	}
}

// validConfirmationSerial permits only a visible, unspaced serial as shown in
// a single-line confirmation input. It is never normalised.
func validConfirmationSerial(value string) bool {
	return value != "" && len(value) <= MaximumFieldLength &&
		!strings.ContainsFunc(value, func(c rune) bool { return c < '!' || c > '~' })
}

func validField(value string) bool {
	return value == "" || utf8.ValidString(value) && utf8.RuneCountInString(value) <= MaximumFieldLength &&
		strings.TrimSpace(value) == value && !strings.ContainsFunc(value, unicode.IsControl)
}

func validPIN(pin string) bool {
	if len(pin) != PINLength {
		return false
	}
	for i := 0; i < len(pin); i++ {
		if pin[i] < '0' || pin[i] > '9' {
			return false
		}
	}
	return true
}

// MacTarget adds the device facts the Mac half needs to the canonical target.
type MacTarget struct {
	Target       schema.Target
	AppleSilicon *bool
}

// MacEligible is the Mac gate: macOS device channel and system scope, not
// User Enrollment, a known numeric version at or above the macOS 27 floor, and
// Apple silicon. Apple silicon is required because Erase relies on Erase All
// Content and Settings with no PIN and the Lock phone number is Apple-silicon
// only; an unknown fact fails closed.
func MacEligible(command string, t MacTarget) error {
	switch command {
	case CommandDeviceLock, CommandEraseDevice:
	case CommandClearPasscode:
		return refuse(iosdestructive.CodeUnsupportedPlatform)
	default:
		return refuse(iosdestructive.CodeInvalidRequest)
	}
	target := t.Target
	if target.OS != "macOS" || target.Platform != "macos" || target.ModelFamily != "Mac" {
		return refuse(iosdestructive.CodeUnsupportedPlatform)
	}
	if schema.ValidateTarget(target) != nil {
		return refuse(iosdestructive.CodeInvalidTarget)
	}
	if target.Channel != "device" || target.Scope != "system" {
		return refuse(iosdestructive.CodeUserChannel)
	}
	if target.Enrollment == "user" {
		return refuse(iosdestructive.CodeUserEnrollment)
	}
	head, _, _ := strings.Cut(target.OSVersion, ".")
	major, err := strconv.ParseUint(head, 10, 32)
	if err != nil || major < MacOSFloor || t.AppleSilicon == nil || !*t.AppleSilicon {
		return refuse(iosdestructive.CodeUnsupportedPlatform)
	}
	if err = schema.Validate(schema.FamilyCommand, command, target); err != nil {
		if errors.Is(err, schema.ErrUserEnrollmentForbidden) {
			return refuse(iosdestructive.CodeUserEnrollment)
		}
		return refuse(iosdestructive.CodeCommandUnavailable)
	}
	return nil
}

// RequireMacIssuedAccessRight checks the rights issued with the active
// enrolment: AllowPasscodeRemovalAndLock for Lock, AllowDeviceErase for Erase.
func RequireMacIssuedAccessRight(command string, t MacTarget, issued int64) error {
	if err := MacEligible(command, t); err != nil {
		return err
	}
	right, err := schema.RequiredAccessRight(command, t.Target)
	if err != nil || right == "" || schema.CheckAccessRight(issued, right) != nil {
		return refuse(iosdestructive.CodeAccessRightMissing)
	}
	return nil
}

// MacBody is a Mac command's two forms: Queued is secret-free and may be stored
// as the queued payload; Delivered is the exact body sent to the device. They
// differ only for Lock, whose Delivered body adds the PIN and must be sealed.
type MacBody struct {
	Queued    []byte
	Delivered []byte
	Options   MacOptions
}

// MacOptions is the secret-free option record of a Mac command.
type MacOptions struct {
	MessageIncluded     bool
	PhoneNumberIncluded bool
	PINIncluded         bool
	Obliteration        string
}

func macKey(command, key string, target schema.Target) error {
	if err := schema.ValidateKey(schema.FamilyCommand, command, key, target); err != nil {
		return refuse(iosdestructive.CodeOptionUnavailable)
	}
	return nil
}

func marshalMac(commandUUID uuid.UUID, fields map[string]any) ([]byte, error) {
	raw, err := plist.Marshal(map[string]any{"CommandUUID": commandUUID.String(), "Command": fields})
	if err != nil {
		clear(raw)
		return nil, refuse(iosdestructive.CodeInvalidRequest)
	}
	return raw, nil
}

// BuildMacDeviceLock returns the Mac DeviceLock bodies. The PIN is required:
// a Mac Lock is recovered with it, and BrewMDM never chooses or reveals one.
func BuildMacDeviceLock(t MacTarget, commandUUID uuid.UUID, r Request) (MacBody, error) {
	if commandUUID == uuid.Nil || r.Command != CommandDeviceLock || !validField(r.Message) || !validField(r.PhoneNumber) || !validPIN(r.PIN) {
		return MacBody{}, refuse(iosdestructive.CodeInvalidRequest)
	}
	if err := MacEligible(CommandDeviceLock, t); err != nil {
		return MacBody{}, err
	}
	fields := map[string]any{"RequestType": CommandDeviceLock}
	var options MacOptions
	for _, option := range []struct {
		key, value string
		included   *bool
	}{{"Message", r.Message, &options.MessageIncluded}, {"PhoneNumber", r.PhoneNumber, &options.PhoneNumberIncluded}} {
		if option.value == "" {
			continue
		}
		if err := macKey(CommandDeviceLock, option.key, t.Target); err != nil {
			return MacBody{}, err
		}
		fields[option.key] = option.value
		*option.included = true
	}
	if err := macKey(CommandDeviceLock, "PIN", t.Target); err != nil {
		return MacBody{}, err
	}
	queued, err := marshalMac(commandUUID, fields)
	if err != nil {
		return MacBody{}, err
	}
	fields["PIN"] = r.PIN
	delivered, err := marshalMac(commandUUID, fields)
	if err != nil {
		clear(queued)
		return MacBody{}, err
	}
	options.PINIncluded = true
	return MacBody{Queued: queued, Delivered: delivered, Options: options}, nil
}

// BuildMacEraseDevice returns the Mac EraseDevice body: always
// ObliterationBehavior=DoNotObliterate, never a PIN, Return to Service or an
// iOS-only option.
func BuildMacEraseDevice(t MacTarget, commandUUID uuid.UUID, r Request) (MacBody, error) {
	if commandUUID == uuid.Nil || r.Command != CommandEraseDevice || r.PIN != "" || r.Message != "" || r.PhoneNumber != "" {
		return MacBody{}, refuse(iosdestructive.CodeInvalidRequest)
	}
	if err := MacEligible(CommandEraseDevice, t); err != nil {
		return MacBody{}, err
	}
	if r.PreserveDataPlan || r.DisallowProximitySetup || r.ReturnToService != nil {
		return MacBody{}, refuse(iosdestructive.CodeOptionUnavailable)
	}
	if err := macKey(CommandEraseDevice, "ObliterationBehavior", t.Target); err != nil {
		return MacBody{}, err
	}
	raw, err := marshalMac(commandUUID, map[string]any{"RequestType": CommandEraseDevice, "ObliterationBehavior": MacObliterationBehavior})
	if err != nil {
		return MacBody{}, err
	}
	return MacBody{Queued: raw, Delivered: append([]byte(nil), raw...), Options: MacOptions{Obliteration: MacObliterationBehavior}}, nil
}

func refuse(code iosdestructive.Code) error { return &iosdestructive.Refusal{Code: code} }
