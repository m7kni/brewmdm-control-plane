package adeprofile

import (
	"context"
	"errors"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
)

// setupItems words every Setup Assistant pane the definition service may
// accept. It decides nothing: which panes a platform and release offer is the
// service's own validation (offered), so the two cannot disagree.
var setupItems = []SetupItem{
	{"Accessibility", "Accessibility", "Accessibility options for the Mac."},
	{"AccessibilityAppearance", "Accessibility appearance", "Display and text options that make the device easier to read."},
	{"ActionButton", "Action button", "What the Action button does."},
	{"Android", "Move from Android", "The offer to move data from an Android device."},
	{"Appearance", "Appearance", "The choice of a light or dark appearance."},
	{"AppleID", "Apple Account", "Sign-in with an Apple Account."},
	{"AppStore", "App Store", "The App Store introduction."},
	{"Biometric", "Touch ID and Face ID", "Fingerprint or face enrolment."},
	{"CameraButton", "Camera Control", "How the Camera Control works."},
	{"DeviceFeaturesTour", "Device features tour", "The tour of what is new on the device."},
	{"DeviceToDeviceMigration", "Device to device migration", "The offer to copy data from another device nearby."},
	{"Diagnostics", "Analytics", "Sharing analytics with Apple and app developers."},
	{"EnableLockdownMode", "Lockdown Mode", "The offer to turn on Lockdown Mode."},
	{"FileVault", "FileVault", "The offer to turn on FileVault disk encryption."},
	{"iCloudDiagnostics", "iCloud analytics", "Sharing iCloud analytics with Apple."},
	{"iCloudStorage", "iCloud Desktop and Documents", "Keeping Desktop and Documents in iCloud."},
	{"iMessageAndFaceTime", "iMessage and FaceTime", "How people can reach the person with iMessage and FaceTime."},
	{"Intelligence", "Apple Intelligence", "The Apple Intelligence introduction."},
	{"Keyboard", "Keyboard", "The choice of keyboards."},
	{"LiquidGlass", "Liquid Glass", "The introduction to the Liquid Glass appearance."},
	{"Location", "Location Services", "Turning on Location Services."},
	{"MessagingActivationUsingPhoneNumber", "Messaging with a phone number", "Using the phone number for iMessage and FaceTime."},
	{"Multitasking", "Multitasking", "The multitasking introduction."},
	{"Passcode", "Passcode", "Choosing a passcode. A passcode policy still applies later."},
	{"Payment", "Apple Pay", "Setting up Apple Pay."},
	{"Privacy", "Privacy", "Apple's data and privacy notice."},
	{"Restore", "Restore", "Restoring from a backup or another device."},
	{"RestoreCompleted", "Restore completed", "The notice that a restore finished."},
	{"Safety", "Safety", "Emergency and safety features."},
	{"SafetyAndHandling", "Safety and handling", "Safety and handling information for the device."},
	{"ScreenTime", "Screen Time", "Setting up Screen Time."},
	{"SIMSetup", "Cellular setup", "Adding a cellular plan."},
	{"Siri", "Siri", "Setting up Siri."},
	{"SoftwareUpdate", "Software update", "The choice about automatic software updates."},
	{"SpokenLanguage", "Dictation language", "The choice of spoken languages."},
	{"TapToSetup", "Tap to Set Up", "The offer to use a nearby device to set up this Mac."},
	{"TermsOfAddress", "Terms of address", "How the system addresses the person."},
	{"TOS", "Terms and conditions", "Apple's terms and conditions."},
	{"UpdateCompleted", "Update completed", "The notice that an update finished."},
	{"WatchMigration", "Apple Watch migration", "Moving an Apple Watch to this device."},
	{"Welcome", "Get started", "The closing welcome pane."},
}

// errAccepted ends a validation probe at the provider boundary: the definition
// passed the service's own checks and nothing was sent or stored.
var errAccepted = errors.New("ADE profile definition accepted")

type probeAPI struct{ ade.API }

func (probeAPI) DefineProfile(context.Context, ade.ProfileDefinition) (string, error) {
	return "", errAccepted
}

// probeStore satisfies the service constructor. The probe never reaches it.
type probeStore struct{ adesync.Store }

// newValidator is the real definition service behind a provider that accepts
// nothing. Its binding names no account.
func newValidator(origin string) (*adesync.Service, error) {
	return adesync.New(probeAPI{}, probeStore{}, adesync.Binding{ServerID: "validation", CredentialVersion: "validation"}, origin)
}

// validate runs the definition service's own checks on one definition.
func validate(ctx context.Context, validator *adesync.Service, target adesync.Target, profile ade.ProfileDefinition) error {
	_, err := validator.Define(ctx, target, profile)
	switch {
	case errors.Is(err, errAccepted):
		return nil
	case errors.Is(err, adesync.ErrNonRemovableUnsupervised):
		return ErrNonRemovableUnsupervised
	default:
		return ErrInvalid
	}
}

// offered lists the panes the definition service accepts for target, or
// ErrInvalid when it accepts no profile for target at all.
func offered(ctx context.Context, validator *adesync.Service, target adesync.Target) ([]SetupItem, error) {
	probe := ade.ProfileDefinition{ProfileName: "Options", IsSupervised: true, IsMDMRemovable: true}
	if validate(ctx, validator, target, probe) != nil {
		return nil, ErrInvalid
	}
	out := make([]SetupItem, 0, len(setupItems))
	for _, item := range setupItems {
		probe.SkipSetupItems = []string{item.Key}
		if validate(ctx, validator, target, probe) == nil {
			out = append(out, item)
		}
	}
	return out, nil
}
