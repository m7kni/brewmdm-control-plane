package deviceread_test

import (
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

func mac(version string) mdmschema.Target {
	return mdmschema.Target{OS: "macOS", OSVersion: version, Platform: "macos", ModelFamily: "Mac", Channel: "device", Scope: "system", Enrollment: "supervised", SupervisionKnown: true, Supervised: true}
}

func mobile(version string) mdmschema.Target {
	return mdmschema.Target{OS: "iOS", OSVersion: version, Platform: "ios", ModelFamily: "iPhone", Channel: "device", Scope: "system", Enrollment: "supervised", SupervisionKnown: true, Supervised: true}
}

func unsupervised(target mdmschema.Target) mdmschema.Target {
	target.Enrollment, target.Supervised = "device", false
	return target
}

func supervisionUnknown(target mdmschema.Target) mdmschema.Target {
	target.Enrollment, target.Supervised, target.SupervisionKnown = "device", false, false
	return target
}

func userEnrolled(target mdmschema.Target) mdmschema.Target {
	target.Enrollment, target.Supervised, target.SupervisionKnown = "user", false, true
	return target
}

func userChannel(target mdmschema.Target) mdmschema.Target {
	target.Channel, target.Scope = "user", "user"
	return target
}

func on(platform, family, os, version string) mdmschema.Target {
	target := mobile(version)
	target.Platform, target.ModelFamily, target.OS = platform, family, os
	return target
}

func reasonOf(reason *string) string {
	if reason == nil {
		return ""
	}
	return *reason
}

func applies(support string) bool { return support == deviceread.LockSupported }

// Source: Apple schema, mdm/commands/passcode.recovery.set.yaml: macOS 11.5,
// device channel only, supervision not required, forbidden for User
// Enrollment, "only available on a Mac with Apple silicon". Issue #913 names
// the answer for a Mac that has not reported its hardware.
// Unconfirmed: the reason words here and below, and the answers for an inactive
// enrolment and for a platform the device has not reported.
func TestContractRecoveryLockSupport(t *testing.T) {
	t.Parallel()
	silicon, intel := true, false
	for name, tc := range map[string]struct {
		target   mdmschema.Target
		inactive bool
		silicon  *bool
		support  string // empty: any verdict that does not say it applies
		reason   string
	}{
		"first release":          {target: mac("11.5"), silicon: &silicon, support: deviceread.LockSupported},
		"later release":          {target: mac("27.0"), silicon: &silicon, support: deviceread.LockSupported},
		"release before":         {target: mac("11.4"), silicon: &silicon, reason: deviceread.LockReasonOSVersion},
		"not supervised":         {target: unsupervised(mac("27.0")), silicon: &silicon, support: deviceread.LockSupported},
		"supervision unknown":    {target: supervisionUnknown(mac("27.0")), silicon: &silicon, support: deviceread.LockSupported},
		"Intel Mac":              {target: mac("27.0"), silicon: &intel, reason: deviceread.LockReasonIntelMac},
		"hardware not reported":  {target: mac("27.0"), support: deviceread.LockUnknown, reason: deviceread.LockReasonHardwareUnknown},
		"User Enrollment":        {target: userEnrolled(mac("27.0")), silicon: &silicon, reason: deviceread.LockReasonUserEnrolment},
		"user channel":           {target: userChannel(mac("27.0")), silicon: &silicon, reason: deviceread.LockReasonChannel},
		"iPhone":                 {target: mobile("27.0"), support: deviceread.LockNotApplicable, reason: deviceread.LockReasonNotAMac},
		"Apple TV":               {target: on("tvos", "Apple TV", "tvOS", "27.0"), support: deviceread.LockNotApplicable, reason: deviceread.LockReasonNotAMac},
		"platform not reported":  {target: mdmschema.Target{Channel: "device", Scope: "system", Enrollment: "device"}, support: deviceread.LockUnknown, reason: deviceread.LockReasonPlatformUnknown},
		"no enrolment to act on": {target: mac("27.0"), silicon: &silicon, inactive: true, reason: deviceread.LockReasonNoActiveEnrolment},
	} {
		got := deviceread.ProjectLockState(deviceread.LockEvidence{Active: !tc.inactive, Target: tc.target, AppleSilicon: tc.silicon}).RecoveryLock
		if tc.support != "" && got.Support != tc.support || tc.support == "" && applies(got.Support) || reasonOf(got.Reason) != tc.reason {
			t.Errorf("%s: %s (%s), want %s (%s)", name, got.Support, reasonOf(got.Reason), tc.support, tc.reason)
		}
	}
}

// Source: Apple schema, mdm/commands/device.activationlock.bypasscode.yaml:
// supervised devices on iOS 7.1 and macOS 10.15 (device channel), forbidden for
// Shared iPad and User Enrollment, and not available on tvOS or watchOS.
func TestContractBypassCodeSupport(t *testing.T) {
	t.Parallel()
	silicon := true
	shared := mobile("27.0")
	shared.ModelFamily, shared.SharedIPad = "iPad", true
	for name, tc := range map[string]struct {
		target  mdmschema.Target
		support string
		reason  string
	}{
		"iPhone, first release":      {mobile("7.1"), deviceread.LockSupported, ""},
		"iPhone, release before":     {mobile("7.0"), "", deviceread.LockReasonOSVersion},
		"iPhone not supervised":      {unsupervised(mobile("27.0")), "", deviceread.LockReasonSupervisionRequired},
		"iPhone supervision unknown": {supervisionUnknown(mobile("27.0")), deviceread.LockUnknown, deviceread.LockReasonSupervisionUnknown},
		"iPhone User Enrollment":     {userEnrolled(mobile("27.0")), "", deviceread.LockReasonUserEnrolment},
		"Mac, first release":         {mac("10.15"), deviceread.LockSupported, ""},
		"Mac, release before":        {mac("10.14"), "", deviceread.LockReasonOSVersion},
		"Mac not supervised":         {unsupervised(mac("27.0")), "", deviceread.LockReasonSupervisionRequired},
		"Mac user channel":           {userChannel(mac("27.0")), "", deviceread.LockReasonChannel},
	} {
		got := deviceread.ProjectLockState(deviceread.LockEvidence{Active: true, Target: tc.target, AppleSilicon: &silicon}).ActivationLock.BypassEscrow
		if tc.support != "" && got.Support != tc.support || tc.support == "" && applies(got.Support) || reasonOf(got.Reason) != tc.reason {
			t.Errorf("%s: %s (%s), want %s (%s)", name, got.Support, reasonOf(got.Reason), tc.support, tc.reason)
		}
	}
	// Issue #344 has Shared iPad as not applicable. Apple allows the command on
	// visionOS 2.0, which this product does not manage yet (issue #1722).
	if got := deviceread.ProjectLockState(deviceread.LockEvidence{Active: true, Target: shared}).ActivationLock.BypassEscrow; got.Support != deviceread.LockNotApplicable || got.Reason == nil {
		t.Errorf("Shared iPad bypass code = %s (%s), want not applicable with a reason", got.Support, reasonOf(got.Reason))
	}
	for _, target := range []mdmschema.Target{on("visionos", "Apple Vision", "visionOS", "27.0"), on("tvos", "Apple TV", "tvOS", "27.0"), on("watchos", "Apple Watch", "watchOS", "27.0")} {
		if got := deviceread.ProjectLockState(deviceread.LockEvidence{Active: true, Target: target}).ActivationLock.BypassEscrow; applies(got.Support) || got.Reason == nil {
			t.Errorf("%s bypass code = %s, want a refusal with a reason", target.OS, got.Support)
		}
	}
}

// Source: Apple Platform Deployment, "Activation Lock"
// (https://support.apple.com/guide/deployment/depf4ab94ef1/web): a Mac needs
// "Apple silicon or the Apple T2 Security Chip", and the lock on an iPhone does
// not need supervision. Issue #344 has Shared iPad as not applicable.
func TestContractActivationLockSupport(t *testing.T) {
	t.Parallel()
	silicon, intel := true, false
	state := func(target mdmschema.Target, hardware *bool) deviceread.ActivationLockReport {
		return deviceread.ProjectLockState(deviceread.LockEvidence{Active: true, Target: target, AppleSilicon: hardware}).ActivationLock
	}
	for name, got := range map[string]deviceread.ActivationLockReport{
		"Apple silicon Mac":     state(mac("27.0"), &silicon),
		"iPhone":                state(mobile("27.0"), nil),
		"iPhone not supervised": state(unsupervised(mobile("27.0")), nil),
	} {
		if !applies(got.Support) || got.Reason != nil {
			t.Errorf("%s: %s (%s), want supported", name, got.Support, reasonOf(got.Reason))
		}
	}
	// An Intel Mac has the lock only with a T2 chip, which no stored fact shows.
	for name, hardware := range map[string]*bool{"Intel Mac": &intel, "Mac hardware not reported": nil} {
		if got := state(mac("27.0"), hardware); got.Support != deviceread.LockUnknown || got.Reason == nil {
			t.Errorf("%s: %s (%s), want unknown with a reason", name, got.Support, reasonOf(got.Reason))
		}
	}
	// The command suits a supervised Intel Mac, but with no known T2 chip the
	// server cannot say that the Mac has a lock to bypass.
	if got := state(mac("27.0"), &intel).BypassEscrow; got.Support != deviceread.LockUnknown || got.Reason == nil {
		t.Errorf("Intel Mac bypass code: %s (%s), want unknown with a reason", got.Support, reasonOf(got.Reason))
	}
	shared := mobile("27.0")
	shared.ModelFamily, shared.SharedIPad = "iPad", true
	if got := state(shared, nil); got.Support != deviceread.LockNotApplicable || got.Reason == nil {
		t.Errorf("Shared iPad: %s (%s), want not applicable with a reason", got.Support, reasonOf(got.Reason))
	}
}

// Source: issue #344, AC1 ("rather than equating the locks") and its record
// that "device-reported state [is] always surfaced"; issue #921, AC1: an
// absent report is not reported, never off.
func TestContractLockReportsAreIndependent(t *testing.T) {
	t.Parallel()
	yes, no := true, false
	recoveryAt, activationAt := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	for _, active := range []bool{true, false} {
		got := deviceread.ProjectLockState(deviceread.LockEvidence{Active: active, Target: mac("11.0"), AppleSilicon: &no, RecoveryLockEnabled: &yes, RecoveryLockObservedAt: &recoveryAt, ActivationLockEnabled: &no, ActivationLockObservedAt: &activationAt})
		wantValue(t, "Recovery Lock on an unsupported Mac", got.RecoveryLock.Enabled, true)
		wantValue(t, "Recovery Lock time", got.RecoveryLock.ObservedAt, recoveryAt)
		wantValue(t, "Activation Lock", got.ActivationLock.Enabled, false)
		wantValue(t, "Activation Lock time", got.ActivationLock.ObservedAt, activationAt)
	}
	got := deviceread.ProjectLockState(deviceread.LockEvidence{Active: true, Target: mac("27.0"), AppleSilicon: &yes, RecoveryLockEnabled: &yes, RecoveryLockObservedAt: &recoveryAt})
	wantNull(t, "Activation Lock never reported", got.ActivationLock.Enabled)
	wantNull(t, "Activation Lock time never reported", got.ActivationLock.ObservedAt)
	wantValue(t, "evidence platform", got.Evidence.Platform, "macos")
	wantValue(t, "evidence hardware", got.Evidence.AppleSilicon, true)
	wantValue(t, "evidence supervision", got.Evidence.Supervised, true)
	wantNull(t, "supervision never reported", deviceread.ProjectLockState(deviceread.LockEvidence{Active: true, Target: supervisionUnknown(mac("27.0"))}).Evidence.Supervised)
}

// Source: Apple schema, declarative/status/mdm.app.yaml, the state range list.
func TestContractAppStates(t *testing.T) {
	t.Parallel()
	want := []string{
		"queued", "needs-redemption", "redeeming", "prompting", "prompting-for-login", "validating-purchase",
		"prompting-for-update", "prompting-for-update-login", "prompting-for-management", "validating-update",
		"updating", "installing", "managed", "managed-but-uninstalled", "unknown", "user-installed-app",
		"user-rejected", "update-rejected", "management-rejected", "failed",
	}
	if got := deviceread.EnrolmentAppStates(); !slices.Equal(slices.Sorted(slices.Values(got)), slices.Sorted(slices.Values(want))) {
		t.Errorf("app states = %v, want %v", got, want)
	}
}

// Source: docs/mdm-device-information-key-audit.md, the "Collect" rows.
// Unconfirmed: that IsAppleSilicon and AutoSetupAdminAccounts, which it also
// collects, are kept out of the public list.
func TestContractInformationKinds(t *testing.T) {
	t.Parallel()
	want := []string{
		"Model", "ModelName", "OSVersion", "BuildVersion", "ProductName", "IsSupervised", "DeviceName", "DeviceCapacity", "AvailableDeviceCapacity",
		"IsMDMLostModeEnabled", "IsActivationLockEnabled", "IsMultiUser", "IsNetworkTethered", "DataRoamingEnabled", "PersonalHotspotEnabled",
		"ServiceSubscriptions", "WiFiMAC", "BluetoothMAC", "EthernetMAC", "HostName", "LocalHostName", "BatteryLevel",
		"IsCloudBackupEnabled", "LastCloudBackupDate", "TimeZone",
	}
	if got := slices.Sorted(maps.Keys(deviceread.InventoryInformationKinds())); !slices.Equal(got, slices.Sorted(slices.Values(want))) {
		t.Errorf("public inventory keys = %v, want %v", got, want)
	}
}
