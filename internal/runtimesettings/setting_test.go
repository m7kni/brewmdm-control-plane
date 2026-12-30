package runtimesettings

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

type failingSource struct{}

func (failingSource) Lookup(context.Context, string) (json.RawMessage, bool, error) {
	return nil, false, errors.New("store down")
}

func mustPanic(t *testing.T, name string, register func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Fatalf("%s: registration did not panic", name)
		}
	}()
	register()
}

func TestShippedRegistryDefinesEveryRuntimeSettingWithACanonicalDefault(t *testing.T) {
	want := []string{
		"endpointLogStream.perDeviceStorageMiB",
		"endpointLogStream.perInstanceStorageMiB",
		"endpointLogStream.perDeviceRefusedReceipts",
		"endpointLogStream.perInstanceRefusedReceipts",
		"mdm.localAdmin.revealDelaySeconds",
		"mdm.localAdmin.maximumAgeDays",
		"advisory.providersEnabled",
		"mdm.appAutoPatch.rolloutOptIn",
		"homebrew.allowLocalWrites",
		"vulnerabilities.remediationDays.critical",
		"vulnerabilities.remediationDays.high",
		"vulnerabilities.remediationDays.medium",
		"vulnerabilities.remediationDays.low",
		"mdm.ade.automaticRelease",
		"mdm.declarative.automaticEnablement",
		"mdm.ade.syncIntervalSeconds",
		"mdm.ade.fullSyncIntervalDays",
		"mdm.ade.migrationHoldMinutes",
		"mdm.ade.activationLock",
		"mdm.ade.macosMinimumVersion",
		"mdm.ade.platformSso.tenant",
		"mdm.ade.platformSso.profileUrl",
		"mdm.ade.platformSso.manifestUrl",
		"mdm.ade.platformSso.profiles",
		"mdm.appleBusiness.binding",
		"mdm.push.signingEndpoint",
		"mdm.lostMode.locationRetentionSeconds",
		"mdm.fileVault.rotateAfterReveal",
		"mdm.fileVault.rotateAfterRevealDelaySeconds",
		"notifications.endpointStoppedReportingSeconds",
		"packages.approvedPublisherTeams",
		"packages.releaseCheckIntervalSeconds",
		"auditStream.allowPrivateDestinations",
		"sessions.idleTimeoutSeconds",
		"sessions.absoluteLifetimeSeconds",
		"apiTokens.ignoredProxyCookies",
		"mdm.inventory.certificateExpiryThresholdDays",
		"mdm.inventory.certificateListCadenceSeconds",
		"compliance.criticalVulnerabilityGraceDays",
		"compliance.minimumHomebrewVersion",
		"compliance.evidenceMaximumAgeSeconds",
		"compliance.offlineDeadlineSeconds",
		"mdm.inventory.installedApplicationsCadenceSeconds",
		"mdm.inventory.securityInfoCadenceSeconds",
		"mdm.inventory.deviceInformationCadenceSeconds",
		"mdm.inventory.profileListCadenceSeconds",
		"customAttributes.scriptIntervalSeconds",
		"organisation.displayName",
		"organisation.helpDeskName",
		"organisation.supportEmail",
		"organisation.supportPhone",
		"organisation.supportLink",
		"organisation.helpText",
		"organisation.privacyPolicyLink",
		"maintenance.transient.cadenceSeconds",
		"maintenance.transient.batchSize",
		"maintenance.quota.cadenceSeconds",
		"maintenance.quota.batchSize",
		"system.shutdownDrainSeconds",
		"enrolmentPage.enabled",
		"enrolmentPage.scimGroups",
		"mdm.accountDriven.mac",
		"mdm.accountDriven.iphone",
		"mdm.accountDriven.ipad",
		"mdm.enrolment.identityProtocol",
		"mdm.enrolment.identityRenewalDays",
		"mdm.managementApp.bundleId",
		"mdm.managementApp.appStoreId",
		"mdm.homebrewInstaller.pin",
		"notifications.purchasingExpiryAlarmDays",
		"mdm.freshMac.releaseChannel",
		"mdm.freshMac.preparationPackage",
		"mdm.freshMac.agentPackage",
		"mdm.ade.deviceNameTemplate",
		"fleet.git.repository",
		"fleet.git.ref",
		"fleet.git.environment",
		"mdm.ade.defaultTimeZone",
		"mdm.inventory.hideInactiveAfterDays",
	}
	var got []string
	for _, definition := range Shipped.Definitions() {
		got = append(got, definition.Key)
		canonical, err := definition.Canonical(definition.Default())
		if err != nil || string(canonical) != string(definition.Default()) {
			t.Errorf("%s default %s is not canonical: %v", definition.Key, definition.Default(), err)
		}
		if !definition.IsDefault(definition.Default()) {
			t.Errorf("%s default does not compare as default", definition.Key)
		}
		if definition.Scope == "" || definition.Applies == "" {
			t.Errorf("%s does not say what it covers and when a change takes effect", definition.Key)
		}
	}
	if !slices.Equal(got, want) {
		t.Fatalf("shipped settings = %v, want %v", got, want)
	}
	if !AdvisoryProvidersEnabled.Default() || !ADEAutomaticRelease.Default() || !AutomaticDeclarativeEnablement.Default() || !EnrolmentPageEnabled.Default() {
		t.Fatal("finished features must ship on")
	}
	if ADEMacOSMinimumVersion.Default() != "27.0" || LostModeLocationRetentionSeconds.Default() != 604800 || EndpointStoppedReportingSeconds.Default() != 604800 {
		t.Fatal("shipped defaults moved from the retired environment defaults")
	}
	if FileVaultRotateAfterReveal.Default() || FileVaultRotateAfterRevealDelaySeconds.Default() != 3600 {
		t.Fatal("rotation after a FileVault reveal must ship off, with a one-hour delay once an Owner turns it on")
	}
	if ADEFullSyncIntervalDays.Default() != 7 {
		t.Fatal("ADE full sync interval must ship at seven days")
	}
	if CriticalVulnerabilityGraceDays.Default() != 15 {
		t.Fatal("the critical vulnerability grace period must ship at 15 days")
	}
	if MinimumHomebrewVersion.Default() != "" {
		t.Fatal("the minimum Homebrew release must ship unset: no release is the supported one until an Owner names it")
	}
	if MDMIdentityRenewalDays.Default() != 90 || MDMIdentityRenewalWindow(context.Background(), failingSource{}) != 90*24*time.Hour {
		t.Fatal("device identity renewal must ship at 90 days and fall back to it when the store cannot answer")
	}
	if CertificateListCadenceSeconds.Default() != 86400 {
		t.Fatal("the certificate list cadence must ship at one day")
	}
	if InstalledApplicationsCadenceSeconds.Default() != 86400 || SecurityInfoCadenceSeconds.Default() != 86400 {
		t.Fatal("the iPhone and iPad inventory intervals must each ship at one day")
	}
	if AuditStreamAllowPrivateDestinations.Default() {
		t.Fatal("private audit stream collectors must ship off")
	}
	if description := AuditStreamAllowPrivateDestinations.Definition().Description; !strings.Contains(description, "Risk:") || !strings.Contains(description, "always refused") {
		t.Fatalf("the private collector setting must explain its risk: %q", description)
	}
	if AdvisoryProvidersEnabled.Definition().Effect == "" {
		t.Fatal("the advisory switch must state its wider effect")
	}
	if shipped, err := ReadOrganisation(context.Background(), Static{}); err != nil || shipped != (Organisation{}) {
		t.Fatalf("the organisation must ship unset, so an untouched instance keeps BrewMDM's presentation: %+v, %v", shipped, err)
	}
	if len(ApprovedPublisherTeams.Default()) != 0 {
		t.Fatal("the Owner's publisher list ships empty: the built-in titles' publishers are approved without it")
	}
}

func TestHomebrewInstallerPinAcceptsOnlyACompletePin(t *testing.T) {
	definition := HomebrewInstallerPin.Definition()
	if HomebrewInstallerPin.Default() != "" {
		t.Fatal("the Homebrew installer pin must ship unset: no release is approved until an Owner names one")
	}
	digest := strings.Repeat("ab", 32)
	for value, valid := range map[string]bool{
		`""`:                                true,
		`"7.0.21 ` + digest + ` 159396279"`: true,
		`"7.0.21 ` + strings.ToUpper(digest) + ` 1"`: false,
		`"7.0.21 ` + digest[:62] + ` 1"`:             false,
		`"7.0.21 ` + digest + ` 0"`:                  false,
		`"7.0.21 ` + digest + ` -1"`:                 false,
		`"7.0.21 ` + digest + `"`:                    false,
		`"7.0 ` + digest + ` 1"`:                     false,
		`"v7.0.21 ` + digest + ` 1"`:                 false,
		`"7.0.21  ` + digest + ` 1"`:                 false,
		`"7.0.21 ` + digest + ` 1 extra"`:            false,
	} {
		if _, err := definition.Canonical(json.RawMessage(value)); (err == nil) != valid {
			t.Errorf("pin %s: accepted=%v, want %v", value, err == nil, valid)
		}
	}
	pin, ok := ParseHomebrewInstallerPin("7.0.21 " + digest + " 159396279")
	if !ok || pin.Version != "7.0.21" || pin.Size != 159396279 || pin.SHA256[0] != 0xab || pin.SHA256[31] != 0xab {
		t.Fatalf("parsed pin = %+v, %v", pin, ok)
	}
}

func TestFreshMacPackageSettingsAcceptOnlyCompletePinnedPackages(t *testing.T) {
	digest := strings.Repeat("cd", 32)
	zeroDigest := strings.Repeat("00", 32)
	prepDef, ok := Shipped.Lookup("mdm.freshMac.preparationPackage")
	if !ok {
		t.Fatal("mdm.freshMac.preparationPackage is not registered in Shipped")
	}
	agentDef, ok := Shipped.Lookup("mdm.freshMac.agentPackage")
	if !ok {
		t.Fatal("mdm.freshMac.agentPackage is not registered in Shipped")
	}
	if string(prepDef.Default()) != `""` || string(agentDef.Default()) != `""` {
		t.Fatalf("fresh-Mac package settings must ship unset: prep=%s agent=%s", prepDef.Default(), agentDef.Default())
	}
	for value, valid := range map[string]bool{
		`""`: true,
		`"app.brewmdm.agent.production.homebrew-preparation 1.2.3 ` + digest + ` 1024 https://packages.example.test/prep-1.2.3.pkg"`: true,
		`"app.brewmdm.agent.production 1.2.3 ` + digest + ` 1024 https://packages.example.test/prep-1.2.3.pkg"`:                      false,
		`".homebrew-preparation 1.2.3 ` + digest + ` 1024 https://packages.example.test/prep-1.2.3.pkg"`:                             false,
		`"app.brewmdm.agent.production.homebrew-preparation 1.2.3 ` + zeroDigest + ` 1024 https://packages.example.test/prep.pkg"`:   false,
		`"app.brewmdm.agent.production.homebrew-preparation 1.2.3 ` + digest + ` 0 https://packages.example.test/prep.pkg"`:          false,
		`"app.brewmdm.agent.production.homebrew-preparation 1.2.3 ` + digest + ` 2147483648 https://packages.example.test/prep.pkg"`: false,
		`"app.brewmdm.agent.production.homebrew-preparation 1.2.3 ` + digest + ` 1024 http://packages.example.test/prep.pkg"`:        false,
		`"app.brewmdm.agent.production.homebrew-preparation 1.2.3 ` + digest + ` 1024 https://user@packages.example.test/prep.pkg"`:  false,
		`"app.brewmdm.agent.production.homebrew-preparation 1.2.3 ` + digest + ` 1024 https://packages.example.test/prep.pkg?a=1"`:   false,
		`"app.brewmdm.agent.production.homebrew-preparation 1.2.3 ` + digest + ` 1024 https://packages.example.test/prep.pkg#top"`:   false,
		`"app.brewmdm.agent.production.homebrew-preparation 1.2.3 ` + digest + ` 1024 https://packages.example.test"`:                false,
		`"app.brewmdm.agent.production.homebrew-preparation 1.2.3 ` + digest + ` 1024"`:                                              false,
	} {
		if _, err := prepDef.Canonical(json.RawMessage(value)); (err == nil) != valid {
			t.Errorf("preparation setting %s: accepted=%v, want %v", value, err == nil, valid)
		}
	}
	for value, valid := range map[string]bool{
		`""`: true,
		`"app.brewmdm.agent.production 2.4.0 ` + digest + ` 4096 https://packages.example.test/agent-2.4.0.pkg"`:                true,
		`"sh.brew.homebrew 2.4.0 ` + digest + ` 4096 https://packages.example.test/agent-2.4.0.pkg"`:                            false,
		`"app.brewmdm.agent.production.homebrew-preparation 2.4.0 ` + digest + ` 4096 https://packages.example.test/agent.pkg"`: false,
		`"app.brewmdm.agent.production 2.4.0 ` + strings.ToUpper(digest) + ` 4096 https://packages.example.test/agent.pkg"`:     false,
		`"app.brewmdm.agent.production 2.4.0 ` + digest + ` 4096 https://packages.example.test/agent.pkg extra"`:                false,
	} {
		if _, err := agentDef.Canonical(json.RawMessage(value)); (err == nil) != valid {
			t.Errorf("agent setting %s: accepted=%v, want %v", value, err == nil, valid)
		}
	}
}

func TestManagementAppBundleIDAcceptsOnlyABundleIdentifier(t *testing.T) {
	definition := ManagementAppBundleID.Definition()
	if ManagementAppBundleID.Default() != "" {
		t.Fatal("the management app must stay unset until the owner chooses a distribution")
	}
	for value, valid := range map[string]bool{
		`""`:                                 true,
		`"com.example.selfservice"`:          true,
		`"Example-App.self-service2"`:        true,
		`"com example"`:                      false,
		`".com.example"`:                     false,
		`"-com.example"`:                     false,
		`"com.example/app"`:                  false,
		`"com.exämple"`:                      false,
		`"` + strings.Repeat("a", 256) + `"`: false,
	} {
		if _, err := definition.Canonical(json.RawMessage(value)); (err == nil) != valid {
			t.Errorf("%.40s: error %v, want valid=%t", value, err, valid)
		}
	}
}

func TestManagementAppStoreIDAcceptsOnlyAPositiveWholeNumber(t *testing.T) {
	definition := ManagementAppStoreID.Definition()
	if ManagementAppStoreID.Default() != "" || definition.Kind != KindText {
		t.Fatal("the management app's App Store ID must ship empty")
	}
	for value, valid := range map[string]bool{
		`""`:            true,
		`"1"`:           true,
		`"1234567890"`:  true,
		`"9999999999"`:  true,
		`"0"`:           false,
		`"01234"`:       false,
		`"-5"`:          false,
		`"+5"`:          false,
		`"12.5"`:        false,
		`"1e5"`:         false,
		`"id123"`:       false,
		`" 123"`:        false,
		`"12345678901"`: false,
		`123`:           false,
		`null`:          false,
	} {
		if _, err := definition.Canonical(json.RawMessage(value)); (err == nil) != valid {
			t.Errorf("%s: error %v, want valid=%t", value, err, valid)
		}
	}
	ctx := context.Background()
	for name, test := range map[string]struct {
		source Source
		want   int
	}{
		"nothing stored":      {Static{}, 0},
		"saved empty":         {Static{ManagementAppStoreID.Key(): ""}, 0},
		"saved":               {Static{ManagementAppStoreID.Key(): "1234567890"}, 1234567890},
		"stored but invalid":  {Static{ManagementAppStoreID.Key(): "-1"}, 0},
		"source cannot reply": {failingSource{}, 0},
	} {
		if got := ManagementAppStoreIDValue(ctx, test.source); got != test.want {
			t.Errorf("%s: App Store ID = %d, want %d", name, got, test.want)
		}
	}
}

func TestADEMigrationHoldSettingsBounds(t *testing.T) {
	setting := ADEMigrationHoldMinutes
	if got := setting.Default(); got != 15 {
		t.Fatalf("migration hold default = %d minutes", got)
	}
	for _, raw := range []string{"1", "120"} {
		if got, err := setting.Definition().Canonical([]byte(raw)); err != nil || string(got) != raw {
			t.Fatalf("in-range migration hold %s = %s: %v", raw, got, err)
		}
	}
	for _, raw := range []string{"0", "121", "1.5"} {
		if _, err := setting.Definition().Canonical([]byte(raw)); err == nil {
			t.Fatalf("out-of-range migration hold %s was accepted", raw)
		}
	}
}

func TestPlatformSSOSettingsRejectCredentialledArtifactURLs(t *testing.T) {
	for _, setting := range []Setting[string]{PlatformSSOProfileURL, PlatformSSOManifestURL} {
		for _, value := range []string{"http://assets.example.test/profile", "https://user@assets.example.test/profile", "https://assets.example.test/profile?ticket=synthetic", "https://assets.example.test/profile#fragment"} {
			if _, err := setting.Definition().Canonical(mustJSON(value)); !errors.Is(err, ErrInvalidValue) {
				t.Errorf("%s accepted a non-public artifact URL", setting.Key())
			}
		}
	}
}

func TestPlatformSSOSettingsAcceptOpaqueADEProfileIDs(t *testing.T) {
	definition := PlatformSSOProfiles.Definition()
	profiles := []string{"synthetic/profile+blue", strings.Repeat("x", 255), "synthetic/profile+Blue"}
	raw := mustJSON(profiles)
	canonical, err := definition.Canonical(raw)
	if err != nil || string(canonical) != string(raw) {
		t.Fatal("Settings did not preserve the opaque profile IDs in order and with exact spelling")
	}
	for _, invalid := range [][]string{
		{""}, {"two words"}, {"line\nbreak"}, {"non-ascii-\u00e9"}, {strings.Repeat("x", 256)}, {profiles[0], profiles[0]},
	} {
		if _, err := definition.Canonical(mustJSON(invalid)); !errors.Is(err, ErrInvalidValue) {
			t.Error("Settings accepted an invalid profile ID list")
		}
	}
}

// The minimum Homebrew release is one exact release or empty: a range, a
// development build or an unprefixed word could never be compared.
func TestMinimumHomebrewVersionAcceptsOnlyAReleaseOrNothing(t *testing.T) {
	ctx := context.Background()
	for _, good := range []string{"", "4.6.0", "5.0.12", "10.0.0"} {
		if got, err := MinimumHomebrewVersion.Get(ctx, Static{MinimumHomebrewVersion.Key(): good}); err != nil || got != good {
			t.Errorf("%q = %q, %v", good, got, err)
		}
	}
	for _, bad := range []string{"4", "4.6", "v4.6.0", "04.6.0", "4.6.0-3-gabcdef0", ">=4.6.0", "4.6.0 ", "latest", "4.6.0.1000"} {
		if _, err := MinimumHomebrewVersion.Definition().Canonical(mustJSON(bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// The Owner's publisher list holds Developer ID team identifiers only.
func TestApprovedPublisherTeamsAcceptsOnlyTeamIdentifiers(t *testing.T) {
	ctx := context.Background()
	valid := Static{ApprovedPublisherTeams.Definition().Key: []string{"ABCDE12345", "0123456789"}}
	if teams, err := ApprovedPublisherTeams.Get(ctx, valid); err != nil || !slices.Equal(teams, []string{"ABCDE12345", "0123456789"}) {
		t.Fatalf("get = %v, %v", teams, err)
	}
	for _, bad := range [][]string{{"abcde12345"}, {"ABCDE1234"}, {"ABCDE123456"}, {"ABCDE12345", "ABCDE12345"}, {"ABCDE-1234"}} {
		if _, err := ApprovedPublisherTeams.Definition().Canonical(mustJSON(bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestOrderedPairReadsTogetherAndNeverOutOfOrder(t *testing.T) {
	ctx := context.Background()
	registry := NewRegistry()
	metadata := func(key string) Metadata {
		return Metadata{Key: key, Group: "g", GroupLabel: "G", Label: "L", Description: "D."}
	}
	lower := Integer(registry, metadata("test.lower"), UnitSeconds, 1, 100, 10)
	upper := Integer(registry, metadata("test.upper"), UnitSeconds, 1, 100, 20)
	alone := Integer(registry, metadata("test.alone"), UnitSeconds, 1, 100, 5)
	AtMost(registry, lower, upper)
	for name, tc := range map[string]struct {
		stored    Static
		low, high int64
	}{
		"nothing stored":                   {Static{}, 10, 20},
		"both stored":                      {Static{"test.lower": 30, "test.upper": 40}, 30, 40},
		"equal is in order":                {Static{"test.lower": 40, "test.upper": 40}, 40, 40},
		"one stored":                       {Static{"test.lower": 20}, 20, 20},
		"out of order":                     {Static{"test.lower": 41, "test.upper": 40}, 10, 20},
		"out of order against a default":   {Static{"test.lower": 21}, 10, 20},
		"a refused value leaves its order": {Static{"test.lower": 30, "test.upper": 1000}, 10, 20},
	} {
		if low, high, err := GetOrdered(ctx, tc.stored, lower, upper); err != nil || low != tc.low || high != tc.high {
			t.Errorf("%s = %d, %d, %v; want %d, %d", name, low, high, err, tc.low, tc.high)
		}
	}
	if _, _, err := GetOrdered(ctx, failingSource{}, lower, upper); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("failing source = %v, want ErrUnavailable", err)
	}
	if _, _, err := GetOrdered(ctx, Static{}, upper, lower); err == nil {
		t.Fatal("a pair read the wrong way round was answered")
	}
	other := Integer(NewRegistry(), metadata("test.other"), UnitSeconds, 1, 100, 10)
	mustPanic(t, "a setting with itself", func() { AtMost(registry, alone, alone) })
	mustPanic(t, "already paired", func() { AtMost(registry, alone, upper) })
	mustPanic(t, "registered elsewhere", func() { AtMost(registry, alone, other) })
	inverted := NewRegistry()
	high, low := Integer(inverted, metadata("test.high"), "", 1, 100, 50), Integer(inverted, metadata("test.low"), "", 1, 100, 49)
	mustPanic(t, "defaults out of order", func() { AtMost(inverted, high, low) })
	equal := Integer(inverted, metadata("test.equal"), "", 1, 100, 50)
	mustPanic(t, "equal strict defaults", func() { LessThan(inverted, high, equal) })
	LessThan(inverted, low, high)
	if a, b, err := GetOrdered(ctx, Static{"test.low": 30, "test.high": 30}, low, high); err != nil || a != 49 || b != 50 {
		t.Fatalf("equal stored strict pair = %d, %d, %v; want defaults", a, b, err)
	}
}

func TestSettingGetReturnsStoredValueDefaultOrUnavailable(t *testing.T) {
	ctx := context.Background()
	registry := NewRegistry()
	flag := Boolean(registry, Metadata{Key: "test.flag", Group: "g", GroupLabel: "G", Label: "Flag", Description: "A flag."}, true)
	limit := Integer(registry, Metadata{Key: "test.limitSeconds", Group: "g", GroupLabel: "G", Label: "Limit", Description: "A limit."}, UnitSeconds, 10, 100, 50)
	name := Text(registry, Metadata{Key: "test.name", Group: "g", GroupLabel: "G", Label: "Name", Description: "A name."}, 8, func(value string) bool { return !strings.Contains(value, " ") }, "alpha")
	teams := TextList(registry, Metadata{Key: "test.teams", Group: "g", GroupLabel: "G", Label: "Teams", Description: "Teams."}, 2, 10, nil, nil)

	if value, err := flag.Get(ctx, Static{}); err != nil || value != true {
		t.Fatalf("missing value = %v, %v; want the default", value, err)
	}
	if value, err := flag.Get(ctx, Static{"test.flag": false}); err != nil || value != false {
		t.Fatalf("stored false = %v, %v", value, err)
	}
	if value, err := limit.Get(ctx, Static{"test.limitSeconds": 20}); err != nil || value != 20 {
		t.Fatalf("stored limit = %v, %v", value, err)
	}
	// A stored value a later definition refuses is ignored, never applied.
	if value, err := limit.Get(ctx, Static{"test.limitSeconds": 1000}); err != nil || value != 50 {
		t.Fatalf("out-of-bounds stored limit = %v, %v; want the default", value, err)
	}
	if value, err := name.Get(ctx, Static{"test.name": "has space"}); err != nil || value != "alpha" {
		t.Fatalf("refused stored text = %q, %v; want the default", value, err)
	}
	if value, err := teams.Get(ctx, Static{"test.teams": []string{"A1", "B2"}}); err != nil || !slices.Equal(value, []string{"A1", "B2"}) {
		t.Fatalf("stored list = %v, %v", value, err)
	}
	if value, err := teams.Get(ctx, Static{}); err != nil || value == nil || len(value) != 0 {
		t.Fatalf("missing list = %#v, %v; want an empty list", value, err)
	}
	if value, err := flag.Get(ctx, failingSource{}); !errors.Is(err, ErrUnavailable) || value != true {
		t.Fatalf("failing source = %v, %v; want the default and ErrUnavailable", value, err)
	}
	if value := limit.GetOrDefault(ctx, failingSource{}); value != 50 {
		t.Fatalf("GetOrDefault on a failing source = %d", value)
	}
	if _, err := flag.Get(ctx, nil); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("nil source error = %v", err)
	}
}

func TestCanonicalRefusesValuesOutsideTheDefinition(t *testing.T) {
	registry := NewRegistry()
	Boolean(registry, Metadata{Key: "test.flag", Group: "g", GroupLabel: "G", Label: "Flag", Description: "A flag."}, false)
	Integer(registry, Metadata{Key: "test.count", Group: "g", GroupLabel: "G", Label: "Count", Description: "A count."}, "", -5, 5, 0)
	Text(registry, Metadata{Key: "test.name", Group: "g", GroupLabel: "G", Label: "Name", Description: "A name."}, 4, nil, "abc")
	TextList(registry, Metadata{Key: "test.teams", Group: "g", GroupLabel: "G", Label: "Teams", Description: "Teams."}, 2, 3, nil, []string{"A"})
	OptionalText(registry, Metadata{Key: "test.optional", Group: "g", GroupLabel: "G", Label: "Optional", Description: "Optional."}, 4, func(value string) bool { return value != "bad" })
	cases := []struct {
		key, value string
		want       string
	}{
		{"test.flag", "true", "true"},
		{"test.flag", " false ", "false"},
		{"test.flag", "1", ""},
		{"test.flag", "\"true\"", ""},
		{"test.flag", "true true", ""},
		{"test.count", "-5", "-5"},
		{"test.count", "6", ""},
		{"test.count", "1.0", ""},
		{"test.count", "1e0", ""},
		{"test.count", "null", ""},
		{"test.name", "\"abcd\"", "\"abcd\""},
		{"test.name", "\"abcde\"", ""},
		{"test.name", "\"\"", ""},
		{"test.optional", "\"\"", "\"\""},
		{"test.optional", "\"abcd\"", "\"abcd\""},
		{"test.optional", "\"abcde\"", ""},
		{"test.optional", "\"bad\"", ""},
		{"test.optional", "null", ""},
		{"test.teams", "[]", "[]"},
		{"test.teams", "[\"A\",\"B\"]", "[\"A\",\"B\"]"},
		{"test.teams", "[\"A\",\"A\"]", ""},
		{"test.teams", "[\"A\",\"B\",\"C\"]", ""},
		{"test.teams", "[\"ABCD\"]", ""},
		{"test.teams", "[1]", ""},
		{"test.teams", "{}", ""},
	}
	for _, tc := range cases {
		definition, ok := registry.Lookup(tc.key)
		if !ok {
			t.Fatalf("%s is not registered", tc.key)
		}
		got, err := definition.Canonical(json.RawMessage(tc.value))
		if tc.want == "" {
			if !errors.Is(err, ErrInvalidValue) {
				t.Errorf("%s %s = %s, %v; want ErrInvalidValue", tc.key, tc.value, got, err)
			}
			continue
		}
		if err != nil || string(got) != tc.want {
			t.Errorf("%s %s = %s, %v; want %s", tc.key, tc.value, got, err, tc.want)
		}
	}
}

// The cases are those the retired BREWMDM_MDM_ADE_MACOS_MINIMUM_OS_VERSION
// loader accepted and refused; the setting keeps the same rule.
func TestShippedADEMinimumKeepsTheRetiredKeysValidation(t *testing.T) {
	definition := ADEMacOSMinimumVersion.Definition()
	quoted := func(value string) json.RawMessage { return mustJSON(value) }
	for _, accepted := range []string{"27", "27.0", "27.0.1", "27.2", "28"} {
		if _, err := definition.Canonical(quoted(accepted)); err != nil {
			t.Errorf("minimum %q refused: %v", accepted, err)
		}
	}
	overBudget := "27." + strings.Repeat("0.", 70) + "0"
	for _, refused := range []string{"", "26", "26.9.9", "14.0", "027", "27.", ".27", "27.0a", " 27", "27 ", "v27", "latest", overBudget} {
		if _, err := definition.Canonical(quoted(refused)); !errors.Is(err, ErrInvalidValue) {
			t.Errorf("minimum %q accepted", refused)
		}
	}
}

// The bounds are those of the retired BREWMDM_MDM_LOCATION_RETENTION_SECONDS
// and of the mdm_device_locations CHECK.
func TestShippedLocationRetentionKeepsTheRetiredKeysBounds(t *testing.T) {
	definition := LostModeLocationRetentionSeconds.Definition()
	for _, accepted := range []string{"3600", "86400", "604800"} {
		if _, err := definition.Canonical(json.RawMessage(accepted)); err != nil {
			t.Errorf("retention %s refused: %v", accepted, err)
		}
	}
	for _, refused := range []string{"0", "-1", "3599", "604801", "1.5", "\"3600\""} {
		if _, err := definition.Canonical(json.RawMessage(refused)); !errors.Is(err, ErrInvalidValue) {
			t.Errorf("retention %s accepted", refused)
		}
	}
	if Seconds(LostModeLocationRetentionSeconds.Default()) != 7*24*time.Hour {
		t.Fatal("default retention is not seven days")
	}
}

func TestRegistrationRefusesMalformedDefinitions(t *testing.T) {
	good := Metadata{Key: "test.flag", Group: "g", GroupLabel: "G", Label: "Flag", Description: "A flag."}
	mustPanic(t, "single segment key", func() {
		Boolean(NewRegistry(), Metadata{Key: "flag", Group: "g", GroupLabel: "G", Label: "Flag", Description: "A flag."}, true)
	})
	mustPanic(t, "upper-case key", func() {
		Boolean(NewRegistry(), Metadata{Key: "Test.flag", Group: "g", GroupLabel: "G", Label: "Flag", Description: "A flag."}, true)
	})
	mustPanic(t, "missing description", func() {
		Boolean(NewRegistry(), Metadata{Key: "test.flag", Group: "g", GroupLabel: "G", Label: "Flag"}, true)
	})
	mustPanic(t, "duplicate key", func() {
		registry := NewRegistry()
		Boolean(registry, good, true)
		Boolean(registry, good, false)
	})
	mustPanic(t, "default outside bounds", func() {
		Integer(NewRegistry(), good, "", 1, 2, 3)
	})
	mustPanic(t, "unknown unit", func() {
		Integer(NewRegistry(), good, "minutes", 1, 2, 1)
	})
	mustPanic(t, "default refused by its own rule", func() {
		Text(NewRegistry(), good, 8, func(string) bool { return false }, "x")
	})
}

func TestRemediationDeadlinesShipTheSeverityLadderAndReadOwnerValues(t *testing.T) {
	ctx := context.Background()
	shipped := ReadRemediationDeadlines(ctx, Static{})
	if shipped != (RemediationDeadlines{Critical: 15, High: 30, Medium: 90, Low: 180}) {
		t.Fatalf("shipped deadlines = %+v", shipped)
	}
	if fallback := ReadRemediationDeadlines(ctx, failingSource{}); fallback != shipped {
		t.Fatalf("an unanswered store must keep the shipped deadlines, got %+v", fallback)
	}
	owner := ReadRemediationDeadlines(ctx, Static{"vulnerabilities.remediationDays.critical": 7, "vulnerabilities.remediationDays.low": 400})
	if owner.Critical != 7 || owner.Low != 180 || owner.High != 30 {
		t.Fatalf("owner deadlines = %+v; an out-of-range stored value must fall back to the default", owner)
	}
	for severity, want := range map[string]int64{"critical": 7, "high": 30, "medium": 90, "low": 180} {
		if got, ok := owner.Days(severity); !ok || got != want {
			t.Fatalf("Days(%q) = %d, %v", severity, got, ok)
		}
	}
	if _, ok := owner.Days("unrated"); ok {
		t.Fatal("an unrecognised severity must have no deadline")
	}
	for _, setting := range []Setting[int64]{RemediationDaysCritical, RemediationDaysHigh, RemediationDaysMedium, RemediationDaysLow} {
		definition := setting.Definition()
		if definition.Group != "vulnerabilities" || *definition.Minimum != 1 || *definition.Maximum != MaximumRemediationDays || definition.Unit != "" {
			t.Fatalf("%s is not a whole-days vulnerability setting: %+v", setting.Key(), definition)
		}
	}
}

// The console session lifetimes ship at today's protocol lifetimes (30 minutes
// idle, 12 hours absolute) and take their bounds from the Owner API limits
// manifest, never from a literal here.
func TestShippedSessionLifetimesKeepTodaysDefaultsInsideTheManifestBounds(t *testing.T) {
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		setting            Setting[int64]
		fallback, min, max int64
	}{
		{SessionIdleTimeoutSeconds, int64(browserauth.BrowserAuthGeneralSessionIdleLifetimeSeconds), int64(limits.SessionIdleTimeoutMinimumSeconds), int64(limits.SessionIdleTimeoutMaximumSeconds)},                    // #nosec G115 -- the limits reader bounds every session member to MaxInt32.
		{SessionAbsoluteLifetimeSeconds, int64(browserauth.BrowserAuthGeneralSessionAbsoluteLifetimeSeconds), int64(limits.SessionAbsoluteLifetimeMinimumSeconds), int64(limits.SessionAbsoluteLifetimeMaximumSeconds)}, // #nosec G115 -- the limits reader bounds every session member to MaxInt32.
	} {
		definition := tc.setting.Definition()
		if tc.setting.Default() != tc.fallback || definition.Unit != UnitSeconds || *definition.Minimum != tc.min || *definition.Maximum != tc.max {
			t.Fatalf("%s = default %d, unit %q, bounds %d..%d; want %d seconds within %d..%d", definition.Key, tc.setting.Default(), definition.Unit, *definition.Minimum, *definition.Maximum, tc.fallback, tc.min, tc.max)
		}
		for _, refused := range []int64{tc.min - 1, tc.max + 1} {
			if _, err := definition.Canonical(mustJSON(refused)); !errors.Is(err, ErrInvalidValue) {
				t.Errorf("%s accepted %d outside its bounds", definition.Key, refused)
			}
		}
		for _, accepted := range []int64{tc.min, tc.fallback, tc.max} {
			if _, err := definition.Canonical(mustJSON(accepted)); err != nil {
				t.Errorf("%s refused %d: %v", definition.Key, accepted, err)
			}
		}
	}
	if Seconds(SessionIdleTimeoutSeconds.Default()) != 30*time.Minute || Seconds(SessionAbsoluteLifetimeSeconds.Default()) != 12*time.Hour {
		t.Fatal("shipped session lifetimes moved from 30 minutes idle and 12 hours absolute")
	}
}

// Each inventory interval has its own stored value, a daily default and the
// manifest's bounds; a value outside them is refused.
func TestInventoryScheduleSettingsAreSeparateAndBounded(t *testing.T) {
	ctx := context.Background()
	limits, err := inventory.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		setting  Setting[int64]
		min, max int
	}{
		{InstalledApplicationsCadenceSeconds, limits.InstalledApplicationsCadenceMinimumSeconds, limits.InstalledApplicationsCadenceMaximumSeconds},
		{SecurityInfoCadenceSeconds, limits.SecurityInfoCadenceMinimumSeconds, limits.SecurityInfoCadenceMaximumSeconds},
		{DeviceInformationCadenceSeconds, limits.DeviceInformationCadenceMinimumSeconds, limits.DeviceInformationCadenceMaximumSeconds},
		{ProfileListCadenceSeconds, limits.ProfileListCadenceMinimumSeconds, limits.ProfileListCadenceMaximumSeconds},
	} {
		definition := c.setting.Definition()
		if definition.Group != groupInventory || definition.Unit != UnitSeconds || c.setting.Default() != 86400 {
			t.Errorf("%s: group %q unit %q default %d", definition.Key, definition.Group, definition.Unit, c.setting.Default())
		}
		for _, bad := range []int{c.min - 1, c.max + 1, 0, -1} {
			if _, err := definition.Canonical(mustJSON(bad)); err == nil {
				t.Errorf("%s accepted %d", definition.Key, bad)
			}
		}
		for _, good := range []int{c.min, c.max} {
			if _, err := definition.Canonical(mustJSON(good)); err != nil {
				t.Errorf("%s refused %d: %v", definition.Key, good, err)
			}
		}
	}
	// Changing one leaves the other at its default.
	only := Static{SecurityInfoCadenceSeconds.Definition().Key: int64(3600)}
	if got := SecurityInfoCadenceSeconds.GetOrDefault(ctx, only); got != 3600 {
		t.Errorf("security interval = %d", got)
	}
	if got := InstalledApplicationsCadenceSeconds.GetOrDefault(ctx, only); got != 86400 {
		t.Errorf("installed apps interval = %d, want the default", got)
	}
}

// The stored marker of a reset must never be a value: a kind that accepted it
// would read a reset setting as an explicit choice. Registration refuses one,
// and every shipped definition refuses the marker.
func TestRegistrationRefusesAKindThatAcceptsTheResetMarker(t *testing.T) {
	permissive := func(key string) *Definition {
		return &Definition{
			Metadata:     Metadata{Key: key, Group: "test", GroupLabel: "Test", Label: "Anything", Description: "Accepts any JSON."},
			Kind:         "json",
			defaultValue: json.RawMessage("true"),
			canonical:    func(raw json.RawMessage) (json.RawMessage, error) { return raw, nil },
		}
	}
	mustPanic(t, "a kind that accepts any JSON", func() { NewRegistry().register(permissive("test.anything")) })
	strict := permissive("test.strict")
	strict.canonical = func(raw json.RawMessage) (json.RawMessage, error) {
		if isFollowsDefaultMarker(raw) {
			return nil, ErrInvalidValue
		}
		return raw, nil
	}
	NewRegistry().register(strict)
	for _, definition := range Shipped.Definitions() {
		if _, err := definition.Canonical(followsDefaultMarker); err == nil {
			t.Errorf("%s accepts the reset marker as a value", definition.Key)
		}
	}
}

func TestAccountDrivenModes(t *testing.T) {
	for _, tc := range []struct {
		name   string
		source Static
		want   AccountDrivenModes
		fail   bool
	}{
		{"default to user enrolment", Static{}, AccountDrivenModes{"BYOD", "BYOD", "BYOD"}, false},
		{"separate offers", Static{"mdm.accountDriven.iphone": "off", "mdm.accountDriven.ipad": "ADDE"}, AccountDrivenModes{"BYOD", "off", "ADDE"}, false},
		{"invalid stored mode", Static{"mdm.accountDriven.mac": "ade"}, AccountDrivenModes{}, true},
		{"unreadable source", Static{"mdm.accountDriven.ipad": make(chan int)}, AccountDrivenModes{}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := readAccountDrivenModes(t.Context(), tc.source)
			if (err != nil) != tc.fail || got != tc.want {
				t.Fatalf("modes = %+v, error = %v", got, err)
			}
		})
	}
}
