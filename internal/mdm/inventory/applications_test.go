package inventory

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/micromdm/plist"
)

// Schema-shaped synthetic reply, not evidence from a live device: one App
// Store app, one unmanaged system app and one DDM-managed app.
func installedApplicationsReply(t *testing.T, apps ...map[string]any) []byte {
	t.Helper()
	list := make([]any, 0, len(apps))
	for _, app := range apps {
		list = append(list, app)
	}
	raw, err := plist.Marshal(map[string]any{"InstalledApplicationList": list})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func storedApplications(t *testing.T, facts []Fact) InstalledApplications {
	t.Helper()
	if len(facts) != 1 || facts[0].Path != InstalledApplicationsPath {
		t.Fatalf("facts = %#v", facts)
	}
	encoded, err := json.Marshal(facts[0].Value)
	if err != nil {
		t.Fatal(err)
	}
	document, err := DecodeInstalledApplications(encoded)
	if err != nil {
		t.Fatalf("stored envelope does not decode: %s: %v", encoded, err)
	}
	return document
}

func TestIOSInstalledApplicationsKeepEveryGeneratedKeyForTheTarget(t *testing.T) {
	raw := installedApplicationsReply(t,
		map[string]any{"Identifier": "com.example.store", "Name": "Store App", "ShortVersion": "2.1", "Version": "210", "ExternalVersionIdentifier": int64(123456), "DynamicSize": int64(4096), "IsValidated": true, "Installing": false, "AppStoreVendable": true, "DeviceBasedVPP": false, "BetaApp": false, "AdHocCodeSigned": false, "HasUpdateAvailable": true, "IsAppClip": false, "DistributorIdentifier": "com.apple.AppStore", "Source": "App Store", "FutureKey": "must-not-project"},
		map[string]any{"Identifier": "com.example.unmanaged", "Name": "Personal App", "Path": "/must/not/project", "BundleSize": int64(10)},
		map[string]any{"Identifier": "com.example.ddm", "Source": "Declarative Device Management", "Installing": "not-a-boolean"},
	)
	facts, err := ProjectForTarget("InstalledApplicationList", raw, iosInventoryTarget())
	if err != nil {
		t.Fatal(err)
	}
	document := storedApplications(t, facts)
	if document.State != "reported" || document.ObservedCount != 3 || len(document.Items) != 3 {
		t.Fatalf("document = %+v", document)
	}
	store := document.Items[0]
	for key, want := range map[string]any{"Name": "Store App", "ShortVersion": "2.1", "Version": "210", "ExternalVersionIdentifier": int64(123456), "DynamicSize": int64(4096), "IsValidated": true, "HasUpdateAvailable": true, "DistributorIdentifier": "com.apple.AppStore", "Source": "App Store"} {
		if store[key] != want {
			t.Errorf("%s = %#v, want %#v", key, store[key], want)
		}
	}
	if _, kept := store["FutureKey"]; kept {
		t.Error("a key outside the generated type was stored")
	}
	// Path is marked n/a on iOS in the generated table; BundleSize inherits
	// the command's iOS support.
	if _, kept := document.Items[1]["Path"]; kept {
		t.Error("the macOS-only Path key was stored for an iPhone")
	}
	if document.Items[1]["BundleSize"] != int64(10) {
		t.Error("BundleSize, available on iOS, was dropped")
	}
	if _, kept := document.Items[2]["Installing"]; kept {
		t.Error("a mistyped value was stored")
	}
}

func TestIOSInstalledApplicationsInvalidReplyWithdrawsTheList(t *testing.T) {
	notArray, _ := plist.Marshal(map[string]any{"InstalledApplicationList": "not-an-array"})
	cases := map[string][]byte{
		"not an array":       notArray,
		"no identifier":      installedApplicationsReply(t, map[string]any{"Identifier": "com.example.one"}, map[string]any{"Name": "No identifier"}),
		"oversized identity": installedApplicationsReply(t, map[string]any{"Identifier": strings.Repeat("x", maxScalarBytes+1)}),
	}
	for name, raw := range cases {
		facts, err := ProjectForTarget("InstalledApplicationList", raw, iosInventoryTarget())
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		document := storedApplications(t, facts)
		if document.State != "invalid" || document.Items != nil {
			t.Errorf("%s did not withdraw the list: %+v", name, document)
		}
	}
	empty := storedApplications(t, mustProject(t, installedApplicationsReply(t)))
	if empty.State != "reported" || empty.Items == nil || len(empty.Items) != 0 {
		t.Fatalf("an empty reply is not an observed empty list: %+v", empty)
	}
}

func mustProject(t *testing.T, raw []byte) []Fact {
	t.Helper()
	facts, err := ProjectForTarget("InstalledApplicationList", raw, iosInventoryTarget())
	if err != nil {
		t.Fatal(err)
	}
	return facts
}

// A Mac keeps its existing path-addressed projection.
func TestMacInstalledApplicationsKeepTheGenericProjection(t *testing.T) {
	mac := mdmschema.Target{OS: "macOS", OSVersion: "26.0", Platform: "macos", ModelFamily: "Mac", Channel: "device", Enrollment: "device", Scope: "system", SupervisionKnown: true}
	facts, err := ProjectForTarget("InstalledApplicationList", installedApplicationsReply(t, map[string]any{"Identifier": "app.brewmdm.daemon", "ShortVersion": "1.2.3"}), mac)
	if err != nil {
		t.Fatal(err)
	}
	for _, fact := range facts {
		if fact.Path == InstalledApplicationsPath {
			t.Fatal("a Mac reply took the iOS envelope")
		}
	}
	if len(facts) != 2 {
		t.Fatalf("facts = %#v", facts)
	}
	for _, reply := range []struct {
		name    string
		payload map[string]any
		want    int
	}{
		{"explicit empty list", map[string]any{"InstalledApplicationList": []any{}}, 1},
		{"absent list", map[string]any{"Status": "Acknowledged"}, 0},
		{"malformed list", map[string]any{"InstalledApplicationList": "not a list"}, 0},
		{"unprojectable entry", map[string]any{"InstalledApplicationList": []any{true}}, 0},
	} {
		t.Run(reply.name, func(t *testing.T) {
			raw, err := plist.Marshal(reply.payload)
			if err != nil {
				t.Fatal(err)
			}
			facts, err := ProjectForTarget("InstalledApplicationList", raw, mac)
			if err != nil || len(facts) != reply.want || (reply.want == 1 && facts[0] != (Fact{Path: "InstalledApplicationList/_observedCount", Value: 0})) {
				t.Fatalf("facts = %#v, %v; want %d empty-list markers", facts, err, reply.want)
			}
		})
	}
}

func TestIOSInstalledApplicationListCommandAsksForEveryApp(t *testing.T) {
	raw, err := queryCommand("2f1f5c1e-7a3d-4b9e-9f53-6b0d7d1c2a10", "InstalledApplicationList", iosInventoryTarget(), ^int64(0))
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Command map[string]any
	}
	if err := plist.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	if document.Command["RequestType"] != "InstalledApplicationList" || document.Command["ManagedAppsOnly"] != false {
		t.Fatalf("command = %#v", document.Command)
	}
	if _, present := document.Command["Items"]; present {
		t.Fatal("Items narrows the reply to its range list")
	}
	if _, present := document.Command["Identifiers"]; present {
		t.Fatal("Identifiers narrows the reply")
	}
}

func TestIOSInstalledApplicationsDedupeIdentifiers(t *testing.T) {
	raw := installedApplicationsReply(t,
		map[string]any{"Identifier": "com.example.twice", "Name": "First"},
		map[string]any{"Identifier": "com.example.other"},
		map[string]any{"Identifier": "com.example.twice", "Name": "Second"},
	)
	document := storedApplications(t, mustProject(t, raw))
	if document.State != "reported" || document.ObservedCount != 3 || len(document.Items) != 2 || document.Items[0]["Name"] != "First" || document.Items[1]["Identifier"] != "com.example.other" {
		t.Fatalf("deduplicated list = %+v", document)
	}
}

func TestInventoryLimitsAreTheEmbeddedFileAndStrict(t *testing.T) {
	loaded, err := LimitsV1()
	if err != nil || loaded != limits || loaded.ReplyBytes != 7<<20 || loaded.ReplyReadBytes != 14<<20 || loaded.DeviceReadBytes != 28<<20 || loaded.cadence() != 24*time.Hour || loaded.commandTTL() != 24*time.Hour || loaded.InstalledApplicationsSweepBatch != 256 {
		t.Fatalf("limits = %+v %v", loaded, err)
	}
	for _, raw := range []string{
		`{"formatVersion":2,"replyBytes":1,"replyReadBytes":1,"deviceReadBytes":1,"installedApplicationsCadenceSeconds":1,"installedApplicationsCommandTTLSeconds":1,"installedApplicationsSweepBatch":1}`,
		`{"formatVersion":1,"replyBytes":0,"replyReadBytes":1,"deviceReadBytes":1,"installedApplicationsCadenceSeconds":1,"installedApplicationsCommandTTLSeconds":1,"installedApplicationsSweepBatch":1}`,
		`{"formatVersion":1,"replyBytes":1,"replyReadBytes":1,"deviceReadBytes":1,"installedApplicationsCadenceSeconds":1,"installedApplicationsCommandTTLSeconds":1}`,
		`{"formatVersion":1,"replyBytes":1,"replyReadBytes":1,"deviceReadBytes":1,"installedApplicationsCadenceSeconds":1,"installedApplicationsCommandTTLSeconds":1,"installedApplicationsSweepBatch":1,"extra":1}`,
		`{"formatVersion":1,"replyBytes":1,"replyReadBytes":1,"deviceReadBytes":1,"installedApplicationsCadenceSeconds":1,"installedApplicationsCommandTTLSeconds":1,"installedApplicationsSweepBatch":1}{}`,
	} {
		if _, err := decodeLimits([]byte(raw)); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
}

func TestInventoryLimitsBoundTheScheduleIntervals(t *testing.T) {
	loaded, err := LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.securityInfoCadence() != 24*time.Hour || loaded.SecurityInfoCadenceMinimumSeconds != 3600 || loaded.SecurityInfoCadenceMaximumSeconds != 30*24*3600 || loaded.InstalledApplicationsCadenceMinimumSeconds != 3600 || loaded.InstalledApplicationsCadenceMaximumSeconds != 30*24*3600 {
		t.Fatalf("limits = %+v", loaded)
	}
	raw := `{"formatVersion":1,"replyBytes":1,"replyReadBytes":1,"deviceReadBytes":1,"installedApplicationsCadenceSeconds":10,"installedApplicationsCadenceMinimumSeconds":1,"installedApplicationsCadenceMaximumSeconds":20,"securityInfoCadenceSeconds":10,"securityInfoCadenceMinimumSeconds":1,"securityInfoCadenceMaximumSeconds":20,"installedApplicationsCommandTTLSeconds":1,"installedApplicationsSweepBatch":1,"deviceInformationCadenceSeconds":10,"deviceInformationCadenceMinimumSeconds":1,"deviceInformationCadenceMaximumSeconds":20,"deviceInformationSweepBatch":1,"profileListCadenceSeconds":10,"profileListCadenceMinimumSeconds":1,"profileListCadenceMaximumSeconds":20,"profileListSweepBatch":1,"storageMaximumAgeSeconds":2,"certificateAlarmBatch":1,"certificateListCadenceSeconds":1,"certificateListCommandTTLSeconds":1,"certificateExpiryWarningSeconds":1,"fleetCertificateExpiryThresholdDefaultDays":2,"fleetCertificateExpiryThresholdMinimumDays":1,"fleetCertificateExpiryThresholdMaximumDays":3,"certificateListSweepBatch":1,"certificateItemKeyBytes":1,"certificateTextBytes":1,"certificateSerialHexDigits":1}`
	if _, err := decodeLimits([]byte(raw)); err != nil {
		t.Fatalf("valid document refused: %v", err)
	}
	for _, bad := range []string{
		strings.Replace(raw, `"replyBytes":1,`, `"replyBytes":2,`, 1),
		strings.Replace(raw, `"securityInfoCadenceSeconds":10`, `"securityInfoCadenceSeconds":21`, 1),
		strings.Replace(raw, `"installedApplicationsCadenceSeconds":10`, `"installedApplicationsCadenceSeconds":0`, 1),
		strings.Replace(raw, `"installedApplicationsCadenceMinimumSeconds":1`, `"installedApplicationsCadenceMinimumSeconds":11`, 1),
		strings.Replace(raw, `"deviceInformationCadenceMaximumSeconds":20`, `"deviceInformationCadenceMaximumSeconds":9`, 1),
		strings.Replace(raw, `"profileListCadenceMinimumSeconds":1`, `"profileListCadenceMinimumSeconds":0`, 1),
		strings.Replace(raw, `"fleetCertificateExpiryThresholdDefaultDays":2`, `"fleetCertificateExpiryThresholdDefaultDays":4`, 1),
	} {
		if _, err := decodeLimits([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestDecodeInstalledApplicationsIsClosed(t *testing.T) {
	for _, raw := range []string{
		`{"schemaVersion":2,"state":"reported","observedCount":0,"items":[]}`,
		`{"schemaVersion":1,"state":"reported","observedCount":1,"items":[{"Identifier":"a"},{"Identifier":"b"}]}`,
		`{"schemaVersion":1,"state":"reported","observedCount":2,"items":[{"Identifier":"a"},{"Identifier":"a"}]}`,
		`{"schemaVersion":1,"state":"invalid","observedCount":0,"items":[]}`,
		`{"schemaVersion":1,"state":"reported","observedCount":1,"items":[{"Name":"x"}]}`,
		`{"schemaVersion":1,"state":"reported","observedCount":1,"items":[{"Identifier":"a","Unknown":1}]}`,
		`{"schemaVersion":1,"state":"reported","observedCount":1,"items":[{"Identifier":"a","DynamicSize":"1"}]}`,
		`{"schemaVersion":1,"state":"reported","observedCount":0,"items":[],"extra":true}`,
	} {
		if _, err := DecodeInstalledApplications([]byte(raw)); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
}

func macInventoryTarget() mdmschema.Target {
	return mdmschema.Target{OS: "macOS", OSVersion: "26.0", Platform: "macos", ModelFamily: "Mac", Channel: "device", Enrollment: "device", Scope: "system", SupervisionKnown: true}
}

// macApplications is a Mac's list of count apps, each with the fields a Mac
// sends, with the BrewMDM agent last.
func macApplications(count int) []map[string]any {
	apps := make([]map[string]any, 0, count)
	for index := range count - 1 {
		apps = append(apps, map[string]any{"Identifier": fmt.Sprintf("com.example.app%d", index), "Name": fmt.Sprintf("App %d", index), "ShortVersion": "1.0", "Version": "100", "BundleSize": int64(1024), "Installing": false})
	}
	return append(apps, map[string]any{"Identifier": "app.brewmdm.app", "Name": "BrewMDM", "ShortVersion": "1.0", "Version": "100", "BundleSize": int64(1024), "Installing": false})
}

// #4545 AC1: a Mac's list is stored whole, so an app that comes last is kept.
func TestMacInstalledApplicationsKeepTheWholeList(t *testing.T) {
	facts, err := ProjectForTarget("InstalledApplicationList", installedApplicationsReply(t, macApplications(400)...), macInventoryTarget())
	if err != nil {
		t.Fatal(err)
	}
	identifiers := map[any]bool{}
	for _, fact := range facts {
		if strings.HasSuffix(fact.Path, "/Identifier") {
			identifiers[fact.Value] = true
		}
	}
	if !identifiers["app.brewmdm.app"] {
		t.Fatalf("the agent is missing: %d of 400 apps kept in %d facts", len(identifiers), len(facts))
	}
	if len(identifiers) != 400 || len(facts) != 400*6 {
		t.Fatalf("kept %d apps in %d facts, want 400 apps in %d", len(identifiers), len(facts), 400*6)
	}
}
