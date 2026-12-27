//go:build !no_testdb

package command

import (
	"bytes"
	"context"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/micromdm/plist"
)

func TestDeviceInformationProjectsMacProfileTargetAndPreservesOtherFacts(t *testing.T) {
	t.Parallel()
	harness := startCommandSchema(t)
	ctx := context.Background()
	enrolment := seedQueueEnrolment(ctx, t, harness, "native-mac")
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET serial_number='existing-serial', hardware_udid='existing-hardware', apple_silicon=true, authentication_generation=gen_random_uuid() WHERE device_channel_id='native-mac'`); err != nil {
		t.Fatal(err)
	}
	queue := NewPostgresQueue(harness.ApplicationPool())
	commandID := enqueueInformationCommand(t, queue, enrolment, "DeviceInformation")
	result := informationResult(t, commandID, "native-mac", "Acknowledged", "VirtualMac2,1", "26.6.2")
	if _, err := queue.ReportAndNext(ctx, enrolment, result); err != nil {
		t.Fatal(err)
	}
	var system, version, model, serial, hardware string
	var silicon bool
	err := harness.ApplicationPool().QueryRow(ctx, `SELECT COALESCE(operating_system,''), COALESCE(os_version,''), COALESCE(model_identifier,''), serial_number, hardware_udid, apple_silicon FROM mdm_devices WHERE device_channel_id='native-mac'`).Scan(&system, &version, &model, &serial, &hardware, &silicon)
	if err != nil || system != "macOS" || version != "26.6.2" || model != "VirtualMac2,1" || serial != "existing-serial" || hardware != "existing-hardware" || !silicon {
		t.Fatalf("projected target = %q %q %q, preserved facts = %q %q %v, error = %v", system, version, model, serial, hardware, silicon, err)
	}

	var observedAt time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT o.observed_at FROM mdm_device_os_observations o JOIN mdm_devices d USING(device_channel_id) JOIN mdm_commands c ON c.id=o.source_id WHERE d.device_channel_id='native-mac' AND o.os_version=d.os_version AND o.authentication_generation=d.authentication_generation AND o.source_kind='device_information' AND c.command_uuid=$1`, commandID).Scan(&observedAt); err != nil || observedAt.After(time.Now()) {
		t.Fatalf("accepted DeviceInformation lacks bound server witness: %v, %v", observedAt, err)
	}
	// A cached acknowledgement cannot roll a newer observation back.
	newCommand := enqueueInformationCommand(t, queue, enrolment, "DeviceInformation")
	if _, err := queue.ReportAndNext(ctx, enrolment, informationResult(t, newCommand, "native-mac", "Acknowledged", "VirtualMac2,1", "26.6.3")); err != nil {
		t.Fatal(err)
	}
	var newerWitness string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT row_to_json(o)::text FROM mdm_device_os_observations o WHERE device_channel_id='native-mac'`).Scan(&newerWitness); err != nil {
		t.Fatal(err)
	}
	if _, err := queue.ReportAndNext(ctx, enrolment, result); err != nil {
		t.Fatal(err)
	}
	var replayWitness string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT row_to_json(o)::text FROM mdm_device_os_observations o WHERE device_channel_id='native-mac'`).Scan(&replayWitness); err != nil || replayWitness != newerWitness {
		t.Fatalf("cached reply renewed witness: before=%s after=%s err=%v", newerWitness, replayWitness, err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT os_version FROM mdm_devices WHERE device_channel_id='native-mac'`).Scan(&version); err != nil || version != "26.6.3" {
		t.Fatalf("version after cached acknowledgement = %q, %v", version, err)
	}
	// An actually new matched response can renew even an equal-valued version.
	equalCommand := enqueueInformationCommand(t, queue, enrolment, "DeviceInformation")
	if _, err := queue.ReportAndNext(ctx, enrolment, informationResult(t, equalCommand, "native-mac", "Acknowledged", "VirtualMac2,1", "26.6.3")); err != nil {
		t.Fatal(err)
	}
	var equalSource string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT c.command_uuid FROM mdm_device_os_observations o JOIN mdm_commands c ON c.id=o.source_id WHERE o.device_channel_id='native-mac'`).Scan(&equalSource); err != nil || equalSource != equalCommand {
		t.Fatalf("new equal-valued response did not own witness: %q err=%v", equalSource, err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT row_to_json(o)::text FROM mdm_device_os_observations o WHERE device_channel_id='native-mac'`).Scan(&newerWitness); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		fields                                map[string]any
		platform, family, identifier, version string
	}{
		{map[string]any{"ProductName": "VirtualMac2,1"}, "macos", "Mac", "VirtualMac2,1", "26.6.3"},
		{map[string]any{"ProductName": "iPhone16,2"}, "ios", "iPhone", "iPhone16,2", ""},
		{map[string]any{"ProductName": "AppleTV14,1", "Model": "MN873LL/A", "OSVersion": "27.0"}, "tvos", "Apple TV", "AppleTV14,1", "27.0"},
		{map[string]any{"ProductName": "Watch7,1", "OSVersion": "27.0"}, "watchos", "Apple Watch", "Watch7,1", "27.0"},
		{map[string]any{"ProductName": "RealityDevice14,1", "OSVersion": "27.0"}, "visionos", "Apple Vision", "RealityDevice14,1", "27.0"},
		{map[string]any{"ProductName": "iPhone17,1", "OSVersion": "malformed", "IsSupervised": true}, "ios", "iPhone", "iPhone17,1", ""},
		{map[string]any{"OSVersion": "18.2"}, "ios", "iPhone", "iPhone17,1", "18.2"},
		{map[string]any{"ProductName": "", "Model": "VirtualMac2,1", "OSVersion": "26.0"}, "", "", "iPhone17,1", ""},
		{map[string]any{"ProductName": "iPhone17,1"}, "ios", "iPhone", "iPhone17,1", ""},
		{map[string]any{"ProductName": "iPhone17,1", "OSVersion": "18.3"}, "ios", "iPhone", "iPhone17,1", "18.3"},
	} {
		commandID := enqueueInformationCommand(t, queue, enrolment, "DeviceInformation")
		tc.fields["UDID"] = "native-mac"
		raw, err := plist.Marshal(map[string]any{"CommandUUID": commandID, "UDID": "native-mac", "Status": "Acknowledged", "QueryResponses": tc.fields})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := queue.ReportAndNext(ctx, enrolment, Result{CommandUUID: commandID, Status: "Acknowledged", Raw: raw}); err != nil {
			t.Fatal(err)
		}
		var p, f, identifier, version string
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT COALESCE(platform,''),COALESCE(model_family,''),COALESCE(model_identifier,''),COALESCE(os_version,'') FROM mdm_devices WHERE device_channel_id='native-mac'`).Scan(&p, &f, &identifier, &version); err != nil || p != tc.platform || f != tc.family || identifier != tc.identifier || version != tc.version {
			t.Errorf("DeviceInformation fields=%+v tuple=%q/%q/%q/%q want=%q/%q/%q/%q err=%v", tc.fields, p, f, identifier, version, tc.platform, tc.family, tc.identifier, tc.version, err)
		}
		var witnessVersion *string
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT os_version FROM mdm_device_os_observations WHERE device_channel_id='native-mac')`).Scan(&witnessVersion); err != nil {
			t.Fatal(err)
		}
		if tc.version == "" && witnessVersion != nil || tc.version != "" && (witnessVersion == nil || *witnessVersion != tc.version) {
			t.Fatalf("fields=%v witness=%v want=%q", tc.fields, witnessVersion, tc.version)
		}
		if _, supplied := tc.fields["OSVersion"]; !supplied && tc.version != "" {
			var retained string
			if err := harness.ApplicationPool().QueryRow(ctx, `SELECT row_to_json(o)::text FROM mdm_device_os_observations o WHERE device_channel_id='native-mac'`).Scan(&retained); err != nil || retained != newerWitness {
				t.Fatalf("identity-only reply renewed witness: %s err=%v", retained, err)
			}
		}
		if tc.fields["IsSupervised"] == true {
			var supervised bool
			if err := harness.ApplicationPool().QueryRow(ctx, `SELECT supervised FROM mdm_enrolments WHERE id=$1`, enrolment).Scan(&supervised); err != nil || !supervised {
				t.Errorf("supervision wrongly depended on version usability: %v err=%v", supervised, err)
			}
		}
	}
}

// Constructed from the pinned Apple DeviceInformation schema/example, not a device recording.
func TestDeviceInformationProjectsIPhoneProductName(t *testing.T) {
	t.Parallel()
	harness := startCommandSchema(t)
	ctx := context.Background()
	enrolment := seedQueueEnrolment(ctx, t, harness, "native-iphone")
	queue := NewPostgresQueue(harness.ApplicationPool())
	commandID := enqueueInformationCommand(t, queue, enrolment, "DeviceInformation")
	raw, err := os.ReadFile("testdata/ios-device-information.plist")
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.ReplaceAll(raw, []byte("CONSTRUCTED-COMMAND-UUID"), []byte(commandID))
	if _, err := queue.ReportAndNext(ctx, enrolment, Result{CommandUUID: commandID, Status: "Acknowledged", Raw: raw}); err != nil {
		t.Fatal(err)
	}
	var system, version, model string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT COALESCE(operating_system,''),COALESCE(os_version,''),COALESCE(model_identifier,'') FROM mdm_devices WHERE device_channel_id='native-iphone'`).Scan(&system, &version, &model); err != nil {
		t.Fatal(err)
	}
	if system != "iOS" || version != "18.0" || model != "iPhone16,2" {
		t.Fatalf("iPhone target = %q %q %q", system, version, model)
	}
}

func TestDeviceInformationIgnoresUnrelatedOrIncompleteReplies(t *testing.T) {
	t.Parallel()
	harness := startCommandSchema(t)
	ctx := context.Background()
	queue := NewPostgresQueue(harness.ApplicationPool())
	for _, tc := range []struct{ name, request, status, model, version string }{
		{"different-command", "ProfileList", "Acknowledged", "VirtualMac2,1", "26.6.2"},
		{"command-error", "DeviceInformation", "Error", "VirtualMac2,1", "26.6.2"},
		{"missing-model", "DeviceInformation", "Acknowledged", "", "26.6.2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			enrolment := seedQueueEnrolment(ctx, t, harness, tc.name)
			commandID := enqueueInformationCommand(t, queue, enrolment, tc.request)
			if _, err := queue.ReportAndNext(ctx, enrolment, informationResult(t, commandID, tc.name, tc.status, tc.model, tc.version)); err != nil {
				t.Fatal(err)
			}
			var untouched bool
			if err := harness.ApplicationPool().QueryRow(ctx, `SELECT operating_system IS NULL AND os_version IS NULL AND model_identifier IS NULL FROM mdm_devices WHERE device_channel_id=$1`, tc.name).Scan(&untouched); err != nil || !untouched {
				t.Fatalf("unrelated or incomplete reply changed target: untouched=%v error=%v", untouched, err)
			}
		})
	}
}

func TestDeviceInformationCannotProjectFromUserChannelOrForeignUDID(t *testing.T) {
	t.Parallel()
	harness := startCommandSchema(t)
	ctx := context.Background()
	device := seedQueueEnrolment(ctx, t, harness, "target-mac")
	user := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_users (user_channel_id,device_channel_id) VALUES ('user','target-mac')`); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments (id,normalised_id,device_channel_id,user_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally) VALUES ($1,'target-mac:user','target-mac','user','user',true,'topic','magic','00',1)`, user); err != nil {
		t.Fatal(err)
	}
	queue := NewPostgresQueue(harness.ApplicationPool())
	for _, tc := range []struct {
		enrolment uuid.UUID
		udid      string
	}{{user, "target-mac"}, {device, "other-mac"}} {
		commandID := enqueueInformationCommand(t, queue, tc.enrolment, "DeviceInformation")
		if _, err := queue.ReportAndNext(ctx, tc.enrolment, informationResult(t, commandID, tc.udid, "Acknowledged", "VirtualMac2,1", "26.6.2")); err != nil {
			t.Fatal(err)
		}
	}
	var untouched bool
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT operating_system IS NULL AND os_version IS NULL AND model_identifier IS NULL FROM mdm_devices WHERE device_channel_id='target-mac'`).Scan(&untouched); err != nil || !untouched {
		t.Fatalf("untrusted channel changed target: untouched=%v error=%v", untouched, err)
	}
}

func TestDeviceInformationProjectsSupervisionAcrossEnrolments(t *testing.T) {
	t.Parallel()
	harness := startCommandSchema(t)
	ctx := context.Background()
	for _, tc := range []struct {
		name     string
		reported any
		initial  bool
		want     bool
	}{
		{name: "true", reported: true, initial: false, want: true},
		{name: "false", reported: false, initial: true, want: false},
		{name: "absent", reported: nil, initial: true, want: true},
		{name: "non-boolean", reported: "true", initial: true, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deviceID := "supervision-" + tc.name
			deviceEnrolment := seedQueueEnrolment(ctx, t, harness, deviceID)
			userChannelID := deviceID + "-user"
			userEnrolment := uuid.New()
			if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_users (user_channel_id, device_channel_id) VALUES ($1, $2)`, userChannelID, deviceID); err != nil {
				t.Fatal(err)
			}
			if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments (id, normalised_id, device_channel_id, user_channel_id, enrolment_type) VALUES ($1, $2, $3, $4, 'user')`, userEnrolment, deviceID+":"+userChannelID, deviceID, userChannelID); err != nil {
				t.Fatal(err)
			}
			if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET supervised=$1 WHERE device_channel_id=$2`, tc.initial, deviceID); err != nil {
				t.Fatal(err)
			}

			queue := NewPostgresQueue(harness.ApplicationPool())
			commandID := enqueueInformationCommand(t, queue, deviceEnrolment, "DeviceInformation")
			if _, err := queue.ReportAndNext(ctx, deviceEnrolment, informationResultWithSupervision(t, commandID, deviceID, "Acknowledged", "VirtualMac2,1", "26.6.2", tc.reported)); err != nil {
				t.Fatal(err)
			}

			var deviceSupervised, userSupervised pgtype.Bool
			if err := harness.ApplicationPool().QueryRow(ctx, `SELECT supervised FROM mdm_enrolments WHERE id=$1`, deviceEnrolment).Scan(&deviceSupervised); err != nil {
				t.Fatal(err)
			}
			if err := harness.ApplicationPool().QueryRow(ctx, `SELECT supervised FROM mdm_enrolments WHERE id=$1`, userEnrolment).Scan(&userSupervised); err != nil {
				t.Fatal(err)
			}
			if !deviceSupervised.Valid || deviceSupervised.Bool != tc.want || !userSupervised.Valid || userSupervised.Bool != tc.want {
				t.Fatalf("supervision device=%#v user=%#v, want %v on both enrolments", deviceSupervised, userSupervised, tc.want)
			}
		})
	}
}

func TestDeviceInformationProjectsAppleSilicon(t *testing.T) {
	t.Parallel()
	harness := startCommandSchema(t)
	ctx := context.Background()
	yes, no := true, false
	for _, tc := range []struct {
		name     string
		reported any
		initial  *bool
		want     *bool
	}{
		{name: "true", reported: true, initial: nil, want: &yes},
		{name: "false", reported: false, initial: &yes, want: &no},
		{name: "absent-unset", reported: nil, initial: nil, want: nil},
		{name: "absent-keeps-true", reported: nil, initial: &yes, want: &yes},
		{name: "absent-keeps-false", reported: nil, initial: &no, want: &no},
		{name: "non-boolean-ignored", reported: "true", initial: &no, want: &no},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deviceID := "apple-silicon-" + tc.name
			enrolment := seedQueueEnrolment(ctx, t, harness, deviceID)
			if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET apple_silicon=$1 WHERE device_channel_id=$2`, tc.initial, deviceID); err != nil {
				t.Fatal(err)
			}
			queue := NewPostgresQueue(harness.ApplicationPool())
			commandID := enqueueInformationCommand(t, queue, enrolment, "DeviceInformation")
			queryResponses := map[string]any{"UDID": deviceID, "Model": "MacBookPro18,2", "ProductName": "MacBookPro18,2", "OSVersion": "27.2"}
			if tc.reported != nil {
				queryResponses["IsAppleSilicon"] = tc.reported
			}
			raw, err := plist.Marshal(map[string]any{"CommandUUID": commandID, "UDID": deviceID, "Status": "Acknowledged", "QueryResponses": queryResponses})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := queue.ReportAndNext(ctx, enrolment, Result{CommandUUID: commandID, Status: "Acknowledged", Raw: raw}); err != nil {
				t.Fatal(err)
			}
			var got pgtype.Bool
			if err := harness.ApplicationPool().QueryRow(ctx, `SELECT apple_silicon FROM mdm_devices WHERE device_channel_id=$1`, deviceID).Scan(&got); err != nil {
				t.Fatal(err)
			}
			if tc.want == nil && got.Valid || tc.want != nil && (!got.Valid || got.Bool != *tc.want) {
				t.Fatalf("apple_silicon = %#v, want set=%v", got, tc.want != nil)
			}
		})
	}
}

func TestTokenUpdatePreservesDeviceInformationSupervisionWhenOmitted(t *testing.T) {
	t.Parallel()
	harness := startCommandSchema(t)
	ctx := context.Background()
	enrolmentID := seedQueueEnrolment(ctx, t, harness, "token-update-supervision")
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET supervised=true WHERE id=$1`, enrolmentID); err != nil {
		t.Fatal(err)
	}
	queries := mdmdb.New(harness.ApplicationPool())
	now := pgconv.Timestamptz(time.Now().UTC())
	if _, err := queries.UpsertMDMEnrolmentTokenUpdate(ctx, mdmdb.UpsertMDMEnrolmentTokenUpdateParams{
		ID: pgconv.UUID(enrolmentID), NormalisedID: "token-update-supervision", DeviceChannelID: "token-update-supervision",
		EnrolmentType: "device", Topic: pgtype.Text{String: "com.example.topic", Valid: true}, PushMagic: pgtype.Text{String: "magic", Valid: true}, TokenHex: pgtype.Text{String: "aa", Valid: true},
		LastSeenAt: now, AccessRights: []byte("[]"), ServerCapabilities: []byte("[]"), DdmClientCapabilities: []byte("{}"), UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	var supervised pgtype.Bool
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT supervised FROM mdm_enrolments WHERE id=$1`, enrolmentID).Scan(&supervised); err != nil {
		t.Fatal(err)
	}
	if !supervised.Valid || !supervised.Bool {
		t.Fatalf("TokenUpdate supervision = %#v, want true", supervised)
	}
}

func TestDeviceInformationRecordsUserEnrollmentReply(t *testing.T) {
	t.Parallel()
	harness := startCommandSchema(t)
	ctx := context.Background()
	queue := NewPostgresQueue(harness.ApplicationPool())
	read := func(t *testing.T, channel string, enrolment uuid.UUID) (platformName, identifier, version pgtype.Text, silicon, supervised pgtype.Bool) {
		t.Helper()
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT device.platform, device.model_identifier, device.os_version, device.apple_silicon, enrolment.supervised FROM mdm_devices device JOIN mdm_enrolments enrolment ON enrolment.device_channel_id = device.device_channel_id WHERE device.device_channel_id=$1 AND enrolment.id=$2`, channel, enrolment).Scan(&platformName, &identifier, &version, &silicon, &supervised); err != nil {
			t.Fatal(err)
		}
		return platformName, identifier, version, silicon, supervised
	}
	for _, tc := range []struct {
		name, platform, family, osName, product, wantPlatform string
		initial                                               pgtype.Bool
		reported                                              bool
		silicon                                               any
	}{
		{name: "ios-unknown-supervision-stays-unknown", platform: "ios", family: "iPhone", osName: "iOS", product: "iPhone12,1", wantPlatform: "ios", reported: true},
		{name: "ios-false-is-not-overwritten", platform: "ios", family: "iPhone", osName: "iOS", product: "iPhone12,1", wantPlatform: "ios", initial: pgtype.Bool{Valid: true}, reported: true},
		{name: "macos-true-is-not-overwritten", platform: "macos", family: "Mac", osName: "macOS", product: "VirtualMac2,1", wantPlatform: "macos", initial: pgtype.Bool{Bool: true, Valid: true}, reported: false, silicon: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			channel := "ue-info-" + tc.name
			enrolment := seedUserEnrollment(ctx, t, harness, channel, tc.platform, tc.family, tc.osName)
			if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET supervised=$2 WHERE id=$1`, enrolment, tc.initial); err != nil {
				t.Fatal(err)
			}
			commandID := enqueueInformationCommand(t, queue, enrolment, "DeviceInformation")
			responses := map[string]any{"ProductName": tc.product, "OSVersion": "27.1", "IsSupervised": tc.reported}
			if tc.silicon != nil {
				responses["IsAppleSilicon"] = tc.silicon
			}
			if _, err := queue.ReportAndNext(ctx, enrolment, identityResult(t, commandID, map[string]any{"EnrollmentID": channel}, responses)); err != nil {
				t.Fatal(err)
			}
			platformName, identifier, version, silicon, supervised := read(t, channel, enrolment)
			if platformName.String != tc.wantPlatform || identifier.String != tc.product || version.String != "27.1" {
				t.Fatalf("target = %#v %#v %#v, want %s %s 27.1", platformName, identifier, version, tc.wantPlatform, tc.product)
			}
			if tc.silicon != nil && (!silicon.Valid || !silicon.Bool) {
				t.Fatalf("apple silicon = %#v, want true", silicon)
			}
			if supervised != tc.initial {
				t.Fatalf("supervised = %#v, want untouched %#v", supervised, tc.initial)
			}
		})
	}
	for _, tc := range []struct {
		name     string
		identity func(channel string) map[string]any
	}{
		{"both-identifiers", func(channel string) map[string]any {
			return map[string]any{"UDID": channel, "EnrollmentID": channel}
		}},
		{"neither-identifier", func(string) map[string]any { return map[string]any{} }},
		{"foreign-enrollment-id", func(string) map[string]any { return map[string]any{"EnrollmentID": "another-channel"} }},
	} {
		t.Run("refuses-"+tc.name, func(t *testing.T) {
			channel := "ue-info-" + tc.name
			enrolment := seedUserEnrollment(ctx, t, harness, channel, "ios", "iPhone", "iOS")
			initial := pgtype.Bool{Bool: true, Valid: true}
			if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET supervised=$2 WHERE id=$1`, enrolment, initial); err != nil {
				t.Fatal(err)
			}
			commandID := enqueueInformationCommand(t, queue, enrolment, "DeviceInformation")
			responses := map[string]any{"ProductName": "iPhone12,1", "OSVersion": "27.1", "IsSupervised": false}
			if _, err := queue.ReportAndNext(ctx, enrolment, identityResult(t, commandID, tc.identity(channel), responses)); err != nil {
				t.Fatal(err)
			}
			_, identifier, version, _, supervised := read(t, channel, enrolment)
			if identifier.Valid || version.String != "27.0" || supervised != initial {
				t.Fatalf("refused reply changed state: identifier=%#v version=%#v supervised=%#v", identifier, version, supervised)
			}
		})
	}
}

// A constructed reply based on Apple's DeviceInformation schema. The same
// inventory reply may contain ADE setup account data for an organisation Mac,
// but never for a Mac enrolled by EnrollmentID.
func TestDeviceInformationUserEnrollmentDoesNotProjectADEAccountFacts(t *testing.T) {
	t.Parallel()
	h := startCommandSchema(t)
	ctx := t.Context()
	pool := h.ApplicationPool()
	queue := NewPostgresQueue(pool)
	const version = "27.1"
	const accountGUID = "b9f92410-ce21-44bc-a8c5-beb0df1ae5bd"
	for _, tc := range []struct {
		name           string
		userEnrollment bool
	}{
		{name: "fixed-user-enrollment", userEnrollment: true},
		{name: "ade-device"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var enrolment uuid.UUID
			identity := map[string]any{"UDID": tc.name}
			if tc.userEnrollment {
				enrolment = seedUserEnrollment(ctx, t, h, tc.name, "macos", "Mac", "macOS")
				identity = map[string]any{"EnrollmentID": tc.name}
				if _, err := pool.Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_kind,rights_mask) VALUES($1,'fixed-user-enrollment',0)`, enrolment); err != nil {
					t.Fatal(err)
				}
			} else {
				enrolment = seedQueueEnrolment(ctx, t, h, tc.name)
				if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_enrolments SET ade=true,supervised=true WHERE id=$1`, enrolment); err != nil {
					t.Fatal(err)
				}
				if _, err := pool.Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, enrolment); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := pool.Exec(ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, tc.name); err != nil {
				t.Fatal(err)
			}
			id := enqueueInformationCommand(t, queue, enrolment, "DeviceInformation")
			response := identityResult(t, id, identity, map[string]any{
				"OSVersion": version, "ProductName": "VirtualMac2,1",
				"AutoSetupAdminAccounts": []any{map[string]any{"GUID": accountGUID, "shortName": "fixture-admin"}},
			})
			if _, err := queue.ReportAndNext(ctx, enrolment, response); err != nil {
				t.Fatal(err)
			}
			var observedVersion, guid, shortName pgtype.Text
			err := pool.QueryRow(ctx, `SELECT
 max(f.value #>> '{}') FILTER (WHERE f.path='DeviceInformation/QueryResponses/OSVersion'),
 max(f.value #>> '{}') FILTER (WHERE f.path='DeviceInformation/QueryResponses/AutoSetupAdminAccounts/0/GUID'),
 max(f.value #>> '{}') FILTER (WHERE f.path='DeviceInformation/QueryResponses/AutoSetupAdminAccounts/0/shortName')
 FROM mdm_inventory_facts f JOIN mdm_commands c ON c.id=f.command_id
 WHERE f.enrolment_id=$1 AND c.command_uuid=$2`, enrolment, id).Scan(&observedVersion, &guid, &shortName)
			if err != nil || !observedVersion.Valid || observedVersion.String != version {
				t.Fatalf("ordinary OS observation = %#v, want %q: %v", observedVersion, version, err)
			}
			if tc.userEnrollment && (guid.Valid || shortName.Valid) {
				t.Fatal("User Enrollment projected forbidden ADE account facts")
			}
			if !tc.userEnrollment && (!guid.Valid || guid.String != accountGUID || !shortName.Valid || shortName.String != "fixture-admin") {
				t.Fatalf("ADE device account = %#v / %#v, want the reported account", guid, shortName)
			}
		})
	}
}

// identityResult builds an acknowledged reply whose top level carries exactly
// the given identity keys.
func identityResult(t *testing.T, id string, identity, responses map[string]any) Result {
	t.Helper()
	body := map[string]any{"CommandUUID": id, "Status": "Acknowledged", "QueryResponses": responses}
	for key, value := range identity {
		body[key] = value
	}
	raw, err := plist.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return Result{CommandUUID: id, Status: "Acknowledged", Raw: raw}
}

func enqueueInformationCommand(t *testing.T, queue *PostgresQueue, enrolment uuid.UUID, requestType string) string {
	t.Helper()
	id := uuid.NewString()
	if err := queue.Enqueue(context.Background(), commandorigin.Automatic("fixture"), QueueCommand{EnrolmentID: enrolment, UUID: id, RequestType: requestType, Raw: []byte("queued-command"), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if reply, err := queue.ReportAndNext(context.Background(), enrolment, Result{Status: "Idle"}); err != nil || reply.Command == nil || reply.Command.UUID != id {
		t.Fatalf("send command = %#v, %v", reply.Command, err)
	}
	return id
}

func informationResult(t *testing.T, id, udid, status, model, version string) Result {
	return informationResultWithSupervision(t, id, udid, status, model, version, nil)
}

func informationResultWithSupervision(t *testing.T, id, udid, status, model, version string, supervision any) Result {
	t.Helper()
	queryResponses := map[string]any{"UDID": udid, "Model": model, "ProductName": model, "OSVersion": version}
	if supervision != nil {
		queryResponses["IsSupervised"] = supervision
	}
	raw, err := plist.Marshal(map[string]any{
		"CommandUUID": id, "UDID": udid, "Status": status,
		"QueryResponses": queryResponses,
	})
	if err != nil {
		t.Fatal(err)
	}
	return Result{CommandUUID: id, Status: status, Raw: raw}
}
