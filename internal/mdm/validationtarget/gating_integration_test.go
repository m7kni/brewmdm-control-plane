package validationtarget_test

import (
	"context"
	"io/fs"
	"os"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestGeneratedGatesUseIndependentPersistedTargetFacts(t *testing.T) {
	ctx := context.Background()
	root := os.DirFS("../../../db/schema")
	names, err := fs.Glob(root, "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	files := fstest.MapFS{}
	for _, name := range names {
		raw, err := fs.ReadFile(root, name)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = &fstest.MapFile{Data: raw}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	for _, tc := range []struct {
		name, platform, family, channel string
		supervised                      any
		ade, shared                     bool
		kind                            schema.Family
		item, path, reason              string
	}{
		{"unknown lost mode", "ios", "iPhone", "device", nil, false, false, schema.FamilyCommand, "EnableLostMode", "", "requires known supervision"},
		{"unsupervised lost mode", "ios", "iPhone", "device", false, false, false, schema.FamilyCommand, "EnableLostMode", "", "requires supervision"},
		{"supervised non ADE lost mode", "ios", "iPhone", "device", true, false, false, schema.FamilyCommand, "EnableLostMode", "", ""},
		{"ADE does not supply supervision", "ios", "iPhone", "device", nil, true, false, schema.FamilyCommand, "EnableLostMode", "", "requires known supervision"},
		{"unsupervised restart", "ios", "iPad", "device", false, false, false, schema.FamilyCommand, "RestartDevice", "", "requires supervision"},
		{"supervised restart", "ios", "iPad", "device", true, false, false, schema.FamilyCommand, "RestartDevice", "", ""},
		{"unsupervised device name", "ios", "iPhone", "device", false, false, false, schema.FamilyCommand, "Settings", "Settings.DeviceName", "requires supervision"},
		{"supervised device name", "ios", "iPhone", "device", true, false, false, schema.FamilyCommand, "Settings", "Settings.DeviceName", ""},
		{"unsupervised app installation", "ios", "iPhone", "device", false, false, false, schema.FamilyProfile, "com.apple.applicationaccess", "allowAppInstallation", "requires supervision"},
		{"supervised app installation", "ios", "iPhone", "device", true, false, false, schema.FamilyProfile, "com.apple.applicationaccess", "allowAppInstallation", ""},
		{"non ADE Mac supervision only", "macos", "Mac", "device", true, false, false, schema.FamilyProfile, "com.apple.applicationaccess", "allowContentCaching", ""},
		{"non ADE Mac command refused", "macos", "Mac", "device", true, false, false, schema.FamilyCommand, "DeviceConfigured", "", "requires Automated Device Enrollment (ADE)"},
		{"ADE Mac command allowed", "macos", "Mac", "device", true, true, false, schema.FamilyCommand, "DeviceConfigured", "", ""},
		{"non ADE Mac key refused", "macos", "Mac", "device", true, false, false, schema.FamilyProfile, "com.apple.MCX.FileVault2", "ForceEnableInSetupAssistant", "requires Automated Device Enrollment (ADE)"},
		{"ADE Mac key allowed", "macos", "Mac", "device", true, true, false, schema.FamilyProfile, "com.apple.MCX.FileVault2", "ForceEnableInSetupAssistant", ""},
		{"ordinary passcode", "ios", "iPad", "device", true, false, false, schema.FamilyDeclaration, "com.apple.configuration.passcode.settings", "", ""},
		{"Shared iPad system passcode", "ios", "iPad", "device", true, false, true, schema.FamilyDeclaration, "com.apple.configuration.passcode.settings", "", "Shared iPad system scope"},
		{"Shared iPad user passcode", "ios", "iPad", "user", true, false, true, schema.FamilyDeclaration, "com.apple.configuration.passcode.settings", "", "Shared iPad user scope"},
		{"Shared iPad lost mode device", "ios", "iPad", "device", true, false, true, schema.FamilyCommand, "EnableLostMode", "", ""},
		{"Shared iPad lost mode user", "ios", "iPad", "user", true, false, true, schema.FamilyCommand, "EnableLostMode", "", "Shared iPad user channel"},
		{"Shared iPad user scope widening", "ios", "iPad", "user", true, false, true, schema.FamilyStatusItem, "management.declarations", "", ""},
		{"Shared iPad forbidden", "ios", "iPad", "device", true, false, true, schema.FamilyProfile, "com.apple.sso", "", "forbids Shared iPad"},
		{"Shared iPad required", "ios", "iPad", "device", true, false, false, schema.FamilyCommand, "SecurityInfo", "response.SecurityInfo.AutoLockTime", "requires Shared iPad"},
		{"Shared iPad ignored", "ios", "iPad", "device", true, false, true, schema.FamilyCommand, "DeviceLock", "Message", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := uuid.New()
			device := id.String()
			// Only fixture seeding uses the migration role: production app flag
			// writers remain parked and their UPDATE grants remain absent.
			if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,os_version,shared_ipad) VALUES($1,$2,$3,'27.0',$4)`, device, tc.platform, tc.family, tc.shared); err != nil {
				t.Fatal(err)
			}
			normalised, enrollment := device, "device"
			var user any
			if tc.channel == "user" {
				user = "fixture-user-" + device
				normalised += ":" + user.(string)
				enrollment = "shared-ipad"
				if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_users(user_channel_id,device_channel_id) VALUES($1,$2)`, user, device); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,user_channel_id,enrolment_type,supervised,ade) VALUES($1,$2,$3,$4,$5,$6,$7)`, id, normalised, device, user, enrollment, tc.supervised, tc.ade); err != nil {
				t.Fatal(err)
			}
			target, err := validationtarget.Read(ctx, mdmdb.New(h.ApplicationPool()), id)
			if err != nil {
				t.Fatal(err)
			}
			if target.SupervisionKnown != (tc.supervised != nil) || target.Supervised != (tc.supervised == true) || target.ADE != tc.ade || target.SharedIPad != tc.shared || target.Channel != tc.channel {
				t.Fatalf("persisted facts changed: target=%+v case=%+v", target, tc)
			}
			err = schema.ValidateKey(tc.kind, tc.item, tc.path, target)
			if tc.reason == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("got %v, want reason %q for persisted target %+v", err, tc.reason, target)
			}
		})
	}
}
