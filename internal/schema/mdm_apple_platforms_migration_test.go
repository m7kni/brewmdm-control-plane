package schema_test

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

// The Apple platform step (#1722) is found by what it does, so renumbering it
// does not change this test. Upgrading a populated predecessor keeps every
// device and its derived target, admits exactly the new platform and family
// pairs, and equals a fresh install.
func TestMDMApplePlatformsMigrationKeepsDevicesAndAdmitsOnlyCompletePairs(t *testing.T) {
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool {
		return strings.Contains(string(step.SQL), "platform IN ('macos','ios','tvos','watchos','visionos')")
	})
	if index < 0 {
		t.Fatal("the Apple platform migration is missing")
	}
	ctx := t.Context()
	h := startEmptyParallel(t)
	predecessor := fingerprinttest.SnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, predecessor)
	migration, app := h.MigrationPool(), h.ApplicationPool()

	enrolments := map[string]uuid.UUID{"mac": uuid.New(), "phone": uuid.New(), "unclassified": uuid.New()}
	for _, device := range []struct {
		channel, platform, family string
	}{{"mac", "macos", "Mac"}, {"phone", "ios", "iPhone"}, {"unclassified", "", ""}} {
		if _, err := migration.Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,model_identifier,os_version) VALUES($1,NULLIF($2,''),NULLIF($3,''),'AppleTV14,1','26.0')`, device.channel, device.platform, device.family); err != nil {
			t.Fatal(err)
		}
		if _, err := migration.Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally) VALUES($1,$2,$2,'device','topic','magic','aa',true,1)`, enrolments[device.channel], device.channel); err != nil {
			t.Fatal(err)
		}
	}
	const (
		devices = `SELECT jsonb_agg(to_jsonb(d) ORDER BY d.device_channel_id)::text FROM mdm_devices d`
		targets = `SELECT jsonb_agg(to_jsonb(v) ORDER BY v.enrolment_id)::text FROM mdm_enrolment_validation_target v`
	)
	var devicesBefore, targetsBefore, devicesAfter, targetsAfter string
	if err := migration.QueryRow(ctx, devices).Scan(&devicesBefore); err != nil {
		t.Fatal(err)
	}
	if err := migration.QueryRow(ctx, targets).Scan(&targetsBefore); err != nil {
		t.Fatal(err)
	}
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if got := fingerprinttest.CatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("upgraded catalog differs from a fresh schema")
	}
	if err := migration.QueryRow(ctx, devices).Scan(&devicesAfter); err != nil || devicesAfter != devicesBefore {
		t.Fatalf("devices became %s, %v; want %s", devicesAfter, err, devicesBefore)
	}
	// The application still reads the replaced view.
	if err := app.QueryRow(ctx, targets).Scan(&targetsAfter); err != nil || targetsAfter != targetsBefore {
		t.Fatalf("targets became %s, %v; want %s", targetsAfter, err, targetsBefore)
	}
	for _, pair := range [][3]string{{"tvos", "Apple TV", "tvOS"}, {"watchos", "Apple Watch", "watchOS"}, {"visionos", "Apple Vision", "visionOS"}} {
		if _, err := app.Exec(ctx, `UPDATE mdm_devices SET platform=$1,model_family=$2 WHERE device_channel_id='unclassified'`, pair[0], pair[1]); err != nil {
			t.Fatalf("%v refused: %v", pair, err)
		}
		var operatingSystem, version string
		if err := app.QueryRow(ctx, `SELECT operating_system,os_version FROM mdm_enrolment_validation_target WHERE enrolment_id=$1`, enrolments["unclassified"]).Scan(&operatingSystem, &version); err != nil || operatingSystem != pair[2] || version != "26.0" {
			t.Fatalf("%s target = %q %q, %v", pair[0], operatingSystem, version, err)
		}
	}
	for _, bad := range []string{
		"platform='tvos',model_family='iPhone'", "platform='ios',model_family='Apple TV'", "platform='tvos',model_family=NULL", "platform=NULL,model_family='Apple Watch'",
		"platform='watchos',model_family='Apple Vision'", "platform='audioos',model_family='Apple TV'", "platform='visionos',model_family='Vision'",
	} {
		if _, err := app.Exec(ctx, "UPDATE mdm_devices SET "+bad+" WHERE device_channel_id='unclassified'"); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}
