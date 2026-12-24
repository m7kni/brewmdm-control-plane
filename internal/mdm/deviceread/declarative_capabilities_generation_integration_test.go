package deviceread

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// ddm_client_capabilities is written by a status report and survives a wipe and
// re-enrolment, just as the retained status facts do. The device tab must show
// capabilities only while the report that advertised them belongs to the device
// channel's current authentication generation; an earlier generation reads as
// not reported. The console parser requires manifestWithheld to equal
// (capabilities != advertised && assignedCount > 0 && the manifest lists
// nothing), so the flag follows the shown value and what the device is served,
// and hiding never produces a response the console rejects.
func TestDeclarativeReadHidesEarlierGenerationClientCapabilities(t *testing.T) {
	t.Parallel()
	harness := startDeviceReadHarness(t)
	ctx := context.Background()
	deviceID, enrolmentID := "declarative-read-capabilities-device", uuid.New()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := harness.ApplicationPool().Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO mdm_devices (device_channel_id,operating_system,os_version,platform,model_family,authentication_generation) VALUES ($1,'macOS','26.0','macos','Mac',gen_random_uuid())`, deviceID)
	exec(`INSERT INTO mdm_enrolments (id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised) VALUES ($1,$2,$2,'device','topic','magic','aa',true,1,true)`, enrolmentID, deviceID)
	exec(`INSERT INTO mdm_declarations (id,declaration_class,declaration_type,identifier) VALUES (gen_random_uuid(),'activation','com.apple.activation.simple','com.example.capabilities')`)
	exec(`INSERT INTO mdm_declaration_assignments (id,declaration_id,enrolment_id) SELECT gen_random_uuid(),id,$1 FROM mdm_declarations`, enrolmentID)
	capabilities := `{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":[],"assets":[],"management":[]},"status-items":[]}}`
	// report writes one report in the device's current generation and the way a
	// status ingest does: the advertised capabilities land on the enrolment and the
	// client-capabilities fact is retained against the report that carried them.
	report := func(digest string, withCapabilityFact bool) {
		t.Helper()
		reportID := uuid.New()
		exec(`INSERT INTO mdm_declaration_status_reports (id,enrolment_id,report,report_digest,authentication_generation) VALUES ($1,$2,'{"Errors":[],"StatusItems":{}}'::jsonb,decode(repeat($3,32),'hex'),(SELECT authentication_generation FROM mdm_devices WHERE device_channel_id=$4))`, reportID, enrolmentID, digest, deviceID)
		if withCapabilityFact {
			exec(`DELETE FROM mdm_declaration_status_facts WHERE enrolment_id=$1 AND path='management.client-capabilities'`, enrolmentID)
			exec(`INSERT INTO mdm_declaration_status_facts (enrolment_id,status_item,path,value,observed_at,report_id) VALUES ($1,'management.client-capabilities','management.client-capabilities',$2::jsonb,clock_timestamp(),$3)`, enrolmentID, capabilities, reportID)
			exec(`UPDATE mdm_enrolments SET ddm_client_capabilities=$2::jsonb WHERE id=$1`, enrolmentID, capabilities)
		}
	}
	read := func() MDMDeclarativeChannel {
		t.Helper()
		var result MDMDeclarative
		if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
			var err error
			result, err = readMDMDeclarative(ctx, tx, deviceID, 10)
			return err
		}); err != nil || len(result.Channels) != 1 {
			t.Fatalf("read: %v %#v", err, result)
		}
		return result.Channels[0]
	}
	expect := func(label, state string, withheld bool) {
		t.Helper()
		channel := read()
		if channel.Capabilities != state || channel.ManifestWithheld != withheld {
			t.Fatalf("%s: capabilities=%q manifestWithheld=%v, want %q %v", label, channel.Capabilities, channel.ManifestWithheld, state, withheld)
		}
	}

	expect("never reported", "not-reported", true)

	report("aa", true)
	expect("current generation", "advertised", false)

	exec(`UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, deviceID)
	expect("after wipe and re-enrolment", "not-reported", true)

	report("bb", false)
	expect("a new-generation report without capabilities", "not-reported", true)

	report("cc", true)
	expect("capabilities advertised in the new generation", "advertised", false)

	exec(`UPDATE mdm_devices SET authentication_generation=NULL WHERE device_channel_id=$1`, deviceID)
	expect("device generation unproven", "not-reported", true)

	// The last evaluated manifest is what the device is served until it reports.
	stored := `{"Declarations":{"Activations":[{"Identifier":"com.example.capabilities","ServerToken":"one"}],"Assets":[],"Configurations":[],"Management":[]},"DeclarationsToken":"` + strings.Repeat("a", 64) + `"}`
	exec(`INSERT INTO mdm_enrolment_declaration_manifests (enrolment_id,declarations_token,manifest,manifest_generation) VALUES ($1,$2,$3::jsonb,1)`, enrolmentID, strings.Repeat("a", 64), stored)
	expect("unproven with a manifest that is served", "not-reported", false)
	if declarations := read().Declarations; len(declarations) != 1 || declarations[0].State != "pending" {
		t.Fatalf("served manifest shows declarations %#v", declarations)
	}
	exec(`UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, deviceID)
	expect("re-enrolled with a manifest that is served", "not-reported", false)
	exec(`UPDATE mdm_enrolment_declaration_manifests SET manifest=jsonb_set($2::jsonb,'{Declarations,Activations}','[]') WHERE enrolment_id=$1`, enrolmentID, stored)
	expect("re-enrolled with an empty manifest", "not-reported", true)
}
