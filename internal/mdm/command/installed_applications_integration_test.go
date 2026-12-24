//go:build !no_testdb

package command

import (
	"context"
	"fmt"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/micromdm/plist"
)

// BMC-0439 AC2: an acknowledged iPhone InstalledApplicationList reply is
// stored, in the authenticated command-result transaction, as one envelope
// holding every app, managed and unmanaged. A later reply replaces it whole.
// Schema-shaped synthetic replies, not device recordings.
func TestIPhoneInstalledApplicationsAcknowledgementStoresTheWholeList(t *testing.T) {
	t.Parallel()
	harness := startCommandSchema(t)
	ctx := context.Background()
	enrolment := seedQueueEnrolment(ctx, t, harness, "apps-iphone")
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET platform='ios',model_family='iPhone',operating_system='iOS',os_version='26.0' WHERE device_channel_id='apps-iphone'`); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET supervised=true WHERE id=$1`, enrolment); err != nil {
		t.Fatal(err)
	}
	queue := NewPostgresQueue(harness.ApplicationPool())
	acknowledge := func(apps []any) {
		t.Helper()
		commandID := enqueueInformationCommand(t, queue, enrolment, "InstalledApplicationList")
		raw, err := plist.Marshal(map[string]any{"CommandUUID": commandID, "UDID": "apps-iphone", "Status": "Acknowledged", "InstalledApplicationList": apps})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := queue.ReportAndNext(ctx, enrolment, Result{CommandUUID: commandID, Status: "Acknowledged", Raw: raw}); err != nil {
			t.Fatal(err)
		}
	}
	stored := func() inventory.InstalledApplications {
		t.Helper()
		var count int
		var raw []byte
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) OVER (), value::text FROM mdm_inventory_facts WHERE enrolment_id=$1 AND request_type='InstalledApplicationList'`, enrolment).Scan(&count, &raw); err != nil || count != 1 {
			t.Fatalf("stored rows=%d err=%v", count, err)
		}
		document, err := inventory.DecodeInstalledApplications(raw)
		if err != nil {
			t.Fatalf("stored envelope %s: %v", raw, err)
		}
		return document
	}
	acknowledge([]any{
		map[string]any{"Identifier": "com.example.managed", "Name": "Managed", "ShortVersion": "1.0", "Source": "Declarative Device Management"},
		map[string]any{"Identifier": "com.example.unmanaged", "Name": "Unmanaged", "ShortVersion": "3.2", "AppStoreVendable": true},
	})
	first := stored()
	if first.State != "reported" || len(first.Items) != 2 || first.Items[1]["Identifier"] != "com.example.unmanaged" || first.Items[1]["AppStoreVendable"] != true {
		t.Fatalf("first list = %+v", first)
	}
	acknowledge([]any{map[string]any{"Identifier": "com.example.only"}})
	second := stored()
	if second.State != "reported" || len(second.Items) != 1 || second.Items[0]["Identifier"] != "com.example.only" {
		t.Fatalf("replacement list = %+v", second)
	}
}

// #4545 AC1 and AC3: a Mac's acknowledged list is stored whole, and the app
// inventory that advisories read from it holds every app.
func TestMacInstalledApplicationsAcknowledgementStoresTheWholeList(t *testing.T) {
	t.Parallel()
	harness := startCommandSchema(t)
	ctx := context.Background()
	enrolment := seedQueueEnrolment(ctx, t, harness, "apps-mac")
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET platform='macos',model_family='Mac',operating_system='macOS',os_version='26.0' WHERE device_channel_id='apps-mac'`); err != nil {
		t.Fatal(err)
	}
	queue := NewPostgresQueue(harness.ApplicationPool())
	acknowledge := func(count int) {
		t.Helper()
		apps := make([]any, 0, count)
		for index := range count {
			apps = append(apps, map[string]any{"Identifier": fmt.Sprintf("com.example.app%d", index), "Name": "App", "ShortVersion": "1.0", "Version": "100", "BundleSize": 1024, "Installing": false})
		}
		commandID := enqueueInformationCommand(t, queue, enrolment, "InstalledApplicationList")
		raw, err := plist.Marshal(map[string]any{"CommandUUID": commandID, "UDID": "apps-mac", "Status": "Acknowledged", "InstalledApplicationList": apps})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := queue.ReportAndNext(ctx, enrolment, Result{CommandUUID: commandID, Status: "Acknowledged", Raw: raw}); err != nil {
			t.Fatal(err)
		}
	}
	stored := func(want int) {
		t.Helper()
		var facts, inventory int
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_inventory_facts WHERE enrolment_id=$1 AND path LIKE 'InstalledApplicationList/InstalledApplicationList/%/Identifier'),
 (SELECT count(*) FROM advisory_current_mdm_apps WHERE enrolment_id=$1)`, enrolment).Scan(&facts, &inventory); err != nil {
			t.Fatal(err)
		}
		if facts != want || inventory != want {
			t.Fatalf("stored %d apps and inventory holds %d, want %d", facts, inventory, want)
		}
	}
	acknowledge(400)
	stored(400)
	// A later, shorter list replaces the whole of the earlier one.
	acknowledge(2)
	stored(2)
}
