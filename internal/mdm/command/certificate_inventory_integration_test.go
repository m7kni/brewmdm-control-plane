//go:build !no_testdb

package command

import (
	"context"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/micromdm/plist"
)

// #1597 AC1: an acknowledged CertificateList reply, Apple's own example, is
// parsed in the command-result transaction: one parsed root and one
// unreadable identity, beside the CommonName and IsIdentity facts.
func TestCertificateListAcknowledgementRecordsParsedCertificates(t *testing.T) {
	t.Parallel()
	harness := startCommandSchema(t)
	ctx := context.Background()
	enrolment := seedQueueEnrolment(ctx, t, harness, "certificate-list-mac")
	queue := NewPostgresQueue(harness.ApplicationPool())
	example, err := os.ReadFile("testdata/results/apple/certificate.list/example2.plist")
	if err != nil {
		t.Fatal(err)
	}
	var reply map[string]any
	if err := plist.Unmarshal(example, &reply); err != nil {
		t.Fatal(err)
	}
	commandUUID := enqueueInformationCommand(t, queue, enrolment, "CertificateList")
	reply["CommandUUID"], reply["UDID"] = commandUUID, "certificate-list-mac"
	raw, err := plist.Marshal(reply)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := queue.ReportAndNext(ctx, enrolment, Result{CommandUUID: commandUUID, Status: "Acknowledged", Raw: raw}); err != nil {
		t.Fatal(err)
	}
	rows, err := harness.ApplicationPool().Query(ctx, `SELECT item_key,state,COALESCE(serial_number,''),COALESCE(common_name,''),is_identity FROM mdm_device_certificates WHERE enrolment_id=$1 AND source='certificate-list' ORDER BY item_key`, enrolment)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	type row struct {
		key, state, serial, name string
		identity                 bool
	}
	var got []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.key, &r.state, &r.serial, &r.name, &r.identity); err != nil {
			t.Fatal(err)
		}
		got = append(got, r)
	}
	want := []row{{"0", "parsed", "B595753266B3A50E", "Example Root Cert", false}, {"1", "unreadable", "", "Device Certificate", true}}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("stored certificates %+v, want %+v", got, want)
	}
	var identity string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT value::text FROM mdm_inventory_facts WHERE enrolment_id=$1 AND path='CertificateList/CertificateList/1/IsIdentity'`, enrolment).Scan(&identity); err != nil || identity != "true" {
		t.Fatalf("is-identity fact = %q (%v)", identity, err)
	}
}

// #1597 AC3: a device acknowledging a profile with a certificate payload is
// marked due for a CertificateList; one without, or a refused install, is not.
func TestCertificateProfileAcknowledgementRequestsCertificateInventory(t *testing.T) {
	t.Parallel()
	harness := startCommandSchema(t)
	ctx := context.Background()
	queue := NewPostgresQueue(harness.ApplicationPool())
	install := func(device string, payloadType, status string) bool {
		t.Helper()
		enrolment := seedQueueEnrolment(ctx, t, harness, device)
		profile, err := plist.Marshal(map[string]any{"PayloadType": "Configuration", "PayloadIdentifier": "com.example." + device, "PayloadUUID": uuid.NewString(), "PayloadVersion": 1,
			"PayloadContent": []any{map[string]any{"PayloadType": payloadType, "PayloadIdentifier": "com.example." + device + ".payload", "PayloadUUID": uuid.NewString(), "PayloadVersion": 1}}})
		if err != nil {
			t.Fatal(err)
		}
		commandUUID := uuid.NewString()
		raw, err := plist.Marshal(map[string]any{"CommandUUID": commandUUID, "Command": map[string]any{"RequestType": "InstallProfile", "Payload": profile}})
		if err != nil {
			t.Fatal(err)
		}
		if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), QueueCommand{EnrolmentID: enrolment, UUID: commandUUID, RequestType: "InstallProfile", Raw: raw, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		if reply, err := queue.ReportAndNext(ctx, enrolment, Result{Status: "Idle"}); err != nil || reply.Command == nil || reply.Command.UUID != commandUUID {
			t.Fatalf("send install = %#v, %v", reply.Command, err)
		}
		result, err := plist.Marshal(map[string]any{"CommandUUID": commandUUID, "UDID": device, "Status": status})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := queue.ReportAndNext(ctx, enrolment, Result{CommandUUID: commandUUID, Status: status, Raw: result}); err != nil {
			t.Fatal(err)
		}
		var requested bool
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_certificate_inventory_requests WHERE enrolment_id=$1)`, enrolment).Scan(&requested); err != nil {
			t.Fatal(err)
		}
		return requested
	}
	if !install("identity-mac", "com.apple.security.pkcs12", "Acknowledged") {
		t.Fatal("acknowledged identity profile did not request certificate inventory")
	}
	if install("dock-mac", "com.apple.dock", "Acknowledged") {
		t.Fatal("profile without a certificate requested certificate inventory")
	}
	if install("refused-mac", "com.apple.security.root", "Error") {
		t.Fatal("refused install requested certificate inventory")
	}
}
