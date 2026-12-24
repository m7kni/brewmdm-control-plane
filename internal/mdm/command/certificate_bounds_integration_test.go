//go:build !no_testdb

package command

import (
	"context"
	"os"
	"testing"

	"github.com/micromdm/plist"
)

// Review of #1597: a certificate whose serial is over the stored bound (80
// bytes) is kept as unreadable, and the rest of the CertificateList reply is
// stored, instead of a CHECK violation rolling the whole result back.
func TestCertificateListWithAnOversizedSerialKeepsTheReply(t *testing.T) {
	t.Parallel()
	harness := startCommandSchema(t)
	ctx := context.Background()
	enrolment := seedQueueEnrolment(ctx, t, harness, "oversized-serial-mac")
	queue := NewPostgresQueue(harness.ApplicationPool())
	oversized, err := os.ReadFile("../inventory/testdata/oversized-serial.der")
	if err != nil {
		t.Fatal(err)
	}
	example, err := os.ReadFile("testdata/results/apple/certificate.list/example2.plist")
	if err != nil {
		t.Fatal(err)
	}
	var reply map[string]any
	if err := plist.Unmarshal(example, &reply); err != nil {
		t.Fatal(err)
	}
	list := reply["CertificateList"].([]any)
	reply["CertificateList"] = append([]any{map[string]any{"CommonName": "Oversized serial identity", "IsIdentity": true, "Data": oversized}}, list...)
	commandUUID := enqueueInformationCommand(t, queue, enrolment, "CertificateList")
	reply["CommandUUID"], reply["UDID"] = commandUUID, "oversized-serial-mac"
	raw, err := plist.Marshal(reply)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := queue.ReportAndNext(ctx, enrolment, Result{CommandUUID: commandUUID, Status: "Acknowledged", Raw: raw}); err != nil {
		t.Fatalf("result refused: %v", err)
	}
	var rows, unreadable, parsed, facts int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE state='unreadable' AND item_key='0' AND serial_number IS NULL AND sha256_fingerprint IS NOT NULL), count(*) FILTER (WHERE state='parsed'),
 (SELECT count(*) FROM mdm_inventory_facts WHERE enrolment_id=$1 AND request_type='CertificateList')
 FROM mdm_device_certificates WHERE enrolment_id=$1`, enrolment).Scan(&rows, &unreadable, &parsed, &facts); err != nil {
		t.Fatal(err)
	}
	if rows != 3 || unreadable != 1 || parsed != 1 || facts == 0 {
		t.Fatalf("rows %d unreadable oversized %d parsed %d facts %d", rows, unreadable, parsed, facts)
	}
	var state string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT q.state FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE c.command_uuid=$1`, commandUUID).Scan(&state); err != nil || state != "acknowledged" {
		t.Fatalf("command state %q, %v", state, err)
	}
}
