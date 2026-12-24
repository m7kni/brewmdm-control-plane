package declarative

import (
	"encoding/base64"
	"os"
	"testing"
)

// Review of #1597: a status report carrying a certificate whose serial is
// over the stored bound keeps that certificate as unreadable and applies the
// rest of the report, instead of a CHECK violation rolling it all back.
func TestStatusReportWithAnOversizedSerialAppliesWhole(t *testing.T) {
	t.Parallel()
	ctx, harness, engine, enrolmentID := statusEngine(t)
	oversized, err := os.ReadFile("../inventory/testdata/oversized-serial.der")
	if err != nil {
		t.Fatal(err)
	}
	report := `{"StatusItems":{"security":{"certificate":{"list":[{"identifier":"oversized","subject-summary":"Oversized serial identity","is-identity":true,"data":"` + base64.StdEncoding.EncodeToString(oversized) + `"},{"identifier":"broken","subject-summary":"Broken","is-identity":false,"data":"AQ=="}]}},"package":{"list":[{"identifier":"A","version":"1"}]}},"Errors":[],"FullReport":true}`
	if err := serveStatus(ctx, t, engine, enrolmentID, report); err != nil {
		t.Fatalf("status report refused: %v", err)
	}
	var rows, oversizedUnreadable int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE item_key='oversized' AND state='unreadable' AND serial_number IS NULL) FROM mdm_device_certificates WHERE enrolment_id=$1`, enrolmentID).Scan(&rows, &oversizedUnreadable); err != nil {
		t.Fatal(err)
	}
	if rows != 2 || oversizedUnreadable != 1 {
		t.Fatalf("rows %d oversized unreadable %d", rows, oversizedUnreadable)
	}
	if factValue(ctx, t, harness, enrolmentID, "package.list[A]") == "" {
		t.Fatal("the rest of the report was not applied")
	}
}
