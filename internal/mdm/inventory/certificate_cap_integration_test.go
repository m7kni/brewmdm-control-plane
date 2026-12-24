package inventory

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
)

// #4545 AC2: a source has no certificate cap, so incremental declarative
// reports keep every certificate.
func TestIncrementalDeclarativeReportsKeepEveryCertificate(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	h := startCurrentSchema(t)
	enrolment := seedCertificateEnrolment(ctx, t, h, "uncapped-mac", "macos", "device", true, 8191)
	const per = 300
	for report := range 3 {
		elements := make([]string, 0, per)
		for index := range per {
			elements = append(elements, fmt.Sprintf(`{"identifier":"r%d-%04d","subject-summary":"bulk","is-identity":false,"data":"AQ=="}`, report, index))
		}
		inTx(ctx, t, h, func(tx pgx.Tx) error {
			return RecordDeclarativeReport(ctx, tx, enrolment, currentReport(ctx, t, h, enrolment), time.Now().UTC(), []statusfacts.ItemValue{
				{Name: "security.certificate.list", Value: json.RawMessage("[" + strings.Join(elements, ",") + "]")},
			}, false)
		})
	}
	var stored, first int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE item_key LIKE 'r0-%') FROM mdm_device_certificates WHERE enrolment_id=$1 AND source='declarative'`, enrolment).Scan(&stored, &first); err != nil {
		t.Fatal(err)
	}
	if stored != 3*per || first != per {
		t.Fatalf("stored %d (first report %d), want all %d", stored, first, 3*per)
	}
	// An update to a kept certificate still applies.
	inTx(ctx, t, h, func(tx pgx.Tx) error {
		return RecordDeclarativeReport(ctx, tx, enrolment, currentReport(ctx, t, h, enrolment), time.Now().UTC(), []statusfacts.ItemValue{
			{Name: "security.certificate.list", Value: json.RawMessage(`[{"identifier":"r0-0000","subject-summary":"updated","is-identity":true,"data":"AQ=="}]`)},
		}, false)
	})
	var name string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT common_name FROM mdm_device_certificates WHERE enrolment_id=$1 AND item_key='r0-0000'`, enrolment).Scan(&name); err != nil || name != "updated" {
		t.Fatalf("update of a kept certificate = %q, %v", name, err)
	}
}
