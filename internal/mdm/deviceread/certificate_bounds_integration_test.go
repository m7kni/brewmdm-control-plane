package deviceread

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// #4545 AC2: a read returns every stored certificate, however many.
func TestEnrolmentCertificatesAreAllReturned(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startDeviceReadHarness(t)
	actor, session := seedDeviceReadSession(ctx, t, h)
	mac := seedMacEndpoint(ctx, t, h, "mac-many-certificates")
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, mac.enrolment); err != nil {
		t.Fatal(err)
	}
	service, err := NewService(h.ApplicationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	browser := auth.Session{ID: session.String(), UserID: actor.String(), Scope: authz.GeneralSession}
	read := func() EnrolmentCertificates {
		t.Helper()
		detail, err := service.Enrolment(ctx, browser, mac.enrolment.String())
		if err != nil {
			t.Fatalf("device read failed: %v", err)
		}
		return detail.Certificates
	}
	report := currentStatusReport(ctx, t, h, mac.enrolment)
	insert := func(count int) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_device_certificates (enrolment_id,source,item_key,state,common_name,report_id,observed_at)
SELECT $1,'declarative','legacy-'||n,'unreadable','legacy',$3,clock_timestamp() FROM generate_series(1,$2) n
ON CONFLICT DO NOTHING`, mac.enrolment, count, report); err != nil {
			t.Fatal(err)
		}
	}
	insert(10)
	if small := read(); small.Status != "observed" || small.Truncated || len(small.Items) != 10 {
		t.Fatalf("small list: truncated %v, %d items", small.Truncated, len(small.Items))
	}
	insert(1500)
	big := read()
	if big.Status != "observed" || big.Truncated || len(big.Items) != 1500 {
		t.Fatalf("long list: truncated %v, %d items", big.Truncated, len(big.Items))
	}
}
