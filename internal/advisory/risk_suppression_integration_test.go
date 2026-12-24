package advisory

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
)

func TestAcceptedCriticalFindingStaysVisibleWithoutNotifying(t *testing.T) {
	t.Parallel()
	h := startAdvisoryReadSchema(t)
	ctx := context.Background()
	owner := seedAdvisoryReadSession(ctx, t, h)
	device, observation := seedAdvisoryReadObservation(ctx, t, h, owner.UserID, "risk-fixture", "8.10.1")
	pkg := notificationTestPackage(device, observation)
	seedOpenDetection(ctx, t, h, device, "CVE-2099-12345", "critical", time.Now().Add(-20*24*time.Hour))
	pool := h.ApplicationPool()
	if _, err := pool.Exec(ctx, `INSERT INTO advisory_risk_acceptances (id, advisory_id, package_kind, package_identity, reason, accepted_at, expires_at)
VALUES ($1,'CVE-2099-12345','formula','homebrew/core/curl','Fixture reason',statement_timestamp(),statement_timestamp()+interval '1 hour')`, uuid.New()); err != nil {
		t.Fatal(err)
	}
	publisher := &notificationPublisherStub{}
	service := &Service{pool: pool}
	if err := service.AttachPublisher(publisher); err != nil {
		t.Fatal(err)
	}
	finding := Finding{AdvisoryID: "CVE-2099-12345", Severity: "CRITICAL", AffectedRange: "[]", Source: "osv.dev", Identity: pkg.mapping.Identity, MappingConfidence: ConfidenceCurated}
	if _, err := service.persist(ctx, []currentPackage{pkg}, pkg.acceptedAt, ProviderResult{Provider: "osv", State: ProviderAvailable, Findings: []Finding{finding}}); err != nil {
		t.Fatal(err)
	}
	for _, event := range publisher.events {
		if event == notification.VulnerabilityCriticalFound || event == notification.VulnerabilityRemediationOverdue {
			t.Errorf("accepted finding published %s", event)
		}
	}
	page, err := NewReadService(pool, 10).PackageFindings(ctx, owner)
	if err != nil || len(page.Items) != 1 || page.Items[0].AdvisoryID != finding.AdvisoryID {
		t.Fatalf("retained findings = %#v, %v", page, err)
	}
	wire, err := json.Marshal(page.Items[0])
	if err != nil {
		t.Fatal(err)
	}
	var got struct{ AcceptedDevices int }
	if err := json.Unmarshal(wire, &got); err != nil || got.AcceptedDevices != 1 {
		t.Fatalf("accepted device count = %d, %v", got.AcceptedDevices, err)
	}
}
