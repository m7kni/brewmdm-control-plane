package advisory

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestAcceptRiskRequiresAdministrativeAccessAndKeepsExactPackageAndGroupScope(t *testing.T) {
	t.Parallel()
	h := startAdvisoryReadSchema(t)
	ctx := context.Background()
	owner := seedAdvisoryReadSession(ctx, t, h)
	first, firstObservation := seedAdvisoryReadObservation(ctx, t, h, owner.UserID, "fixture-member", "8.10.1")
	second, secondObservation := seedAdvisoryReadObservation(ctx, t, h, owner.UserID, "fixture-non-member", "8.10.1")
	packages := []currentPackage{notificationTestPackage(first, firstObservation), notificationTestPackage(second, secondObservation)}
	const cve = "CVE-2099-12348"
	pool := h.ApplicationPool()
	service := &Service{pool: pool}
	finding := Finding{AdvisoryID: cve, Severity: "HIGH", AffectedRange: "[]", Source: "osv.dev", Identity: packages[0].mapping.Identity, MappingConfidence: ConfidenceCurated}
	if _, err := service.persist(ctx, packages, packages[0].acceptedAt, ProviderResult{Provider: "osv", State: ProviderAvailable, Findings: []Finding{finding}}); err != nil {
		t.Fatal(err)
	}
	adminID, adminSession, groupID := uuid.NewString(), uuid.NewString(), uuid.NewString()
	if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'operator',false FROM person`, adminID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO sessions (id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at)
VALUES ($1,$2,'general',decode(repeat('12',32),'hex'),decode(repeat('34',32),'hex'),clock_timestamp(),clock_timestamp(),'infinity','infinity')`, adminSession, adminID); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(ctx, t, pool, adminSession)
	if _, err := pool.Exec(ctx, `WITH created AS (
INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
VALUES ($1,'Fixture group',1,$2,statement_timestamp(),statement_timestamp()) RETURNING id
), revision AS (
INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
SELECT id,1,'Fixture group',decode(repeat('12',32),'hex'),$2,statement_timestamp() FROM created RETURNING group_id
) INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) SELECT group_id,1,$3 FROM revision`, groupID, owner.UserID, first); err != nil {
		t.Fatal(err)
	}

	request := RiskAcceptance{AdvisoryID: cve, PackageKind: "formula", PackageIdentity: "homebrew/core/curl", GroupID: groupID, Reason: "Fixture reason", ExpiresAt: time.Now().Add(time.Hour)}
	admin := auth.Session{ID: adminSession, UserID: adminID, Scope: auth.GeneralSession}
	if _, err := service.AcceptRisk(ctx, admin, request); !errors.Is(err, ErrForbidden) {
		t.Fatalf("Operator acceptance = %v, want forbidden", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE access_assignments SET role='admin' WHERE user_id=$1`, adminID); err != nil {
		t.Fatal(err)
	}
	wrong := request
	wrong.PackageIdentity = "other/tap/curl"
	if _, err := service.AcceptRisk(ctx, owner, wrong); !errors.Is(err, ErrRiskScope) {
		t.Fatalf("other tap acceptance = %v, want unmatched scope", err)
	}
	id, err := service.AcceptRisk(ctx, admin, request)
	if err != nil {
		t.Fatal(err)
	}
	var actor, session, reason string
	if err := pool.QueryRow(ctx, `SELECT event.actor_user_id::text,event.data->>'sessionId',grant_row.reason
FROM audit_events event JOIN advisory_risk_acceptances grant_row ON grant_row.id=event.subject_id
WHERE event.event_type='vulnerability.risk-accepted' AND event.subject_id=$1`, id).Scan(&actor, &session, &reason); err != nil ||
		actor != admin.UserID || session != admin.ID || reason != request.Reason {
		t.Fatalf("audit actor = %q, session = %q, reason = %q, err = %v", actor, session, reason, err)
	}
	page, err := NewReadService(pool, 10).PackageFindings(ctx, owner)
	if err != nil || len(page.Items) != 1 || page.Items[0].AdvisoryID != cve || page.Items[0].AffectedDevices != 2 || page.Items[0].AcceptedDevices != 1 {
		t.Fatalf("package findings = %+v, %v; want only the group member accepted", page, err)
	}
}

func TestRiskExpiryReactivatesAndNotifiesOnceWithoutRefresh(t *testing.T) {
	t.Parallel()
	h := startAdvisoryReadSchema(t)
	ctx := context.Background()
	owner := seedAdvisoryReadSession(ctx, t, h)
	device, observation := seedAdvisoryReadObservation(ctx, t, h, owner.UserID, "expiry-fixture", "8.10.1")
	pkg := notificationTestPackage(device, observation)
	pool := h.ApplicationPool()
	service := &Service{pool: pool}
	publisher := &notificationPublisherStub{}
	if err := service.AttachPublisher(publisher); err != nil {
		t.Fatal(err)
	}
	finding := Finding{AdvisoryID: "CVE-2099-12346", Severity: "LOW", AffectedRange: "[]", Source: "osv.dev", Identity: pkg.mapping.Identity, MappingConfidence: ConfidenceCurated}
	receipt, err := service.persist(ctx, []currentPackage{pkg}, pkg.acceptedAt, ProviderResult{Provider: "osv", State: ProviderAvailable, Findings: []Finding{finding}})
	if err != nil {
		t.Fatal(err)
	}
	expires := receipt.ProviderAsOf.Add(-time.Second)
	grant := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO advisory_risk_acceptances (id,advisory_id,reason,accepted_at,expires_at) VALUES ($1,$2,'Fixture reason',$3,$4)`, grant, finding.AdvisoryID, expires.Add(-time.Hour), expires); err != nil {
		t.Fatal(err)
	}
	// Use a second grant expiring after the retained detection. Drive the
	// expiry tick at that timestamp without sleeping or contacting providers.
	liveUntil := receipt.ProviderAsOf.Add(time.Hour)
	liveGrant := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO advisory_risk_acceptances (id,advisory_id,reason,accepted_at,expires_at) VALUES ($1,$2,'Fixture reason',$3,$4)`, liveGrant, finding.AdvisoryID, receipt.ProviderAsOf, liveUntil); err != nil {
		t.Fatal(err)
	}
	for _, at := range []time.Time{liveUntil.Add(-time.Microsecond), liveUntil, liveUntil.Add(time.Second)} {
		if err := service.publishRiskExpiries(ctx, at); err != nil {
			t.Fatal(err)
		}
		want := 1
		if at.Before(liveUntil) {
			want = 0
		}
		if len(publisher.events) != want || (want == 1 && (publisher.events[0] != notification.VulnerabilityRiskExpired || publisher.ids[0] != liveGrant)) {
			t.Fatalf("expiry tick %v: events = %v, records = %v", at, publisher.events, publisher.ids)
		}
	}
}
