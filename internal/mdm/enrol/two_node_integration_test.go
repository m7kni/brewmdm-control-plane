package enrol

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/credentialalarm"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/nanomdm/mdm"
)

// The certificate is due for renewal and for the expiry alarm at once, so one
// enrolment serves both sweeps.
func TestTwoNodesAlarmAndRenewAnIdentityOnce(t *testing.T) {
	t.Parallel()
	f := newIdentityFixture(t)
	ctx := f.ctx
	service := renewalCheckin(t, f)
	channel := mdm.Enrollment{UDID: "two-node-renewal-device"}
	certificate, _ := issueRenewalTestProfile(t, f, 2*time.Hour)
	authenticateRenewalTestIdentity(ctx, t, service, certificate, channel)
	tokenUpdateRenewalTestIdentity(ctx, t, service, certificate, channel)
	renewal := NewIdentityRenewal(f.pool, &f.authority, &issuerTestSigner{authority: f.authority}, nil)
	enrolment, err := command.NewPostgresQueue(f.pool).WithRequireIssuedIdentity(true).WithSecretMaterialiser(renewal).ResolveEnrolment(ctx, certificate, &channel)
	if err != nil {
		t.Fatal(err)
	}

	publishers := [2]*renewalAlarmPublisher{{t: t}, {t: t}}
	alarmed := testdb.RaceTwoNodes(ctx, t, f.h, f.h.ApplicationPool(), "mdm_device_certificate_expiry_alarms", func(ctx context.Context, node int, pool *pgxpool.Pool) (int, error) {
		return credentialalarm.ReportIdentityCertificateExpiry(ctx, pool, runtimesettings.NewStore(pool, runtimesettings.Shipped), runtimesettings.CertificateExpiryThreshold, publishers[node])
	})
	if published := len(publishers[0].ids) + len(publishers[1].ids); alarmed[0]+alarmed[1] != 1 || published != 1 {
		t.Fatalf("alarms by each node = %v, published = %d, want one in all", alarmed, published)
	}

	testdb.RaceTwoNodes(ctx, t, f.h, f.h.ApplicationPool(), "mdm_commands", func(ctx context.Context, _ int, pool *pgxpool.Pool) (struct{}, error) {
		authority := f.authority
		return struct{}{}, NewIdentityRenewal(pool, &authority, &issuerTestSigner{authority: authority}, nil).Sweep(ctx)
	})
	var queued int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM mdm_enrolment_queue WHERE enrolment_id=$1 AND state='queued'`, enrolment).Scan(&queued); err != nil {
		t.Fatal(err)
	}
	if attempts := renewalAttempts(t, f, enrolment); attempts != 1 || queued != 1 {
		t.Fatalf("renewal attempts = %d, commands = %d, want one of each", attempts, queued)
	}
}
