package httpapi

import (
	"context"
	"net/http"
	"reflect"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/dependencyedge"
	"github.com/m7kni/brewmdm-control-plane/internal/mirrorassignment"
	"github.com/m7kni/brewmdm-control-plane/internal/policyterm"
	"github.com/m7kni/brewmdm-control-plane/internal/upgradesafety"
)

// The session and offer have passed the outer checks. A timeout during the
// transactional recheck must not tell the agent to discard its session.
func TestAgentAuthorityLookupTimeout(t *testing.T) {
	h := startLedgerSchemaHarness(t)
	cfg := h.ApplicationPool().Config()
	cfg.ConnConfig.RuntimeParams["lock_timeout"] = "100ms"
	pool, err := pgxpool.NewWithConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	reports := map[string]agentRequest{}
	for _, r := range readAgentRequests(t) {
		reports[r.Name] = r
	}
	status, err := upgradesafety.Decode([]byte(reports["upgrade-safety-status"].Body))
	if err != nil {
		t.Fatal(err)
	}
	config := oidcOnlyManifestConfig(t)
	admitAgentSessions(reflect.ValueOf(&config).Elem())
	config.DependencyEdges.Reporter = dependencyedge.NewService(pool)
	config.PolicyTerms.Evidence = policyterm.NewEvidenceService(pool)
	config.UpgradeSafety.Authority = upgradeSafetyRouteAuthority{deviceID: status.DeviceID}
	config.UpgradeSafety.Reporter = upgradesafety.NewService(pool, acceptedOffer{}, acceptedOffer{})
	config.AgentMirrorAssignment.Service = mirrorassignment.NewService(mirrorassignment.NewPostgresRepository(pool))
	server, err := ComposeDeviceHostGate(composeFullManifestRouter(t, config), deviceGateTestOrigin, deviceGateTestOrigin)
	if err != nil {
		t.Fatal(err)
	}
	check := func(want int) {
		t.Helper()
		for _, name := range []string{"dependency-edges", "candidate-licence-evidence", "upgrade-safety-status", "mirror-assignment", "mirror-assignment-report", "mirror-assignment-receipt"} {
			if got, site := reports[name].send(t, server); got != want {
				t.Errorf("%s returned %d %s, want %d", name, got, site, want)
			}
		}
	}
	blocker, err := h.MigrationPool().Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback(t.Context()) }()
	if _, err := blocker.Exec(t.Context(), "LOCK TABLE managed_endpoints, device_sessions IN ACCESS EXCLUSIVE MODE"); err != nil {
		t.Fatal(err)
	}
	check(http.StatusServiceUnavailable)
	if err := blocker.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	// The same reports really do lack an active endpoint in the empty database.
	check(http.StatusUnauthorized)
}

type acceptedOffer struct{}

func (acceptedOffer) VerifyOrdinaryStartReceipt(context.Context, upgradesafety.Status) error {
	return nil
}
func (acceptedOffer) ResolveUpgradeSafetyOffer(_ context.Context, s upgradesafety.Status) (upgradesafety.OfferBinding, error) {
	return upgradesafety.OfferBinding{
		InstanceID: s.InstanceID, DeviceID: s.DeviceID, OperationID: s.OperationID, DeliveryAttemptID: s.DeliveryAttemptID,
		OfferDigest: s.OfferDigest, EffectiveRevision: s.PolicyIdentity.EffectiveRevision, EnvelopeDigest: s.PolicyIdentity.AuthenticatedEnvelopeDigest,
		PackageKind: s.Package.Kind, PackageIdentity: s.Package.Identity, TargetVersion: s.TargetVersion, RequirementID: s.UpgradeRequirementID, DeadlineAt: s.DeadlineAt,
	}, nil
}
