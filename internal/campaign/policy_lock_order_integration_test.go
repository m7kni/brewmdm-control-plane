package campaign

import (
	"context"
	"crypto/sha256"
	"strings"
	"testing"
	"time"

	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// Regression for #1417: campaign creation inserted its target rows, which take
// FOR KEY SHARE on each target endpoint through the foreign key, before it took
// policy_state to materialise the first stage, while the agent's policy fetch
// takes policy_state and then the endpoint FOR UPDATE. Creation is paused with
// its target rows written; the fetch then waits on the endpoint, and on release
// the old order makes creation wait for the fetch: PostgreSQL 40P01.
func TestCampaignCreationTakesPolicyStateBeforeTargetEndpointsAgainstPolicyFetch(t *testing.T) {
	t.Parallel()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	harness := testdb.StartWithSchema(t, source)
	ctx := context.Background()
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE brewmdm_instance_identity SET public_origin='https://control.example.test' WHERE singleton`); err != nil {
		t.Fatal(err)
	}
	ownerID, sessionID := seedCampaignOwner(ctx, t, harness)
	endpointID := seedCampaignEndpoint(ctx, t, harness, ownerID)
	binding := seedCampaignDeviceSession(ctx, t, harness, endpointID)
	material := sha256.Sum256([]byte("campaign lock order policy wrapping material"))
	keys, err := policy.NewStaticWrappingKeyProvider(1, material[:])
	if err != nil {
		t.Fatal(err)
	}
	open := protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open}
	input, err := policy.NewAuthoringInput(open, open)
	if err != nil {
		t.Fatal(err)
	}
	activation, err := policy.NewActivationRequest(ownerID, sessionID, 0, endpoint.IdempotencyDigest(campaignDigest("lock-order-activation")), endpoint.RequestFingerprint(campaignDigest("lock-order-activation-fingerprint")), input)
	if err != nil {
		t.Fatal(err)
	}
	// A real signed baseline: the fetch must succeed on its own, so the only
	// thing the race can change is the lock order.
	if receipt, err := policy.NewService(harness.ApplicationPool(), keys, audit.NewPostgresAppender()).Activate(ctx, activation); err != nil || receipt.Revision != 1 {
		t.Fatalf("activate policy = %#v, %v", receipt, err)
	}

	// Pause creation once its target rows hold the endpoint foreign key.
	barrier := newPolicyLockOrderBarrier(func(query string) bool {
		return strings.HasPrefix(query, "INSERT INTO operation_campaign_targets")
	})
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	pool := policyLockOrderPool(ctx, t, harness, barrier)
	store := NewStore(pool, command.NewStore(pool))
	fetcher := policy.NewService(pool, keys, audit.NewPostgresAppender())
	var created View
	outcome := racePolicyLockOrder(ctx, t, harness, barrier,
		func(ctx context.Context) error {
			var err error
			created, err = store.Create(ctx, CreateInput{
				OwnerUserID: ownerID, SessionID: sessionID,
				IdempotencyDigest: campaignDigest("lock-order-create-idempotency"), RequestFingerprint: campaignDigest("lock-order-create-request"),
				Operation:                  protocol.HomebrewPolicyOperationV1Install,
				Target:                     protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/sl"},
				TargetEndpointIDs:          []string{endpointID},
				CumulativeStageBasisPoints: []uint64{protocol.OperationCampaignV1StagedRatioBasisPointsDenominator},
			})
			return err
		},
		func(ctx context.Context) error {
			_, err := fetcher.Effective(ctx, endpoint.SessionTokenDigest(campaignDigest("session-"+binding.SessionID)))
			return err
		})
	if deadlocks := barrier.deadlocks.Load(); deadlocks != 0 {
		t.Fatalf("campaign creation and policy fetch deadlocked (40P01 x%d): create=%v fetch=%v", deadlocks, outcome.held, outcome.waiter)
	}
	if outcome.held != nil || outcome.waiter != nil {
		t.Fatalf("create=%v fetch=%v, want both to succeed", outcome.held, outcome.waiter)
	}
	if created.State != "active" || len(created.Children) != 1 || len(created.Targets) != 1 {
		t.Fatalf("created campaign = %#v", created)
	}
}
