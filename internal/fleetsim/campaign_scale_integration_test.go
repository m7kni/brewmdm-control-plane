package fleetsim_test

import (
	"context"
	"sort"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/campaign"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetsim"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// busyDevices is how many devices these tests put to work at once.
const busyDevices = 32

func TestCampaignCompletesWithEveryDeviceAtWorkAtOnce(t *testing.T) {
	expectFleetDeferrals(t, 0)
	ctx := context.Background()
	const targets = busyDevices + 1
	harness, commands, fleet := startFleet(ctx, t, targets)
	campaigns := campaign.NewStore(harness.ApplicationPool(), commands)
	created, err := campaigns.Create(ctx, campaign.CreateInput{
		OwnerUserID: fleet.OwnerUserID, SessionID: fleet.SessionID,
		IdempotencyDigest:          digestBytes("fleetsim-campaign-scale-idempotency"),
		RequestFingerprint:         digestBytes("fleetsim-campaign-scale-request"),
		Operation:                  protocol.HomebrewPolicyOperationV1Install,
		Target:                     protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/sl"},
		TargetEndpointIDs:          fleet.EndpointIDs(),
		CumulativeStageBasisPoints: []uint64{protocol.OperationCampaignV1StagedRatioBasisPointsDenominator},
	})
	if err != nil {
		t.Fatalf("Create() = %v", err)
	}
	if len(created.Children) != 1 || len(created.Targets) != targets {
		t.Fatalf("campaign materialization = children %#v, targets %d; want one child and %d targets", created.Children, len(created.Targets), targets)
	}

	pollCtx := auth.NewDeliveryFixture(t)(ctx)
	// The first pass is offer-only and concurrent: every device is at work
	// before any of them finishes.
	offers := fleet.Drive(pollCtx, commands, func(int) fleetsim.Behaviour { return fleetsim.BehaviourSilent })
	assertAllOffered(ctx, t, harness, created.CampaignID, offers)
	assertCampaignTargets(ctx, t, harness, created, targets, 0)

	finished := fleet.Drive(pollCtx, commands, func(int) fleetsim.Behaviour { return fleetsim.BehaviourSuccess })
	assertAllTerminal(t, finished)
	assertCampaignTargets(ctx, t, harness, created, 0, 0)

	completed, err := campaigns.Read(ctx, fleet.OwnerUserID, fleet.SessionID, created.CampaignID)
	if err != nil {
		t.Fatalf("Read() = %v", err)
	}
	if completed.State != "completed" || completed.Counts.Succeeded != uint64(targets) {
		t.Fatalf("completed campaign = state %q counts %#v, want completed with %d succeeded", completed.State, completed.Counts, targets)
	}
	assertExactlyOnceCampaignTargets(ctx, t, harness, created, fleet.EndpointIDs())
}

func TestCampaignTargetIsOfferedWhileDirectTargetsAreAtWork(t *testing.T) {
	expectFleetDeferrals(t, 0)
	ctx := context.Background()
	harness, commands, fleet := startFleet(ctx, t, busyDevices+1)
	directEndpoints := fleet.EndpointIDs()[:busyDevices]
	campaignEndpoint := fleet.Bindings[busyDevices].EndpointID

	direct, err := commands.Create(ctx, operationInput(fleet, directEndpoints, "campaign-after-direct-capacity"))
	if err != nil {
		t.Fatalf("Create() direct operation = %v", err)
	}
	campaigns := campaign.NewStore(harness.ApplicationPool(), commands)
	created, err := campaigns.Create(ctx, campaign.CreateInput{
		OwnerUserID: fleet.OwnerUserID, SessionID: fleet.SessionID,
		IdempotencyDigest:          digestBytes("fleetsim-campaign-after-direct-capacity-idempotency"),
		RequestFingerprint:         digestBytes("fleetsim-campaign-after-direct-capacity-request"),
		Operation:                  protocol.HomebrewPolicyOperationV1Install,
		Target:                     protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/sl"},
		TargetEndpointIDs:          []string{campaignEndpoint},
		CumulativeStageBasisPoints: []uint64{protocol.OperationCampaignV1StagedRatioBasisPointsDenominator},
	})
	if err != nil {
		t.Fatalf("Create() campaign = %v", err)
	}
	if len(created.Children) != 1 || len(created.Targets) != 1 {
		t.Fatalf("campaign materialization = children %#v targets %#v, want one each", created.Children, created.Targets)
	}

	pollCtx := auth.NewDeliveryFixture(t)(ctx)
	// Every direct target is at work before the campaign target first polls.
	directOffers := fleet.Drive(pollCtx, commands, func(index int) fleetsim.Behaviour {
		if index < busyDevices {
			return fleetsim.BehaviourSilent
		}
		return fleetsim.BehaviourOffline
	})
	for index, outcome := range directOffers {
		if index >= busyDevices {
			continue
		}
		if !outcome.Offered || outcome.Err != nil {
			t.Fatalf("direct endpoint %s offer outcome = %#v (%v), want offered without error", outcome.EndpointID, outcome, outcome.Err)
		}
	}
	assertOperationActiveTargets(ctx, t, harness, direct.Request.OperationID, uint64(busyDevices))
	assertGlobalActiveTargets(ctx, t, harness, uint64(busyDevices))
	assertCampaignTargets(ctx, t, harness, created, 0, 1)
	if _, err := commands.NextOffer(pollCtx, fleet.Bindings[busyDevices]); err != nil {
		t.Fatalf("campaign NextOffer() while direct targets are at work = %v", err)
	}
	assertCampaignTargets(ctx, t, harness, created, 1, 0)

	// BehaviourSuccess follows acknowledge/start/result through command.Store;
	// it writes only the containment evidence a real daemon publishes before
	// its terminal result.
	directTerminal := fleet.Drive(pollCtx, commands, func(index int) fleetsim.Behaviour {
		if index < busyDevices {
			return fleetsim.BehaviourSuccess
		}
		return fleetsim.BehaviourOffline
	})
	if err := fleetsim.FirstError(directTerminal); err != nil {
		t.Fatalf("terminal-success direct wave: %v", err)
	}
	for index, outcome := range directTerminal {
		if index < busyDevices && !outcome.Terminal {
			t.Fatalf("direct endpoint %s did not reach terminal success", outcome.EndpointID)
		}
	}
	assertGlobalActiveTargets(ctx, t, harness, 1)

	campaignTerminal := fleet.Drive(pollCtx, commands, func(index int) fleetsim.Behaviour {
		if index == busyDevices {
			return fleetsim.BehaviourSuccess
		}
		return fleetsim.BehaviourOffline
	})
	if err := fleetsim.FirstError(campaignTerminal); err != nil {
		t.Fatalf("terminal-success campaign target: %v", err)
	}
	campaignOutcome := campaignTerminal[busyDevices]
	if !campaignOutcome.Offered || !campaignOutcome.Terminal {
		t.Fatalf("campaign target outcome = %#v, want one offered terminal success", campaignOutcome)
	}
	assertGlobalActiveTargets(ctx, t, harness, 0)
	assertCampaignTargets(ctx, t, harness, created, 0, 0)

	completed, err := campaigns.Read(ctx, fleet.OwnerUserID, fleet.SessionID, created.CampaignID)
	if err != nil {
		t.Fatalf("Read() campaign = %v", err)
	}
	if completed.State != "completed" || completed.Counts.Succeeded != 1 {
		t.Fatalf("completed campaign = state %q counts %#v, want completed with one succeeded", completed.State, completed.Counts)
	}
	assertExactlyOnceCampaignTargets(ctx, t, harness, created, []string{campaignEndpoint})
}

func TestCampaignCancellationLeavesADirectTargetAtWork(t *testing.T) {
	expectFleetDeferrals(t, 0)
	ctx := context.Background()
	harness, commands, fleet := startFleet(ctx, t, busyDevices+1)
	campaignEndpoints := fleet.EndpointIDs()[:busyDevices]
	directBinding := fleet.Bindings[busyDevices]

	campaigns := campaign.NewStore(harness.ApplicationPool(), commands)
	created, err := campaigns.Create(ctx, campaign.CreateInput{
		OwnerUserID: fleet.OwnerUserID, SessionID: fleet.SessionID,
		IdempotencyDigest:          digestBytes("fleetsim-campaign-cancel-capacity-idempotency"),
		RequestFingerprint:         digestBytes("fleetsim-campaign-cancel-capacity-request"),
		Operation:                  protocol.HomebrewPolicyOperationV1Install,
		Target:                     protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/sl"},
		TargetEndpointIDs:          campaignEndpoints,
		CumulativeStageBasisPoints: []uint64{protocol.OperationCampaignV1StagedRatioBasisPointsDenominator},
	})
	if err != nil {
		t.Fatalf("Create() campaign = %v", err)
	}
	direct, err := commands.Create(ctx, operationInput(fleet, []string{directBinding.EndpointID}, "direct-after-campaign-cancel"))
	if err != nil {
		t.Fatalf("Create() direct operation = %v", err)
	}

	campaignOffers := fleet.Drive(ctx, commands, func(index int) fleetsim.Behaviour {
		if index < busyDevices {
			return fleetsim.BehaviourSilent
		}
		return fleetsim.BehaviourOffline
	})
	for index, outcome := range campaignOffers {
		if index >= busyDevices {
			continue
		}
		if !outcome.Offered || outcome.Err != nil {
			t.Fatalf("campaign endpoint %s offer outcome = %#v (%v), want offered without error", outcome.EndpointID, outcome, outcome.Err)
		}
	}
	assertCampaignTargets(ctx, t, harness, created, uint64(busyDevices), 0)
	assertGlobalActiveTargets(ctx, t, harness, uint64(busyDevices))
	working, err := commands.NextOffer(ctx, directBinding)
	if err != nil {
		t.Fatalf("direct NextOffer() while campaign targets are at work = %v", err)
	}

	cancelled, err := campaigns.Cancel(ctx, campaign.MutationInput{
		OwnerUserID: fleet.OwnerUserID, SessionID: fleet.SessionID, CampaignID: created.CampaignID,
		IdempotencyDigest:  digestBytes("fleetsim-campaign-cancel-capacity-mutation-idempotency"),
		RequestFingerprint: digestBytes("fleetsim-campaign-cancel-capacity-mutation-request"),
	})
	if err != nil {
		t.Fatalf("Cancel() campaign = %v", err)
	}
	if cancelled.State != "cancelled" || cancelled.Counts.Cancelled != uint64(busyDevices) {
		t.Fatalf("cancelled campaign = state %q counts %#v, want cancelled with %d cancelled", cancelled.State, cancelled.Counts, busyDevices)
	}
	assertCampaignTargets(ctx, t, harness, cancelled, 0, 0)
	assertGlobalActiveTargets(ctx, t, harness, 1)
	assertExactlyOnceCampaignTargets(ctx, t, harness, cancelled, campaignEndpoints)

	offer, err := commands.NextOffer(ctx, directBinding)
	if err != nil {
		t.Fatalf("direct NextOffer() after campaign cancellation = %v", err)
	}
	if offer != working || offer.OperationID != direct.Request.OperationID {
		t.Fatalf("direct offer after the cancellation = %#v, want %#v of operation %s", offer, working, direct.Request.OperationID)
	}
	assertGlobalActiveTargets(ctx, t, harness, 1)
	assertOperationActiveTargets(ctx, t, harness, direct.Request.OperationID, 1)
	assertOperationDeliveryAttempts(ctx, t, harness, direct.Request.OperationID, directBinding.EndpointID, 1)
}

func TestCampaignCompletesAcrossGeneratedChildOperationBoundary(t *testing.T) {
	expectFleetDeferrals(t, 0)
	ctx := context.Background()
	childTargetLimit := int(protocol.OperationCommandOperationTargets)
	if childTargetLimit < 1 {
		t.Fatalf("generated child target limit = %d, want positive", childTargetLimit)
	}
	targetCount := childTargetLimit + 1
	wantChildren := (targetCount + childTargetLimit - 1) / childTargetLimit
	if uint64(targetCount) > campaign.MaximumTargets() {
		t.Fatalf("campaign target maximum %d does not exceed child operation maximum %d", campaign.MaximumTargets(), protocol.OperationCommandOperationTargets)
	}

	harness, commands, fleet := startFleet(ctx, t, targetCount)
	campaigns := campaign.NewStore(harness.ApplicationPool(), commands)
	created, err := campaigns.Create(ctx, campaign.CreateInput{
		OwnerUserID: fleet.OwnerUserID, SessionID: fleet.SessionID,
		IdempotencyDigest:          digestBytes("fleetsim-campaign-multi-child-idempotency"),
		RequestFingerprint:         digestBytes("fleetsim-campaign-multi-child-request"),
		Operation:                  protocol.HomebrewPolicyOperationV1Install,
		Target:                     protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/sl"},
		TargetEndpointIDs:          fleet.EndpointIDs(),
		CumulativeStageBasisPoints: []uint64{protocol.OperationCampaignV1StagedRatioBasisPointsDenominator},
	})
	if err != nil {
		t.Fatalf("Create() = %v", err)
	}
	assertBoundedCampaignChildren(ctx, t, harness, created, uint64(wantChildren), uint64(targetCount))

	offers := fleet.Drive(ctx, commands, func(int) fleetsim.Behaviour { return fleetsim.BehaviourSilent })
	assertAllOffered(ctx, t, harness, created.CampaignID, offers)
	assertCampaignTargets(ctx, t, harness, created, uint64(targetCount), 0)
	finished := fleet.Drive(ctx, commands, func(int) fleetsim.Behaviour { return fleetsim.BehaviourSuccess })
	assertAllTerminal(t, finished)
	assertCampaignTargets(ctx, t, harness, created, 0, 0)

	completed, err := campaigns.Read(ctx, fleet.OwnerUserID, fleet.SessionID, created.CampaignID)
	if err != nil {
		t.Fatalf("Read() = %v", err)
	}
	if completed.State != "completed" || completed.Counts.Succeeded != uint64(targetCount) {
		t.Fatalf("completed campaign = state %q counts %#v, want completed with %d succeeded", completed.State, completed.Counts, targetCount)
	}
	assertExactlyOnceCampaignTargets(ctx, t, harness, created, fleet.EndpointIDs())
}

func assertAllOffered(ctx context.Context, t *testing.T, harness *testdb.Harness, campaignID string, outcomes []fleetsim.Outcome) {
	t.Helper()
	for _, outcome := range outcomes {
		if !outcome.Offered || outcome.Err != nil {
			var queued, attempts, allowed, closed int
			err := harness.AdminPool().QueryRow(ctx, `WITH children AS (
				SELECT operation_id FROM operation_campaign_children WHERE campaign_id=$1
			) SELECT
				(SELECT count(*) FROM operation_targets JOIN children USING(operation_id) WHERE state='queued'),
				(SELECT count(*) FROM operation_delivery_attempts JOIN children USING(operation_id)),
				count(*) FILTER (WHERE data->>'reason'='allowed'),
				count(*) FILTER (WHERE data->>'reason'<>'allowed')
				FROM audit_events a JOIN children c ON a.subject_id=c.operation_id WHERE event_type='access.delivery.decision'`, campaignID).
				Scan(&queued, &attempts, &allowed, &closed)
			if err != nil {
				t.Fatalf("endpoint outcome = %#v (%v), want an offer; read campaign evidence: %v", outcome, outcome.Err, err)
			}
			t.Fatalf("endpoint outcome = %#v (%v), want an offer; campaign queued=%d attempts=%d allowed=%d closed=%d", outcome, outcome.Err, queued, attempts, allowed, closed)
		}
	}
}

func assertAllTerminal(t *testing.T, outcomes []fleetsim.Outcome) {
	t.Helper()
	if err := fleetsim.FirstError(outcomes); err != nil {
		t.Fatal(err)
	}
	for _, outcome := range outcomes {
		if !outcome.Terminal {
			t.Fatalf("endpoint outcome = %#v, want terminal success", outcome)
		}
	}
}

func assertCampaignTargets(ctx context.Context, t *testing.T, harness *testdb.Harness, campaignView campaign.View, wantActive, wantQueued uint64) {
	t.Helper()
	var active, queued int64
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT
		count(*) FILTER (WHERE state IN ('offered','acknowledged','running')),
		count(*) FILTER (WHERE state = 'queued')
		FROM operation_campaign_children AS child
		JOIN operation_targets AS target ON target.operation_id=child.operation_id
		WHERE child.campaign_id=$1`, campaignView.CampaignID).Scan(&active, &queued); err != nil {
		t.Fatalf("read campaign targets: %v", err)
	}
	if active < 0 || uint64(active) != wantActive || queued < 0 || uint64(queued) != wantQueued {
		t.Fatalf("persisted campaign targets = active %d queued %d, want %d/%d", active, queued, wantActive, wantQueued)
	}
}

func assertOperationActiveTargets(ctx context.Context, t *testing.T, harness *testdb.Harness, operationID string, want uint64) {
	t.Helper()
	var active int64
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FILTER (WHERE state IN ('offered','acknowledged','running'))
		FROM operation_targets WHERE operation_id=$1`, operationID).Scan(&active); err != nil {
		t.Fatalf("read operation active targets: %v", err)
	}
	if active < 0 || uint64(active) != want {
		t.Fatalf("persisted operation active targets = %d, want %d", active, want)
	}
}

func assertGlobalActiveTargets(ctx context.Context, t *testing.T, harness *testdb.Harness, want uint64) {
	t.Helper()
	var active int64
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FILTER (WHERE state IN ('offered','acknowledged','running')) FROM operation_targets`).Scan(&active); err != nil {
		t.Fatalf("read global active targets: %v", err)
	}
	if active < 0 || uint64(active) != want {
		t.Fatalf("persisted global active targets = %d, want %d", active, want)
	}
}

func assertOperationDeliveryAttempts(ctx context.Context, t *testing.T, harness *testdb.Harness, operationID, endpointID string, want uint64) {
	t.Helper()
	var attempts int64
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM operation_delivery_attempts
		WHERE operation_id=$1 AND endpoint_id=$2`, operationID, endpointID).Scan(&attempts); err != nil {
		t.Fatalf("read operation delivery attempts: %v", err)
	}
	if attempts < 0 || uint64(attempts) != want {
		t.Fatalf("persisted operation delivery attempts = %d, want %d", attempts, want)
	}
}

func assertBoundedCampaignChildren(ctx context.Context, t *testing.T, harness *testdb.Harness, campaignView campaign.View, wantChildren, wantTargets uint64) {
	t.Helper()
	if uint64(len(campaignView.Children)) != wantChildren {
		t.Fatalf("campaign children = %#v, want %d bounded children", campaignView.Children, wantChildren)
	}
	rows, err := harness.ApplicationPool().Query(ctx, `SELECT count(target.endpoint_id)
		FROM operation_campaign_children AS child
		JOIN operation_targets AS target ON target.operation_id=child.operation_id
		WHERE child.campaign_id=$1
		GROUP BY child.operation_id`, campaignView.CampaignID)
	if err != nil {
		t.Fatalf("read bounded campaign children: %v", err)
	}
	defer rows.Close()
	var children, total uint64
	for rows.Next() {
		var targets int64
		if err := rows.Scan(&targets); err != nil {
			t.Fatalf("scan bounded campaign child: %v", err)
		}
		if targets <= 0 || uint64(targets) > protocol.OperationCommandOperationTargets {
			t.Fatalf("child target count = %d, maximum %d", targets, protocol.OperationCommandOperationTargets)
		}
		children++
		total += uint64(targets) // #nosec G115 -- targets is checked positive above.
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate bounded campaign children: %v", err)
	}
	if children != wantChildren || total != wantTargets {
		t.Fatalf("persisted campaign children = %d targets = %d, want %d/%d", children, total, wantChildren, wantTargets)
	}
}

func assertExactlyOnceCampaignTargets(ctx context.Context, t *testing.T, harness *testdb.Harness, campaignView campaign.View, wantEndpointIDs []string) {
	t.Helper()
	rows, err := harness.ApplicationPool().Query(ctx, `SELECT target.endpoint_id::text,count(attempt.id)
		FROM operation_campaign_children AS child
		JOIN operation_targets AS target ON target.operation_id=child.operation_id
		LEFT JOIN operation_delivery_attempts AS attempt
		  ON attempt.operation_id=target.operation_id AND attempt.endpoint_id=target.endpoint_id
		WHERE child.campaign_id=$1
		GROUP BY target.endpoint_id
		ORDER BY target.endpoint_id`, campaignView.CampaignID)
	if err != nil {
		t.Fatalf("read target/attempt cardinality: %v", err)
	}
	defer rows.Close()
	got := make([]string, 0, len(wantEndpointIDs))
	for rows.Next() {
		var endpointID string
		var attempts int64
		if err := rows.Scan(&endpointID, &attempts); err != nil {
			t.Fatalf("scan target/attempt cardinality: %v", err)
		}
		if attempts != 1 {
			t.Fatalf("endpoint %s delivery attempts = %d, want exactly one", endpointID, attempts)
		}
		got = append(got, endpointID)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate target/attempt cardinality: %v", err)
	}
	want := append([]string(nil), wantEndpointIDs...)
	sort.Strings(want)
	if len(got) != len(want) {
		t.Fatalf("distinct campaign targets = %d, want %d", len(got), len(want))
	}
	for index := range want {
		if got[index] != want[index] {
			t.Fatalf("campaign target[%d] = %s, want %s", index, got[index], want[index])
		}
	}
}
