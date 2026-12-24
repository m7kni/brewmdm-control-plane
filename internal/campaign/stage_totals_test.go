package campaign

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"

	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func createTotalsCampaign(ctx context.Context, t *testing.T, store *Store, name, owner, session string, endpoints []string, stages []uint64) View {
	t.Helper()
	view, err := store.Create(ctx, CreateInput{
		OwnerUserID: owner, SessionID: session,
		IdempotencyDigest: campaignDigest(name + "-idempotency"), RequestFingerprint: campaignDigest(name + "-request"),
		Operation:         protocol.HomebrewPolicyOperationV1Install,
		Target:            protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/" + name},
		TargetEndpointIDs: endpoints, CumulativeStageBasisPoints: stages,
	})
	if err != nil {
		t.Fatal(err)
	}
	return view
}

// One device that finishes must not read the other devices of its stage (#4806).
func TestFinishingOneDeviceDoesNotReadTheRestOfItsStage(t *testing.T) {
	t.Parallel()
	harness := startCampaignDatabase(t)
	ctx := t.Context()
	owner, session := seedCampaignOwner(ctx, t, harness)
	endpoints := make([]string, 60)
	for index := range endpoints {
		endpoints[index] = seedCampaignEndpoint(ctx, t, harness, owner)
		seedCampaignPolicy(ctx, t, harness, endpoints[index], int64(index+1))
	}
	store := NewStore(harness.ApplicationPool(), command.NewStore(harness.ApplicationPool()))
	whole := []uint64{protocol.OperationCampaignV1StagedRatioBasisPointsDenominator}
	view := createTotalsCampaign(ctx, t, store, "large", owner, session, endpoints, whole)

	var read int64
	if err := pgx.BeginFunc(ctx, harness.AdminPool(), func(tx pgx.Tx) error {
		// With no sequential scan, each row read is one that the change needed.
		if _, err := tx.Exec(ctx, `SET LOCAL enable_seqscan=off`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE operation_targets
			SET state='succeeded',terminal_at=clock_timestamp(),terminal_disposition='succeeded'
			WHERE operation_id=$1 AND endpoint_id=$2`, view.Children[0].OperationID, view.Targets[0].EndpointID); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT sum(coalesce(seq_tup_read,0)+coalesce(idx_tup_fetch,0))::bigint
			FROM pg_stat_xact_user_tables WHERE relname LIKE 'operation%'`).Scan(&read)
	}); err != nil {
		t.Fatal(err)
	}
	if read == 0 || read >= int64(len(endpoints)) {
		t.Fatalf("one finished device read %d rows in a stage of %d", read, len(endpoints))
	}
}

// The totals must stop, wait and complete a campaign at the device where a count
// of the whole stage does. The expected state comes from that count, after each
// single change, and the stored totals must equal it too.
func TestStageTotalsDecideAtTheSameDeviceAsACount(t *testing.T) {
	t.Parallel()
	harness := startCampaignDatabase(t)
	ctx := t.Context()
	owner, session := seedCampaignOwner(ctx, t, harness)
	endpoints := make([]string, 13)
	for index := range endpoints {
		endpoints[index] = seedCampaignEndpoint(ctx, t, harness, owner)
		seedCampaignPolicy(ctx, t, harness, endpoints[index], int64(index+1))
	}
	store := NewStore(harness.ApplicationPool(), command.NewStore(harness.ApplicationPool()))
	const ok, bad, late, gone, off = "succeeded", "failed", "expired", "target-authority-revoked", "cancelled"
	for _, test := range []struct {
		name  string
		first []string
		then  []string
		want  string
	}{
		{"all-succeed", []string{ok, ok}, slices.Repeat([]string{ok}, 11), "completed"},
		{"fail-first", []string{bad}, nil, "halted"},
		{"one-in-ten", []string{ok, ok}, append(slices.Repeat([]string{ok}, 9), bad), "halted"},
		{"one-in-eleven", []string{ok, ok}, append(slices.Repeat([]string{ok}, 10), bad), "completed"},
		{"expire-early", []string{ok, ok}, []string{ok, ok, ok, late}, "halted"},
		{"authority-lost", []string{off, ok}, []string{off, off, ok, gone}, "halted"},
		{"all-cancelled", []string{off, off}, slices.Repeat([]string{off}, 11), "completed"},
	} {
		view := createTotalsCampaign(ctx, t, store, test.name, owner, session, endpoints, []uint64{
			protocol.OperationCampaignV1AutomaticHaltFailureRatioBasisPoints,
			protocol.OperationCampaignV1StagedRatioBasisPointsDenominator,
		})
		state := finishAndCompare(ctx, t, harness, test.name, view, 1, test.first)
		if state == "awaiting-promotion" {
			promoted, err := store.Promote(ctx, MutationInput{OwnerUserID: owner, SessionID: session, CampaignID: view.CampaignID,
				IdempotencyDigest: campaignDigest(test.name + "-promote"), RequestFingerprint: campaignDigest(test.name + "-promote-request")})
			if err != nil {
				t.Fatal(err)
			}
			state = finishAndCompare(ctx, t, harness, test.name, promoted, 2, test.then)
		}
		if state != test.want {
			t.Errorf("%s: the campaign ended %s, want %s", test.name, state, test.want)
		}
	}
}

func finishAndCompare(ctx context.Context, t *testing.T, harness *testdb.Harness, name string, view View, stage uint64, outcomes []string) string {
	t.Helper()
	state := view.State
	var operation string
	for _, child := range view.Children {
		if child.StageNumber == stage {
			operation = child.OperationID
		}
	}
	index := 0
	for _, target := range view.Targets {
		if target.StageNumber != stage || index == len(outcomes) {
			continue
		}
		outcome := outcomes[index]
		index++
		if _, err := harness.AdminPool().Exec(ctx, `UPDATE operation_targets SET state=$3,terminal_at=clock_timestamp(),terminal_disposition=$3
			WHERE operation_id=$1 AND endpoint_id=$2`, operation, target.EndpointID, outcome); err != nil {
			t.Fatal(err)
		}
		var failed, finished, open int64
		if err := harness.AdminPool().QueryRow(ctx, `SELECT
			count(*) FILTER (WHERE state IN ('failed','expired','target-authority-revoked')),
			count(*) FILTER (WHERE state IN ('succeeded','failed','expired','target-authority-revoked')),
			count(*) FILTER (WHERE state IN ('queued','offered','acknowledged','running'))
			FROM operation_targets WHERE operation_id=$1`, operation).Scan(&failed, &finished, &open); err != nil {
			t.Fatal(err)
		}
		if state == "active" {
			switch {
			case finished > 0 && failed*int64(protocol.OperationCampaignV1StagedRatioBasisPointsDenominator) >= finished*int64(protocol.OperationCampaignV1AutomaticHaltFailureRatioBasisPoints):
				state = "halted"
			case open == 0 && stage == uint64(len(view.Stages)):
				state = "completed"
			case open == 0:
				state = "awaiting-promotion"
			}
		}
		var got, counted, stored string
		if err := harness.AdminPool().QueryRow(ctx, `SELECT campaign.state,stage.failed_targets||'/'||stage.finished_targets||'/'||stage.open_targets
			FROM operation_campaigns AS campaign JOIN operation_campaign_stages AS stage ON stage.campaign_id=campaign.id AND stage.stage_number=$2
			WHERE campaign.id=$1`, view.CampaignID, stage).Scan(&got, &stored); err != nil {
			t.Fatal(err)
		}
		if counted = fmt.Sprintf("%d/%d/%d", failed, finished, open); got != state || stored != counted {
			t.Fatalf("%s, stage %d, device %d (%s): state %s with totals %s, a count gives %s with %s", name, stage, index, outcome, got, stored, state, counted)
		}
	}
	return state
}
