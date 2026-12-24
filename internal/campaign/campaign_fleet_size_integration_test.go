package campaign

import (
	"context"
	"encoding/json"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type statementCounter struct{ count atomic.Int64 }

func (counter *statementCounter) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	counter.count.Add(1)
	return ctx
}

func (*statementCounter) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func seedCampaignFleet(ctx context.Context, t *testing.T, harness *testdb.Harness, ownerID string, count int) []string {
	t.Helper()
	first := seedCampaignEndpoint(ctx, t, harness, ownerID)
	seedCampaignPolicy(ctx, t, harness, first, 1)
	var others []string
	if err := harness.ApplicationPool().QueryRow(ctx, `WITH mac AS (
			INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
			SELECT gen_random_uuid(),'Fleet Mac '||number,'test','active',$1,clock_timestamp(),'macos','/opt/homebrew'
			FROM generate_series(2,$2::integer) AS number RETURNING id
		), device_key AS (
			INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at)
			SELECT gen_random_uuid(),id,1,convert_to(id::text,'UTF8'),'active',clock_timestamp() FROM mac
		), bundle AS (
			INSERT INTO policy_effective_bundles(device_id,effective_revision,baseline_revision,signing_epoch,issued_at,canonical_payload_digest,authenticated_envelope_digest,transport,transport_digest)
			SELECT id,1,1,1,clock_timestamp(),sha256(convert_to('effective'||id,'UTF8')),sha256(convert_to('envelope'||id,'UTF8')),'transport',sha256(convert_to('transport'||id,'UTF8')) FROM mac
		) SELECT array_agg(id::text) FROM mac`, ownerID, count).Scan(&others); err != nil {
		t.Fatal(err)
	}
	return append(others, first)
}

// A campaign reaches a whole fleet. Its cost grows with the operations that it
// is made of, each for as many devices as one may have, and not with each
// device.
func TestCampaignReachesAWholeFleet(t *testing.T) {
	t.Parallel()
	harness := startCampaignDatabase(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	const fleet = 5000
	// A child operation takes about 20 statements, and every action has some of
	// its own. One statement for each device would be far above this.
	const statementsPerChild, statementsPerAction = 30, 60
	ownerID, sessionID := seedCampaignOwner(ctx, t, harness)
	macs := seedCampaignFleet(ctx, t, harness, ownerID, fleet)
	counter := &statementCounter{}
	config := harness.ApplicationPool().Config()
	config.ConnConfig.Tracer = counter
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	store := NewStore(pool, command.NewStore(pool))
	run := func(name string, action func() (View, error)) View {
		t.Helper()
		before, start := counter.count.Load(), time.Now()
		view, err := action()
		if err != nil {
			t.Fatalf("%s a campaign for %d devices: %v", name, fleet, err)
		}
		statements := counter.count.Load() - before
		t.Logf("%s: %d statements, %s", name, statements, time.Since(start))
		if most := int64(statementsPerAction + statementsPerChild*len(view.Children)); statements > most {
			t.Errorf("%s took %d statements for %d operations, want at most %d", name, statements, len(view.Children), most)
		}
		return view
	}
	half := protocol.OperationCampaignV1StagedRatioBasisPointsDenominator / 2
	created := run("create", func() (View, error) {
		return store.Create(ctx, CreateInput{OwnerUserID: ownerID, SessionID: sessionID,
			IdempotencyDigest: campaignDigest("fleet"), RequestFingerprint: campaignDigest("fleet-request"),
			Operation:         protocol.HomebrewPolicyOperationV1Install,
			Target:            protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/sl"},
			TargetEndpointIDs: macs, CumulativeStageBasisPoints: []uint64{half, 2 * half}})
	})
	if created.Counts.Queued != fleet/2 || created.Counts.Pending != fleet/2 || len(created.Targets) != fleet {
		t.Fatalf("created campaign counts = %#v", created.Counts)
	}
	if encoded, err := json.Marshal(created.Targets[fleet-1]); err != nil || len(encoded) > targetResponseBytes {
		t.Errorf("one target takes %d bytes, more than the %d allowed for", len(encoded), targetResponseBytes)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE operation_campaigns SET state='awaiting-promotion' WHERE id=$1`, created.CampaignID); err != nil {
		t.Fatal(err)
	}
	promoted := run("promote", func() (View, error) {
		return store.Promote(ctx, MutationInput{OwnerUserID: ownerID, SessionID: sessionID, CampaignID: created.CampaignID,
			IdempotencyDigest: campaignDigest("fleet-promote"), RequestFingerprint: campaignDigest("fleet-promote-request")})
	})
	if promoted.Counts.Queued != fleet || promoted.CurrentStage != 2 {
		t.Fatalf("promoted campaign = stage %d, counts %#v", promoted.CurrentStage, promoted.Counts)
	}
	run("read", func() (View, error) { return store.Read(ctx, ownerID, sessionID, created.CampaignID) })
	cancelled := run("cancel", func() (View, error) {
		return store.Cancel(ctx, MutationInput{OwnerUserID: ownerID, SessionID: sessionID, CampaignID: created.CampaignID,
			IdempotencyDigest: campaignDigest("fleet-cancel"), RequestFingerprint: campaignDigest("fleet-cancel-request")})
	})
	if cancelled.State != "cancelled" || cancelled.Counts.Cancelled != fleet {
		t.Fatalf("cancelled campaign = %s, counts %#v", cancelled.State, cancelled.Counts)
	}
	var events, outbox int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*),count(outbox.payload) FROM audit_events AS event
		LEFT JOIN outbox_events AS outbox ON outbox.payload->>'auditEventId'=event.id::text
		WHERE event.event_type='operation.target.terminal' AND event.data->>'targetState'='cancelled'`).Scan(&events, &outbox); err != nil {
		t.Fatal(err)
	}
	if events != fleet || outbox != fleet {
		t.Errorf("cancel recorded %d audit events and %d outbox records, want %d of each", events, outbox, fleet)
	}
}
