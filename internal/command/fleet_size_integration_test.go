package command

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// seedOperationFleet seeds active Macs that follow the fleet policy.
func seedOperationFleet(ctx context.Context, t *testing.T, harness *testdb.Harness, ownerID string, count int) []string {
	t.Helper()
	first := seedOperationEndpoint(ctx, t, harness, ownerID)
	seedOperationEffectivePolicy(ctx, t, harness, first.endpointID, 1)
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
	return append(others, first.endpointID)
}

// The record of an operation's targets is larger than one message to a device
// well below the most targets an operation may have. A repeated create must
// still answer with the operation that the first one made.
func TestLargestOperationAnswersARepeatedCreate(t *testing.T) {
	t.Parallel()
	harness := startOperationSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	ownerID, sessionID := seedOperationOwner(ctx, t, harness)
	macs := seedOperationFleet(ctx, t, harness, ownerID, int(protocol.OperationCommandOperationTargets)) // #nosec G115 -- a small protocol limit.
	service := NewStore(harness.ApplicationPool())
	input := operationCreateInput(ownerID, sessionID, macs, "largest")
	first, err := service.Create(ctx, input)
	if err != nil {
		t.Fatal(err)
	}
	again, err := service.Create(ctx, input)
	if err != nil {
		t.Fatalf("repeated create of an operation with %d devices: %v", len(macs), err)
	}
	if !again.Replayed || again.Request.OperationID != first.Request.OperationID || len(again.Targets) != len(macs) {
		t.Fatalf("repeated create = operation %s with %d devices, replayed %t; want %s with %d", again.Request.OperationID, len(again.Targets), again.Replayed, first.Request.OperationID, len(macs))
	}
}

// Creating an operation takes the same number of statements for one device as
// for the most it may have, with and without a version ceiling to check.
func TestOperationCreateStatementsDoNotGrowWithDevices(t *testing.T) {
	t.Parallel()
	harness := startOperationSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	ownerID, sessionID := seedOperationOwner(ctx, t, harness)
	macs := seedOperationFleet(ctx, t, harness, ownerID, int(protocol.OperationCommandOperationTargets)) // #nosec G115 -- a small protocol limit.
	pool, counter := countingPool(ctx, t, harness)
	service := NewStore(pool)
	create := func(key string, targets []string) int64 {
		t.Helper()
		before, start := counter.count.Load(), time.Now()
		if _, err := service.Create(ctx, operationCreateInput(ownerID, sessionID, targets, key)); err != nil {
			t.Fatalf("create %s: %v", key, err)
		}
		count := counter.count.Load() - before
		t.Logf("%s: %d devices, %d statements, %s", key, len(targets), count, time.Since(start))
		return count
	}
	create("warm-up", macs[:1])
	if one, all := create("one", macs[:1]), create("all", macs); one != all {
		t.Errorf("create took %d statements for %d devices, %d for one", all, len(macs), one)
	}
	// Every Mac reports the capped package as current, so the ceiling admits it.
	seedReportedFormula(ctx, t, harness, "sl")
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO policy_version_ceilings(baseline_revision,package_kind,package_identity,maximum_version) VALUES(1,'formula','homebrew/core/sl','9.0')`); err != nil {
		t.Fatal(err)
	}
	if one, all := create("one-capped", macs[:1]), create("all-capped", macs); one != all {
		t.Errorf("create under a ceiling took %d statements for %d devices, %d for one", all, len(macs), one)
	}
	// One Mac that would move above the ceiling refuses the operation. The
	// evidence of the others does not stand in for it.
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE device_homebrew_inventory_current_packages
		SET facts='{"installed":[{"version":"5.0"}],"outdated":true,"currentVersion":"9.1"}' WHERE device_id=$1`, macs[7]); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Create(ctx, operationCreateInput(ownerID, sessionID, macs, "one-above")); !errors.Is(err, ErrVersionCeiling) {
		t.Fatalf("create with one Mac above the ceiling = %v, want %v", err, ErrVersionCeiling)
	}
	create("others", append(append([]string{}, macs[:7]...), macs[8:]...))
}

// seedReportedFormula makes every Mac report version 5.0 of a formula as its
// newest one.
func seedReportedFormula(ctx context.Context, t *testing.T, harness *testdb.Harness, token string) {
	t.Helper()
	seed, err := harness.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = seed.Rollback(context.Background()) }()
	for _, statement := range []string{
		`CREATE TEMP TABLE reported ON COMMIT DROP AS SELECT id AS device_id,gen_random_uuid() AS observation_id,sha256(convert_to(id::text,'UTF8')) AS digest FROM managed_endpoints`,
		`INSERT INTO homebrew_inventory_evidence_descriptors(device_id,evidence_digest,codec,raw_byte_length,created_at) SELECT device_id,digest,'gzip',1,clock_timestamp() FROM reported`,
		`INSERT INTO homebrew_inventory_observations(device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,last_seen_accepted_at,agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome)
			SELECT device_id,observation_id,now(),now(),now(),now(),'1','5','hash',digest,true,'baseline' FROM reported`,
		`INSERT INTO device_homebrew_inventory_heads(device_id,observation_id,history_observation_id,collected_at,content_hash,catalogue_metadata,accepted_at) SELECT device_id,observation_id,observation_id,now(),'hash','[]',now() FROM reported`,
		`INSERT INTO device_homebrew_inventory_current_packages(device_id,kind,tap_key,token,observation_id,first_observed_at,facts)
			SELECT device_id,'formula','homebrew/core','` + token + `',observation_id,now(),'{"installed":[{"version":"5.0","installedOnRequest":true}],"outdated":false,"currentVersion":null}' FROM reported`,
	} {
		if _, err := seed.Exec(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	if err := seed.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

// Each device of one operation is bound to the policy that it follows itself:
// its own, its group's or the fleet's.
func TestOneOperationBindsEachDeviceToItsOwnPolicy(t *testing.T) {
	t.Parallel()
	harness := startOperationSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	ownerID, sessionID := seedOperationOwner(ctx, t, harness)
	macs := seedOperationFleet(ctx, t, harness, ownerID, 3)
	own, grouped, fleet := macs[0], macs[1], macs[2]
	seedOperationScopedEffectivePolicy(ctx, t, harness, own, 2)
	seedOperationScopedEffectivePolicy(ctx, t, harness, grouped, 3)
	if _, err := harness.MigrationPool().Exec(ctx, `WITH made AS (
			INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES(gen_random_uuid(),'Policy group',1,$1,now(),now()) RETURNING id
		), revision AS (
			INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) SELECT id,1,'Policy group',sha256('group'),$1,now() FROM made
		), member AS (
			INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) SELECT id,1,$2 FROM made
		) UPDATE policy_scoped_activations SET selector_kind='group',endpoint_id=NULL,group_id=made.id,group_revision=1,group_priority=5 FROM made WHERE baseline_revision=3`, ownerID, grouped); err != nil {
		t.Fatal(err)
	}
	created, err := NewStore(harness.ApplicationPool()).Create(ctx, operationCreateInput(ownerID, sessionID, macs, "mixed"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]uint64{own: 2, grouped: 3, fleet: 1}
	for _, target := range created.Targets {
		if got := target.PolicyIdentity.EffectiveRevision; got != want[target.TargetBinding.EndpointID] {
			t.Errorf("device follows policy %d, want %d", got, want[target.TargetBinding.EndpointID])
		}
	}
	if len(created.Targets) != len(want) {
		t.Errorf("operation has %d devices, want %d", len(created.Targets), len(want))
	}
}

// A read-only command to as many devices reaches each of them, and shows in the
// command history.
func TestLargestCommandIsDeliveredAndListed(t *testing.T) {
	t.Parallel()
	harness := startOperationSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	ownerID, sessionID := seedOperationOwner(ctx, t, harness)
	macs := seedOperationFleet(ctx, t, harness, ownerID, int(protocol.OperationCommandOperationTargets)) // #nosec G115 -- a small protocol limit.
	slices.Sort(macs)
	service := NewStore(harness.ApplicationPool())
	session := auth.Session{ID: sessionID, UserID: ownerID, Scope: auth.GeneralSession}
	created, err := service.CreateCommand(ctx, session, CommandDoctor, nil, macs)
	if err != nil {
		t.Fatal(err)
	}
	offer, err := service.NextCommandOffer(ctx, macs[0])
	if err != nil || offer.OperationID != created.ID {
		t.Errorf("offer of a command with %d devices = %q, %v; want %q", len(macs), offer.OperationID, err, created.ID)
	}
	listed, err := service.ListCommands(ctx, session, "", 10)
	if err != nil {
		t.Fatalf("command history with a command for %d devices: %v", len(macs), err)
	}
	if items := listed.(commandListResponse).Items; len(items) != 1 || len(items[0].TargetEndpointIDs) != len(macs) {
		t.Fatalf("command history = %d commands, want one with %d devices", len(items), len(macs))
	}
}

// The order in which a person picks the devices of a command does not matter.
func TestCommandTakesDevicesInAnyOrder(t *testing.T) {
	t.Parallel()
	harness := startOperationSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	ownerID, sessionID := seedOperationOwner(ctx, t, harness)
	macs := seedOperationFleet(ctx, t, harness, ownerID, 2)
	slices.Sort(macs)
	slices.Reverse(macs)
	session := auth.Session{ID: sessionID, UserID: ownerID, Scope: auth.GeneralSession}
	if _, err := NewStore(harness.ApplicationPool()).CreateCommand(ctx, session, CommandDoctor, nil, macs); err != nil {
		t.Fatalf("command to two devices, the later one first: %v", err)
	}
}
