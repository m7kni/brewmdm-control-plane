package campaign

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	policyservice "github.com/m7kni/brewmdm-control-plane/internal/policy"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/store/retentiondb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestCampaignSchemaProvidesFrozenAggregateRelations(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	harness := testdb.StartWithSchema(t, source)
	for _, relation := range []string{
		"operation_campaigns",
		"operation_campaign_stages",
		"operation_campaign_targets",
		"operation_campaign_children",
		"operation_campaign_group_provenance",
		"operation_campaign_mutation_receipts",
	} {
		var found bool
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT to_regclass('public.' || $1) IS NOT NULL`, relation).Scan(&found); err != nil {
			t.Fatalf("inspect %s: %v", relation, err)
		}
		if !found {
			t.Fatalf("relation %s is missing", relation)
		}
	}
}

func TestCampaignSchemaRejectsNonSHA256SnapshotDigest(t *testing.T) {
	t.Parallel()
	harness := startCampaignDatabase(t)
	ctx := context.Background()
	ownerID, sessionID := seedCampaignOwner(ctx, t, harness)
	endpointID := seedCampaignEndpoint(ctx, t, harness, ownerID)
	seedCampaignPolicy(ctx, t, harness, endpointID, 1)
	created, err := NewStore(harness.ApplicationPool(), command.NewStore(harness.ApplicationPool())).Create(ctx, CreateInput{
		OwnerUserID: ownerID, SessionID: sessionID,
		IdempotencyDigest: campaignDigest("digest-constraint-idempotency"), RequestFingerprint: campaignDigest("digest-constraint-request"),
		Operation:                  protocol.HomebrewPolicyOperationV1Install,
		Target:                     protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/sl"},
		TargetEndpointIDs:          []string{endpointID},
		CumulativeStageBasisPoints: []uint64{protocol.OperationCampaignV1StagedRatioBasisPointsDenominator},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE operation_campaigns
		SET target_snapshot_digest=$2 WHERE id=$1`, created.CampaignID, []byte{0x01}); err == nil {
		t.Fatal("one-byte campaign snapshot digest was accepted")
	}
}

func TestCampaignReadFailsClosedWhenSnapshotCustodyIsCorrupted(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		mutate func(context.Context, *testing.T, *testdb.Harness, View)
	}{
		{
			name: "malformed snapshot JSON",
			mutate: func(ctx context.Context, t *testing.T, harness *testdb.Harness, created View) {
				t.Helper()
				setCampaignSnapshot(ctx, t, harness, created.CampaignID, []byte("not-json"))
			},
		},
		{
			name: "noncanonical snapshot JSON",
			mutate: func(ctx context.Context, t *testing.T, harness *testdb.Harness, created View) {
				t.Helper()
				raw := readCampaignSnapshot(ctx, t, harness, created.CampaignID)
				setCampaignSnapshot(ctx, t, harness, created.CampaignID, append([]byte(" "), raw...))
			},
		},
		{
			name: "wrong digest",
			mutate: func(ctx context.Context, t *testing.T, harness *testdb.Harness, created View) {
				t.Helper()
				if _, err := harness.AdminPool().Exec(ctx, `UPDATE operation_campaigns
					SET target_snapshot_digest=$2 WHERE id=$1`, created.CampaignID, campaignDigest("wrong-snapshot-digest")); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "snapshot target identity disagreement",
			mutate: func(ctx context.Context, t *testing.T, harness *testdb.Harness, created View) {
				t.Helper()
				raw := readCampaignSnapshot(ctx, t, harness, created.CampaignID)
				changed := bytes.Replace(raw, []byte(created.Targets[0].EndpointID), []byte(uuid.NewString()), 1)
				setCampaignSnapshot(ctx, t, harness, created.CampaignID, changed)
			},
		},
		{
			name: "snapshot ordinal disagreement",
			mutate: func(ctx context.Context, t *testing.T, harness *testdb.Harness, created View) {
				t.Helper()
				raw := readCampaignSnapshot(ctx, t, harness, created.CampaignID)
				changed := bytes.Replace(raw, []byte(`"ordinal":0`), []byte(`"ordinal":9`), 1)
				setCampaignSnapshot(ctx, t, harness, created.CampaignID, changed)
			},
		},
		{
			name: "snapshot stage disagreement",
			mutate: func(ctx context.Context, t *testing.T, harness *testdb.Harness, created View) {
				t.Helper()
				raw := readCampaignSnapshot(ctx, t, harness, created.CampaignID)
				changed := bytes.Replace(raw, []byte(`"stageNumber":1`), []byte(`"stageNumber":2`), 1)
				setCampaignSnapshot(ctx, t, harness, created.CampaignID, changed)
			},
		},
		{
			name: "normalized stage disagreement",
			mutate: func(ctx context.Context, t *testing.T, harness *testdb.Harness, created View) {
				t.Helper()
				if _, err := harness.AdminPool().Exec(ctx, `UPDATE operation_campaign_targets
					SET stage_number=1 WHERE campaign_id=$1 AND stage_number=2`, created.CampaignID); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "coupled unsorted normalized snapshot",
			mutate: func(ctx context.Context, t *testing.T, harness *testdb.Harness, created View) {
				t.Helper()
				first, err := campaignUUID(created.Targets[0].EndpointID)
				if err != nil {
					t.Fatal(err)
				}
				second, err := campaignUUID(created.Targets[1].EndpointID)
				if err != nil {
					t.Fatal(err)
				}
				raw, _, err := campaignSnapshot([]uuid.UUID{second, first}, created.Stages)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := harness.AdminPool().Exec(ctx, `UPDATE operation_campaign_targets
					SET target_ordinal=target_ordinal+100 WHERE campaign_id=$1`, created.CampaignID); err != nil {
					t.Fatal(err)
				}
				if _, err := harness.AdminPool().Exec(ctx, `UPDATE operation_campaign_targets SET
						target_ordinal=CASE endpoint_id WHEN $2 THEN 1 ELSE 0 END,
						stage_number=CASE endpoint_id WHEN $2 THEN 2 ELSE 1 END
					WHERE campaign_id=$1`, created.CampaignID, first); err != nil {
					t.Fatal(err)
				}
				setCampaignSnapshot(ctx, t, harness, created.CampaignID, raw)
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			harness := startCampaignDatabase(t)
			ctx := context.Background()
			ownerID, sessionID := seedCampaignOwner(ctx, t, harness)
			firstEndpointID := seedCampaignEndpoint(ctx, t, harness, ownerID)
			secondEndpointID := seedCampaignEndpoint(ctx, t, harness, ownerID)
			seedCampaignPolicy(ctx, t, harness, firstEndpointID, 1)
			seedCampaignPolicy(ctx, t, harness, secondEndpointID, 2)
			store := NewStore(harness.ApplicationPool(), command.NewStore(harness.ApplicationPool()))
			created, err := store.Create(ctx, CreateInput{
				OwnerUserID: ownerID, SessionID: sessionID,
				IdempotencyDigest: campaignDigest("snapshot-attestation-idempotency"), RequestFingerprint: campaignDigest("snapshot-attestation-request"),
				Operation:         protocol.HomebrewPolicyOperationV1Install,
				Target:            protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/sl"},
				TargetEndpointIDs: []string{firstEndpointID, secondEndpointID},
				CumulativeStageBasisPoints: []uint64{
					protocol.OperationCampaignV1AutomaticHaltFailureRatioBasisPoints,
					protocol.OperationCampaignV1StagedRatioBasisPointsDenominator,
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			test.mutate(ctx, t, harness, created)
			if _, err := store.Read(ctx, ownerID, sessionID, created.CampaignID); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("corrupt snapshot read error = %v, want ErrUnavailable", err)
			}
		})
	}
}

func TestCreateFreezesStagesAndMaterializesOnlyTheActiveStage(t *testing.T) {
	t.Parallel()
	harness := startCampaignDatabase(t)
	ctx := context.Background()
	ownerID, sessionID := seedCampaignOwner(ctx, t, harness)
	endpoints := make([]string, 0, 3)
	for index := 0; index < 3; index++ {
		endpointID := seedCampaignEndpoint(ctx, t, harness, ownerID)
		seedCampaignPolicy(ctx, t, harness, endpointID, int64(index+1))
		endpoints = append(endpoints, endpointID)
	}
	store := NewStore(harness.ApplicationPool(), command.NewStore(harness.ApplicationPool()))
	input := CreateInput{
		OwnerUserID: ownerID, SessionID: sessionID,
		IdempotencyDigest: campaignDigest("create-idempotency"), RequestFingerprint: campaignDigest("create-request"),
		Operation:         protocol.HomebrewPolicyOperationV1Install,
		Target:            protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/sl"},
		TargetEndpointIDs: endpoints,
		CumulativeStageBasisPoints: []uint64{
			protocol.OperationCampaignV1AutomaticHaltFailureRatioBasisPoints,
			protocol.OperationCampaignV1StagedRatioBasisPointsDenominator,
		},
	}
	created, err := store.Create(ctx, input)
	if err != nil {
		t.Fatal(err)
	}
	if created.State != "active" || created.CurrentStage != 1 || len(created.Stages) != 2 || len(created.Targets) != 3 {
		t.Fatalf("created campaign = %#v", created)
	}
	if len(created.Children) != 1 || created.Children[0].StageNumber != 1 || created.Counts.Queued != 1 || created.Counts.Pending != 2 {
		t.Fatalf("initial materialization = children %#v counts %#v", created.Children, created.Counts)
	}
	replayed, err := store.Create(ctx, input)
	if err != nil || !replayed.Replayed || replayed.CampaignID != created.CampaignID {
		t.Fatalf("replay = (%#v, %v)", replayed, err)
	}
	changed := input
	changed.RequestFingerprint = campaignDigest("changed-request")
	if _, err := store.Create(ctx, changed); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed replay error = %v, want ErrConflict", err)
	}
}

func TestStageMaterializesOnlyBoundedExistingOperationChildren(t *testing.T) {
	t.Parallel()
	harness := startCampaignDatabase(t)
	ctx := context.Background()
	ownerID, sessionID := seedCampaignOwner(ctx, t, harness)
	targetCount := int(protocol.OperationCommandOperationTargets) + 1
	if uint64(targetCount) > MaximumTargets() {
		t.Fatalf("campaign target maximum %d does not exceed child operation maximum %d", MaximumTargets(), protocol.OperationCommandOperationTargets)
	}
	endpoints := make([]string, 0, targetCount)
	for index := 0; index < targetCount; index++ {
		endpointID := seedCampaignEndpoint(ctx, t, harness, ownerID)
		seedCampaignPolicy(ctx, t, harness, endpointID, int64(index+1))
		endpoints = append(endpoints, endpointID)
	}
	store := NewStore(harness.ApplicationPool(), command.NewStore(harness.ApplicationPool()))
	created, err := store.Create(ctx, CreateInput{
		OwnerUserID: ownerID, SessionID: sessionID,
		IdempotencyDigest: campaignDigest("bounded-children-idempotency"), RequestFingerprint: campaignDigest("bounded-children-request"),
		Operation:                  protocol.HomebrewPolicyOperationV1Install,
		Target:                     protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/sl"},
		TargetEndpointIDs:          endpoints,
		CumulativeStageBasisPoints: []uint64{protocol.OperationCampaignV1StagedRatioBasisPointsDenominator},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(created.Children) != 2 || created.Counts.Queued != uint64(targetCount) || created.Counts.Pending != 0 {
		t.Fatalf("bounded materialization = children %#v counts %#v", created.Children, created.Counts)
	}
	rows, err := harness.ApplicationPool().Query(ctx, `SELECT child.operation_id::text,count(target.endpoint_id)
		FROM operation_campaign_children AS child
		JOIN operation_targets AS target ON target.operation_id=child.operation_id
		WHERE child.campaign_id=$1
		GROUP BY child.operation_id
		ORDER BY child.operation_id`, created.CampaignID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var children, total uint64
	for rows.Next() {
		var operationID string
		var targets int64
		if err := rows.Scan(&operationID, &targets); err != nil {
			t.Fatal(err)
		}
		if _, err := campaignUUID(operationID); err != nil || targets <= 0 || uint64(targets) > protocol.OperationCommandOperationTargets {
			t.Fatalf("child %q target count = %d, maximum %d", operationID, targets, protocol.OperationCommandOperationTargets)
		}
		children++
		total += uint64(targets) // #nosec G115 -- targets is checked positive above.
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if children != uint64(len(created.Children)) || total != uint64(targetCount) {
		t.Fatalf("persisted children = %d targets = %d, want %d/%d", children, total, len(created.Children), targetCount)
	}
}

// Interrupt the actual UPDATE after all state checks have succeeded. The
// caller retries the same mutation after each injected failure.
func interruptCampaignWrites(t *testing.T, h *testdb.Harness, mutate func(context.Context, MutationInput) (View, error), input MutationInput, tables ...string) {
	t.Helper()
	ctx := t.Context()
	if _, err := h.MigrationPool().Exec(ctx, `CREATE FUNCTION interrupt_campaign_write() RETURNS trigger LANGUAGE plpgsql AS $$
	BEGIN RAISE EXCEPTION 'statement cancelled' USING ERRCODE='57014'; END $$`); err != nil {
		t.Fatal(err)
	}
	for _, table := range tables {
		relation := pgx.Identifier{table}.Sanitize()
		event := "UPDATE OF state"
		if table == "operation_campaign_stages" {
			event = "UPDATE OF promoted_at"
		}
		if _, err := h.MigrationPool().Exec(ctx, `CREATE TRIGGER interrupt_write BEFORE `+event+` ON `+relation+` FOR EACH ROW EXECUTE FUNCTION interrupt_campaign_write()`); err != nil {
			t.Fatal(err)
		}
		if _, err := mutate(ctx, input); !errors.Is(err, ErrUnavailable) {
			t.Errorf("cancelled update of %s returned %v, want ErrUnavailable", table, err)
		}
		if _, err := h.MigrationPool().Exec(ctx, `DROP TRIGGER interrupt_write ON `+relation); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPromotionMaterializesNextStageAndTerminalFailureHalts(t *testing.T) {
	t.Parallel()
	harness := startCampaignDatabase(t)
	ctx := context.Background()
	ownerID, sessionID := seedCampaignOwner(ctx, t, harness)
	endpoints := make([]string, 0, 3)
	for index := 0; index < 3; index++ {
		endpointID := seedCampaignEndpoint(ctx, t, harness, ownerID)
		seedCampaignPolicy(ctx, t, harness, endpointID, int64(index+1))
		endpoints = append(endpoints, endpointID)
	}
	store := NewStore(harness.ApplicationPool(), command.NewStore(harness.ApplicationPool()))
	created, err := store.Create(ctx, CreateInput{
		OwnerUserID: ownerID, SessionID: sessionID,
		IdempotencyDigest: campaignDigest("promotion-create-idempotency"), RequestFingerprint: campaignDigest("promotion-create-request"),
		Operation:         protocol.HomebrewPolicyOperationV1Install,
		Target:            protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/sl"},
		TargetEndpointIDs: endpoints,
		CumulativeStageBasisPoints: []uint64{
			protocol.OperationCampaignV1AutomaticHaltFailureRatioBasisPoints,
			protocol.OperationCampaignV1StagedRatioBasisPointsDenominator,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE operation_targets
		SET state='succeeded',terminal_at=clock_timestamp(),terminal_disposition='succeeded'
		WHERE operation_id=$1`, created.Children[0].OperationID); err != nil {
		t.Fatal(err)
	}
	var persistedState string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT state FROM operation_campaigns WHERE id=$1`, created.CampaignID).Scan(&persistedState); err != nil || persistedState != "awaiting-promotion" {
		t.Fatalf("persisted campaign state = %q, %v", persistedState, err)
	}
	waiting, err := store.Read(ctx, ownerID, sessionID, created.CampaignID)
	if err != nil || waiting.State != "awaiting-promotion" {
		t.Fatalf("waiting campaign = (%#v, %v)", waiting, err)
	}
	mutation := MutationInput{
		OwnerUserID: ownerID, SessionID: sessionID, CampaignID: created.CampaignID,
		IdempotencyDigest: campaignDigest("promote-idempotency"), RequestFingerprint: campaignDigest("promote-request"),
	}
	interruptCampaignWrites(t, harness, store.Promote, mutation, "operation_campaign_stages", "operation_campaigns")
	promoted, err := store.Promote(ctx, mutation)
	if err != nil {
		t.Fatal(err)
	}
	if promoted.State != "active" || promoted.CurrentStage != 2 || len(promoted.Children) != 2 || promoted.Counts.Queued != 2 || promoted.Counts.Pending != 0 {
		t.Fatalf("promoted campaign = %#v", promoted)
	}
	replayed, err := store.Promote(ctx, mutation)
	if err != nil || !replayed.Replayed || replayed.CampaignID != created.CampaignID {
		t.Fatalf("promotion replay = (%#v, %v)", replayed, err)
	}
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE operation_targets
		SET state='failed',terminal_at=clock_timestamp(),terminal_disposition='failed'
		WHERE operation_id=$1 AND endpoint_id=(
			SELECT endpoint_id FROM operation_targets WHERE operation_id=$1 ORDER BY endpoint_id LIMIT 1
		)`, promoted.Children[1].OperationID); err != nil {
		t.Fatal(err)
	}
	halted, err := store.Read(ctx, ownerID, sessionID, created.CampaignID)
	if err != nil || halted.State != "halted" || halted.Counts.Failed != 1 || halted.Counts.Queued != 1 {
		t.Fatalf("halted campaign = (%#v, %v)", halted, err)
	}
	var queuedEndpoint string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT endpoint_id::text FROM operation_targets
		WHERE operation_id=$1 AND state='queued'`, promoted.Children[1].OperationID).Scan(&queuedEndpoint); err != nil {
		t.Fatal(err)
	}
	binding := seedCampaignDeviceSession(ctx, t, harness, queuedEndpoint)
	if _, err := command.NewStore(harness.ApplicationPool()).NextOffer(ctx, binding); !errors.Is(err, command.ErrNotFound) {
		t.Fatalf("halted campaign queued offer error = %v, want ErrNotFound", err)
	}
}

func TestCampaignPromotionLocksMaterializationQuotaBeforePolicyState(t *testing.T) {
	t.Parallel()
	harness := startCampaignDatabase(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ownerID, sessionID := seedCampaignOwner(ctx, t, harness)
	endpoints := make([]string, 0, 3)
	for index := 0; index < 3; index++ {
		endpointID := seedCampaignEndpoint(ctx, t, harness, ownerID)
		seedCampaignPolicy(ctx, t, harness, endpointID, int64(index+1))
		endpoints = append(endpoints, endpointID)
	}
	commandStore := command.NewStore(harness.ApplicationPool())
	store := NewStore(harness.ApplicationPool(), commandStore)
	created, err := store.Create(ctx, CreateInput{
		OwnerUserID: ownerID, SessionID: sessionID,
		IdempotencyDigest: campaignDigest("promotion-lock-order-create-idempotency"), RequestFingerprint: campaignDigest("promotion-lock-order-create-request"),
		Operation:         protocol.HomebrewPolicyOperationV1Install,
		Target:            protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/sl"},
		TargetEndpointIDs: endpoints,
		CumulativeStageBasisPoints: []uint64{
			protocol.OperationCampaignV1AutomaticHaltFailureRatioBasisPoints,
			protocol.OperationCampaignV1StagedRatioBasisPointsDenominator,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE operation_targets
		SET state='succeeded',terminal_at=clock_timestamp(),terminal_disposition='succeeded'
		WHERE operation_id=$1`, created.Children[0].OperationID); err != nil {
		t.Fatal(err)
	}

	blocker, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback(context.Background()) }()
	if _, err := blocker.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('account-in-flight-operations',0))`); err != nil {
		t.Fatal(err)
	}
	promotionResult := make(chan error, 1)
	go func() {
		_, promoteErr := store.Promote(ctx, MutationInput{
			OwnerUserID: ownerID, SessionID: sessionID, CampaignID: created.CampaignID,
			IdempotencyDigest: campaignDigest("promotion-lock-order-idempotency"), RequestFingerprint: campaignDigest("promotion-lock-order-request"),
		})
		promotionResult <- promoteErr
	}()
	waitForDatabaseLock(ctx, t, harness, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
	if _, err := policyservice.LockStateForUpdate(ctx, blocker); err != nil {
		t.Fatalf("lock policy state while promotion waits on quota = %v", err)
	}
	if err := blocker.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-promotionResult; err != nil {
		t.Fatalf("promotion after quota lock release = %v", err)
	}
}

func TestCampaignCreationLocksMaterializationQuotaBeforeEndpointSnapshot(t *testing.T) {
	t.Parallel()
	harness := startCampaignDatabase(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ownerID, sessionID := seedCampaignOwner(ctx, t, harness)
	endpointID := seedCampaignEndpoint(ctx, t, harness, ownerID)
	seedCampaignPolicy(ctx, t, harness, endpointID, 1)
	commandStore := command.NewStore(harness.ApplicationPool())
	store := NewStore(harness.ApplicationPool(), commandStore)

	blocker, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback(context.Background()) }()
	if err := commandStore.LockMaterializationInTx(ctx, blocker); err != nil {
		t.Fatal(err)
	}
	creationResult := make(chan error, 1)
	go func() {
		_, createErr := store.Create(ctx, CreateInput{
			OwnerUserID: ownerID, SessionID: sessionID,
			IdempotencyDigest: campaignDigest("creation-lock-order-idempotency"), RequestFingerprint: campaignDigest("creation-lock-order-request"),
			Operation:                  protocol.HomebrewPolicyOperationV1Install,
			Target:                     protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/sl"},
			TargetEndpointIDs:          []string{endpointID},
			CumulativeStageBasisPoints: []uint64{protocol.OperationCampaignV1StagedRatioBasisPointsDenominator},
		})
		creationResult <- createErr
	}()
	waitForDatabaseLock(ctx, t, harness, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
	if _, err := policyservice.LockStateForUpdate(ctx, blocker); err != nil {
		t.Fatalf("lock policy state while campaign creation waits on quota = %v", err)
	}
	var lockedEndpoint uuid.UUID
	if err := blocker.QueryRow(ctx, `SELECT id FROM managed_endpoints WHERE id=$1 FOR UPDATE`, endpointID).Scan(&lockedEndpoint); err != nil {
		t.Fatalf("lock endpoint while campaign creation waits on quota = %v", err)
	}
	if err := blocker.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-creationResult; err != nil {
		t.Fatalf("campaign creation after quota lock release = %v", err)
	}
}

func TestCreateRejectsIdempotencyKeyAlreadyUsedByAnotherCampaignAction(t *testing.T) {
	t.Parallel()
	harness := startCampaignDatabase(t)
	ctx := context.Background()
	ownerID, sessionID := seedCampaignOwner(ctx, t, harness)
	var endpoints []string
	for index := 0; index < 3; index++ {
		endpointID := seedCampaignEndpoint(ctx, t, harness, ownerID)
		seedCampaignPolicy(ctx, t, harness, endpointID, int64(index+1))
		endpoints = append(endpoints, endpointID)
	}
	store := NewStore(harness.ApplicationPool(), command.NewStore(harness.ApplicationPool()))
	created, err := store.Create(ctx, CreateInput{
		OwnerUserID: ownerID, SessionID: sessionID,
		IdempotencyDigest: campaignDigest("cross-action-create-idempotency"), RequestFingerprint: campaignDigest("cross-action-create-request"),
		Operation:         protocol.HomebrewPolicyOperationV1Install,
		Target:            protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/sl"},
		TargetEndpointIDs: endpoints,
		CumulativeStageBasisPoints: []uint64{
			protocol.OperationCampaignV1AutomaticHaltFailureRatioBasisPoints,
			protocol.OperationCampaignV1StagedRatioBasisPointsDenominator,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE operation_targets
		SET state='succeeded',terminal_at=clock_timestamp(),terminal_disposition='succeeded'
		WHERE operation_id=$1`, created.Children[0].OperationID); err != nil {
		t.Fatal(err)
	}
	sharedKey := campaignDigest("cross-action-shared-idempotency")
	if _, err := store.Promote(ctx, MutationInput{
		OwnerUserID: ownerID, SessionID: sessionID, CampaignID: created.CampaignID,
		IdempotencyDigest: sharedKey, RequestFingerprint: campaignDigest("cross-action-promote-request"),
	}); err != nil {
		t.Fatal(err)
	}
	_, err = store.Create(ctx, CreateInput{
		OwnerUserID: ownerID, SessionID: sessionID,
		IdempotencyDigest: sharedKey, RequestFingerprint: campaignDigest("cross-action-reused-create-request"),
		Operation:                  protocol.HomebrewPolicyOperationV1Install,
		Target:                     protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/figlet"},
		TargetEndpointIDs:          endpoints,
		CumulativeStageBasisPoints: []uint64{protocol.OperationCampaignV1StagedRatioBasisPointsDenominator},
	})
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("cross-action idempotency reuse error = %v, want ErrConflict", err)
	}
	var campaigns int64
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM operation_campaigns`).Scan(&campaigns); err != nil || campaigns != 1 {
		t.Fatalf("campaign count after rejected cross-action replay = %d, %v", campaigns, err)
	}
}

func TestPersistedAutomaticHaltUsesExactGeneratedRatioAndExcludesCancelled(t *testing.T) {
	t.Parallel()
	harness := startCampaignDatabase(t)
	ctx := context.Background()
	ownerID, sessionID := seedCampaignOwner(ctx, t, harness)
	denominator := protocol.OperationCampaignV1StagedRatioBasisPointsDenominator
	haltRatio := protocol.OperationCampaignV1AutomaticHaltFailureRatioBasisPoints
	divisor := campaignGCD(denominator, haltRatio)
	eligible, failures := denominator/divisor, haltRatio/divisor
	if failures == 0 || failures >= eligible || eligible+1 > MaximumTargets() {
		t.Fatalf("generated halt ratio %d/%d cannot form a bounded mixed cohort", haltRatio, denominator)
	}
	endpoints := make([]string, 0, eligible+1)
	for index := uint64(0); index < eligible+1; index++ {
		endpointID := seedCampaignEndpoint(ctx, t, harness, ownerID)
		seedCampaignPolicy(ctx, t, harness, endpointID, int64(index+1))
		endpoints = append(endpoints, endpointID)
	}
	store := NewStore(harness.ApplicationPool(), command.NewStore(harness.ApplicationPool()))
	created, err := store.Create(ctx, CreateInput{
		OwnerUserID: ownerID, SessionID: sessionID,
		IdempotencyDigest: campaignDigest("halt-ratio-idempotency"), RequestFingerprint: campaignDigest("halt-ratio-request"),
		Operation:                  protocol.HomebrewPolicyOperationV1Install,
		Target:                     protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/sl"},
		TargetEndpointIDs:          endpoints,
		CumulativeStageBasisPoints: []uint64{denominator},
	})
	if err != nil {
		t.Fatal(err)
	}
	operationID := created.Children[0].OperationID
	if _, err := harness.AdminPool().Exec(ctx, `WITH ordered AS (
		SELECT endpoint_id,row_number() OVER (ORDER BY endpoint_id) AS ordinal
		FROM operation_targets WHERE operation_id=$1
	) UPDATE operation_targets AS target
	SET state='succeeded',terminal_at=clock_timestamp(),terminal_disposition='succeeded'
	FROM ordered WHERE target.operation_id=$1 AND target.endpoint_id=ordered.endpoint_id AND ordered.ordinal <= $2`,
		operationID, eligible-failures); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.AdminPool().Exec(ctx, `WITH remaining AS (
		SELECT endpoint_id FROM operation_targets WHERE operation_id=$1 AND state='queued' ORDER BY endpoint_id LIMIT 1
	) UPDATE operation_targets AS target
	SET state='cancelled',terminal_at=clock_timestamp(),terminal_disposition='cancelled'
	FROM remaining WHERE target.operation_id=$1 AND target.endpoint_id=remaining.endpoint_id`, operationID); err != nil {
		t.Fatal(err)
	}
	var state string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT state FROM operation_campaigns WHERE id=$1`, created.CampaignID).Scan(&state); err != nil || state != "active" {
		t.Fatalf("campaign before exact threshold = %q, %v", state, err)
	}
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE operation_targets
		SET state='failed',terminal_at=clock_timestamp(),terminal_disposition='failed'
		WHERE operation_id=$1 AND state='queued'`, operationID); err != nil {
		t.Fatal(err)
	}
	view, err := store.Read(ctx, ownerID, sessionID, created.CampaignID)
	if err != nil || view.State != "halted" || view.Counts.Failed != failures || view.Counts.Succeeded != eligible-failures || view.Counts.Cancelled != 1 {
		t.Fatalf("campaign at exact generated threshold = (%#v, %v)", view, err)
	}
}

func TestOfferAdmissionRechecksCampaignAfterConcurrentHalt(t *testing.T) {
	t.Parallel()
	harness := startCampaignDatabase(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ownerID, sessionID := seedCampaignOwner(ctx, t, harness)
	bindings := make(map[string]command.DeviceBinding, 2)
	var endpoints []string
	for index := 0; index < 2; index++ {
		endpointID := seedCampaignEndpoint(ctx, t, harness, ownerID)
		seedCampaignPolicy(ctx, t, harness, endpointID, int64(index+1))
		endpoints = append(endpoints, endpointID)
		bindings[endpointID] = seedCampaignDeviceSession(ctx, t, harness, endpointID)
	}
	commandStore := command.NewStore(harness.ApplicationPool())
	store := NewStore(harness.ApplicationPool(), commandStore)
	created, err := store.Create(ctx, CreateInput{
		OwnerUserID: ownerID, SessionID: sessionID,
		IdempotencyDigest: campaignDigest("halt-admission-idempotency"), RequestFingerprint: campaignDigest("halt-admission-request"),
		Operation:                  protocol.HomebrewPolicyOperationV1Install,
		Target:                     protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/sl"},
		TargetEndpointIDs:          endpoints,
		CumulativeStageBasisPoints: []uint64{protocol.OperationCampaignV1StagedRatioBasisPointsDenominator},
	})
	if err != nil {
		t.Fatal(err)
	}
	// The poll has chosen its target from an active campaign, and stops just
	// before it checks the campaign again.
	barrier := newPolicyLockOrderBarrier(func(sql string) bool {
		return strings.HasPrefix(sql, "SELECT count(*) FROM operation_delivery_attempts")
	})
	defer barrier.open()
	paused := command.NewStore(policyLockOrderPool(ctx, t, harness, barrier))
	offerEndpoint := created.Targets[1].EndpointID
	result := make(chan error, 1)
	go func() {
		_, offerErr := paused.NextOffer(ctx, bindings[offerEndpoint])
		result <- offerErr
	}()
	select {
	case <-barrier.reached:
	case err := <-result:
		t.Fatalf("poll ended before it reached the campaign check: %v", err)
	}
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE operation_targets
		SET state='failed',terminal_at=clock_timestamp(),terminal_disposition='failed'
		WHERE operation_id=$1 AND endpoint_id=$2`, created.Children[0].OperationID, created.Targets[0].EndpointID); err != nil {
		t.Fatal(err)
	}
	var state string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT state FROM operation_campaigns WHERE id=$1`, created.CampaignID).Scan(&state); err != nil || state != "halted" {
		t.Fatalf("concurrent campaign state = %q, %v", state, err)
	}
	barrier.open()
	if err := <-result; !errors.Is(err, command.ErrNotFound) {
		t.Fatalf("offer admitted after committed halt: %v", err)
	}
	var targetState string
	var attempts int64
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT target.state,
		(SELECT count(*) FROM operation_delivery_attempts AS attempt
		 WHERE attempt.operation_id=target.operation_id AND attempt.endpoint_id=target.endpoint_id)
		FROM operation_targets AS target WHERE target.operation_id=$1 AND target.endpoint_id=$2`,
		created.Children[0].OperationID, offerEndpoint).Scan(&targetState, &attempts); err != nil {
		t.Fatal(err)
	}
	if targetState != "queued" || attempts != 0 {
		t.Fatalf("post-halt offer persistence = state %q attempts %d", targetState, attempts)
	}
}

// Direct and campaign targets are offered side by side, with no limit on how
// many devices work at once.
func TestConcurrentPollsAreAllOffered(t *testing.T) {
	t.Parallel()
	harness := startCampaignDatabase(t)
	ctx := context.Background()
	ownerID, sessionID := seedCampaignOwner(ctx, t, harness)
	directTargetCount := 2
	campaignTargetCount := 31
	targets := make([]string, 0, directTargetCount+campaignTargetCount)
	bindings := make([]command.DeviceBinding, 0, cap(targets))
	for index := 0; index < cap(targets); index++ {
		endpointID := seedCampaignEndpoint(ctx, t, harness, ownerID)
		seedCampaignPolicy(ctx, t, harness, endpointID, int64(index+1))
		targets = append(targets, endpointID)
		bindings = append(bindings, seedCampaignDeviceSession(ctx, t, harness, endpointID))
	}
	commandStore := command.NewStore(harness.ApplicationPool())
	if _, err := commandStore.Create(ctx, command.CreateInput{
		OwnerUserID: ownerID, SessionID: sessionID,
		IdempotencyDigest: campaignDigest("global-slots-direct-idempotency"), RequestFingerprint: campaignDigest("global-slots-direct-request"),
		Operation:         protocol.HomebrewPolicyOperationV1Install,
		Target:            protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/sl"},
		TargetEndpointIDs: targets[:directTargetCount],
	}); err != nil {
		t.Fatal(err)
	}
	campaignStore := NewStore(harness.ApplicationPool(), commandStore)
	if _, err := campaignStore.Create(ctx, CreateInput{
		OwnerUserID: ownerID, SessionID: sessionID,
		IdempotencyDigest: campaignDigest("global-slots-campaign-idempotency"), RequestFingerprint: campaignDigest("global-slots-campaign-request"),
		Operation:                  protocol.HomebrewPolicyOperationV1Install,
		Target:                     protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/figlet"},
		TargetEndpointIDs:          targets[directTargetCount:],
		CumulativeStageBasisPoints: []uint64{protocol.OperationCampaignV1StagedRatioBasisPointsDenominator},
	}); err != nil {
		t.Fatal(err)
	}
	type offerResult struct {
		binding command.DeviceBinding
		offer   protocol.OperationOfferV1
		err     error
	}
	start := make(chan struct{})
	results := make(chan offerResult, len(bindings))
	pollCtx := auth.NewDeliveryFixture(t)(ctx)
	var wait sync.WaitGroup
	for _, binding := range bindings {
		binding := binding
		wait.Add(1)
		go func() {
			defer wait.Done()
			<-start
			offer, err := commandStore.NextOffer(pollCtx, binding)
			results <- offerResult{binding: binding, offer: offer, err: err}
		}()
	}
	close(start)
	wait.Wait()
	close(results)
	var directOffered, campaignOffered int
	var replayCandidate offerResult
	directTargets := map[string]struct{}{targets[0]: {}, targets[1]: {}}
	for result := range results {
		if result.err != nil {
			t.Fatalf("NextOffer(%s) error = %v", result.binding.EndpointID, result.err)
		}
		if replayCandidate.offer.OperationID == "" {
			replayCandidate = result
		}
		if _, direct := directTargets[result.binding.EndpointID]; direct {
			directOffered++
		} else {
			campaignOffered++
		}
	}
	if directOffered != directTargetCount || campaignOffered != campaignTargetCount {
		t.Fatalf("offers = direct %d campaign %d, want %d and %d", directOffered, campaignOffered, directTargetCount, campaignTargetCount)
	}
	var persisted int64
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM operation_targets
		WHERE state IN ('offered','acknowledged','running')`).Scan(&persisted); err != nil {
		t.Fatal(err)
	}
	if persisted != int64(len(targets)) {
		t.Fatalf("persisted active targets = %d, want %d", persisted, len(targets))
	}
	replayed, err := commandStore.NextOffer(ctx, replayCandidate.binding)
	if err != nil || replayed != replayCandidate.offer {
		t.Fatalf("existing offer replay = (%#v, %v), want %#v", replayed, err, replayCandidate.offer)
	}
}

// Devices of another operation get their work while the first operation's
// devices are at work, after one of them loses its lease, and after the first
// operation is cancelled.
func TestOffersContinueThroughLeaseLossAndCancellation(t *testing.T) {
	t.Parallel()
	harness := startCampaignDatabase(t)
	ctx := context.Background()
	ownerID, sessionID := seedCampaignOwner(ctx, t, harness)
	const firstCount = 32
	bindings := make([]command.DeviceBinding, 0, firstCount+3)
	endpointIDs := make([]string, 0, cap(bindings))
	for index := 0; index < cap(bindings); index++ {
		endpointID := seedCampaignEndpoint(ctx, t, harness, ownerID)
		seedCampaignPolicy(ctx, t, harness, endpointID, int64(index+1))
		endpointIDs = append(endpointIDs, endpointID)
		bindings = append(bindings, seedCampaignDeviceSession(ctx, t, harness, endpointID))
	}
	commandStore := command.NewStore(harness.ApplicationPool())
	first, err := commandStore.Create(ctx, command.CreateInput{
		OwnerUserID: ownerID, SessionID: sessionID,
		IdempotencyDigest: campaignDigest("release-capacity-first-idempotency"), RequestFingerprint: campaignDigest("release-capacity-first-request"),
		Operation:         protocol.HomebrewPolicyOperationV1Install,
		Target:            protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/sl"},
		TargetEndpointIDs: endpointIDs[:firstCount],
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := commandStore.Create(ctx, command.CreateInput{
		OwnerUserID: ownerID, SessionID: sessionID,
		IdempotencyDigest: campaignDigest("release-capacity-second-idempotency"), RequestFingerprint: campaignDigest("release-capacity-second-request"),
		Operation:         protocol.HomebrewPolicyOperationV1Install,
		Target:            protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/figlet"},
		TargetEndpointIDs: endpointIDs[firstCount:],
	}); err != nil {
		t.Fatal(err)
	}
	offers := make([]protocol.OperationOfferV1, 0, firstCount)
	for _, binding := range bindings[:firstCount] {
		offer, err := commandStore.NextOffer(ctx, binding)
		if err != nil {
			t.Fatal(err)
		}
		offers = append(offers, offer)
	}
	if _, err := commandStore.NextOffer(ctx, bindings[firstCount]); err != nil {
		t.Fatalf("offer while %d devices are at work: %v", firstCount, err)
	}
	replayed, err := commandStore.NextOffer(ctx, bindings[0])
	if err != nil || replayed != offers[0] {
		t.Fatalf("offer replay = (%#v, %v), want %#v", replayed, err, offers[0])
	}
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE operation_delivery_attempts
		SET offered_at=clock_timestamp()-interval '3 minutes',lease_expires_at=clock_timestamp()-interval '1 second'
		WHERE id=$1`, offers[0].DeliveryAttemptID); err != nil {
		t.Fatal(err)
	}
	if err := commandStore.ReclaimLease(ctx, bindings[0].EndpointID, offers[0].OperationID, offers[0].DeliveryAttemptID); err != nil {
		t.Fatalf("reclaim expired lease: %v", err)
	}
	if _, err := commandStore.NextOffer(ctx, bindings[firstCount+1]); err != nil {
		t.Fatalf("offer after a lost lease: %v", err)
	}
	if _, err := commandStore.Cancel(ctx, command.CancelInput{
		OwnerUserID: ownerID, SessionID: sessionID, OperationID: first.Request.OperationID,
		IdempotencyDigest: campaignDigest("release-capacity-cancel-idempotency"), RequestFingerprint: campaignDigest("release-capacity-cancel-request"),
	}); err != nil {
		t.Fatalf("cancel first operation: %v", err)
	}
	if _, err := commandStore.NextOffer(ctx, bindings[firstCount+2]); err != nil {
		t.Fatalf("offer after the cancellation: %v", err)
	}
	var active, cancelled int64
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT
		count(*) FILTER (WHERE state IN ('offered','acknowledged','running')),
		count(*) FILTER (WHERE operation_id=$1 AND state='cancelled')
		FROM operation_targets`, first.Request.OperationID).Scan(&active, &cancelled); err != nil {
		t.Fatal(err)
	}
	if active != 3 || cancelled != firstCount {
		t.Fatalf("targets = active %d cancelled %d, want 3/%d", active, cancelled, firstCount)
	}
}

func TestCancelBetweenStagesLeavesNoWaitingTargets(t *testing.T) {
	t.Parallel()
	h := startCampaignDatabase(t)
	ctx := t.Context()
	owner, session := seedCampaignOwner(ctx, t, h)
	var endpoints []string
	for i := range 3 {
		id := seedCampaignEndpoint(ctx, t, h, owner)
		seedCampaignPolicy(ctx, t, h, id, int64(i+1))
		endpoints = append(endpoints, id)
	}
	store := NewStore(h.ApplicationPool(), command.NewStore(h.ApplicationPool()))
	created, err := store.Create(ctx, CreateInput{
		OwnerUserID: owner, SessionID: session,
		IdempotencyDigest: campaignDigest("create-staged"), RequestFingerprint: campaignDigest("create-staged-request"),
		Operation:         protocol.HomebrewPolicyOperationV1Install,
		Target:            protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/sl"},
		TargetEndpointIDs: endpoints,
		CumulativeStageBasisPoints: []uint64{
			protocol.OperationCampaignV1AutomaticHaltFailureRatioBasisPoints,
			protocol.OperationCampaignV1StagedRatioBasisPointsDenominator,
		},
	})
	if err != nil || len(created.Children) != 1 || created.Counts.Pending != 2 {
		t.Fatalf("create counts = %+v, err = %v", created.Counts, err)
	}
	if _, err := h.AdminPool().Exec(ctx, `UPDATE operation_targets
		SET state='succeeded',terminal_at=clock_timestamp(),terminal_disposition='succeeded'
		WHERE operation_id=$1`, created.Children[0].OperationID); err != nil {
		t.Fatal(err)
	}
	cancelled, err := store.Cancel(ctx, MutationInput{
		OwnerUserID: owner, SessionID: session, CampaignID: created.CampaignID,
		IdempotencyDigest: campaignDigest("cancel-staged"), RequestFingerprint: campaignDigest("cancel-staged-request"),
	})
	if err != nil || cancelled.State != "cancelled" {
		t.Fatalf("cancel = %s, err = %v", cancelled.State, err)
	}
	read, err := store.Read(ctx, owner, session, created.CampaignID)
	if err != nil {
		t.Fatal(err)
	}
	for _, view := range []View{cancelled, read} {
		if view.Counts.Pending != 0 || view.Counts.Cancelled != 2 || view.Counts.Succeeded != 1 || len(view.Children) != 1 {
			t.Fatalf("stopped campaign still has waiting targets or lost the completed stage: %+v", view.Counts)
		}
	}
}

func TestCancelAtomicallyTerminalizesCampaignTargetsAndReplays(t *testing.T) {
	t.Parallel()
	harness := startCampaignDatabase(t)
	ctx := context.Background()
	ownerID, sessionID := seedCampaignOwner(ctx, t, harness)
	endpoints := make([]string, 0, 3)
	for index := 0; index < cap(endpoints); index++ {
		endpointID := seedCampaignEndpoint(ctx, t, harness, ownerID)
		seedCampaignPolicy(ctx, t, harness, endpointID, int64(index+1))
		endpoints = append(endpoints, endpointID)
	}
	store := NewStore(harness.ApplicationPool(), command.NewStore(harness.ApplicationPool()))
	created, err := store.Create(ctx, CreateInput{
		OwnerUserID: ownerID, SessionID: sessionID,
		IdempotencyDigest: campaignDigest("cancel-create-idempotency"), RequestFingerprint: campaignDigest("cancel-create-request"),
		Operation:                  protocol.HomebrewPolicyOperationV1Install,
		Target:                     protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/sl"},
		TargetEndpointIDs:          endpoints,
		CumulativeStageBasisPoints: []uint64{protocol.OperationCampaignV1StagedRatioBasisPointsDenominator},
	})
	if err != nil {
		t.Fatal(err)
	}
	mutation := MutationInput{
		OwnerUserID: ownerID, SessionID: sessionID, CampaignID: created.CampaignID,
		IdempotencyDigest: campaignDigest("cancel-idempotency"), RequestFingerprint: campaignDigest("cancel-request"),
	}
	interruptCampaignWrites(t, harness, store.Cancel, mutation, "operation_campaigns", "operation_targets")
	cancelled, err := store.Cancel(ctx, mutation)
	if err != nil {
		t.Fatal(err)
	}
	if cancelled.State != "cancelled" || cancelled.Counts.Cancelled != uint64(len(endpoints)) || cancelled.Counts.Queued != 0 {
		t.Fatalf("cancelled campaign = %#v", cancelled)
	}
	replayed, err := store.Cancel(ctx, mutation)
	if err != nil || !replayed.Replayed || replayed.CampaignID != created.CampaignID {
		t.Fatalf("cancel replay = (%#v, %v)", replayed, err)
	}
	changed := mutation
	changed.RequestFingerprint = campaignDigest("changed-cancel-request")
	if _, err := store.Cancel(ctx, changed); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed cancel replay error = %v, want ErrConflict", err)
	}
}

func TestDirectOperationCancellationCannotBypassCampaignLifecycle(t *testing.T) {
	t.Parallel()
	harness := startCampaignDatabase(t)
	ctx := context.Background()
	ownerID, sessionID := seedCampaignOwner(ctx, t, harness)
	endpointID := seedCampaignEndpoint(ctx, t, harness, ownerID)
	seedCampaignPolicy(ctx, t, harness, endpointID, 1)
	commandStore := command.NewStore(harness.ApplicationPool())
	store := NewStore(harness.ApplicationPool(), commandStore)
	created, err := store.Create(ctx, CreateInput{
		OwnerUserID: ownerID, SessionID: sessionID,
		IdempotencyDigest: campaignDigest("child-cancel-create-idempotency"), RequestFingerprint: campaignDigest("child-cancel-create-request"),
		Operation:                  protocol.HomebrewPolicyOperationV1Install,
		Target:                     protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/sl"},
		TargetEndpointIDs:          []string{endpointID},
		CumulativeStageBasisPoints: []uint64{protocol.OperationCampaignV1StagedRatioBasisPointsDenominator},
	})
	if err != nil {
		t.Fatal(err)
	}
	child := created.Children[0]
	childView, err := commandStore.Read(ctx, command.ReadInput{
		OwnerUserID: ownerID, SessionID: sessionID, OperationID: child.OperationID, PageItems: 10,
	})
	if err != nil || childView.Campaign == nil || childView.Campaign.CampaignID != created.CampaignID || childView.Campaign.StageNumber != child.StageNumber || childView.Campaign.BatchNumber != child.BatchNumber {
		t.Fatalf("generic child detail campaign = (%#v, %v), want %s/%d/%d", childView.Campaign, err, created.CampaignID, child.StageNumber, child.BatchNumber)
	}
	listed, err := commandStore.List(ctx, command.ListInput{OwnerUserID: ownerID, SessionID: sessionID, PageItems: 10})
	if err != nil || len(listed.Operations) != 1 || listed.Operations[0].Campaign == nil || *listed.Operations[0].Campaign != *childView.Campaign {
		t.Fatalf("generic child list campaign = (%#v, %v), want detail campaign %#v", listed.Operations, err, childView.Campaign)
	}
	_, err = commandStore.Cancel(ctx, command.CancelInput{
		OwnerUserID: ownerID, SessionID: sessionID, OperationID: child.OperationID,
		IdempotencyDigest: campaignDigest("child-direct-cancel-idempotency"), RequestFingerprint: campaignDigest("child-direct-cancel-request"),
	})
	if !errors.Is(err, command.ErrConflict) {
		t.Fatalf("direct campaign-child cancellation error = %v, want ErrConflict", err)
	}
	view, err := store.Read(ctx, ownerID, sessionID, created.CampaignID)
	if err != nil || view.State != "active" || view.Counts.Queued != 1 || view.Counts.Cancelled != 0 {
		t.Fatalf("campaign after rejected child cancellation = (%#v, %v)", view, err)
	}
	var targetState string
	var cancellationReceipts int64
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT target.state,
		(SELECT count(*) FROM operation_cancel_receipts WHERE operation_id=$1)
		FROM operation_targets AS target WHERE target.operation_id=$1 AND target.endpoint_id=$2`, child.OperationID, endpointID).Scan(&targetState, &cancellationReceipts); err != nil {
		t.Fatal(err)
	}
	if targetState != "queued" || cancellationReceipts != 0 {
		t.Fatalf("rejected child cancellation state=%s receipts=%d, want queued/0", targetState, cancellationReceipts)
	}
}

func TestCancelRefusesRunningTargetWithoutPartialCampaignMutation(t *testing.T) {
	t.Parallel()
	harness := startCampaignDatabase(t)
	ctx := context.Background()
	ownerID, sessionID := seedCampaignOwner(ctx, t, harness)
	endpoints := make([]string, 0, 3)
	bindings := make([]command.DeviceBinding, 0, cap(endpoints))
	for index := 0; index < cap(endpoints); index++ {
		endpointID := seedCampaignEndpoint(ctx, t, harness, ownerID)
		seedCampaignPolicy(ctx, t, harness, endpointID, int64(index+1))
		endpoints = append(endpoints, endpointID)
		bindings = append(bindings, seedCampaignDeviceSession(ctx, t, harness, endpointID))
	}
	commandStore := command.NewStore(harness.ApplicationPool())
	store := NewStore(harness.ApplicationPool(), commandStore)
	created, err := store.Create(ctx, CreateInput{
		OwnerUserID: ownerID, SessionID: sessionID,
		IdempotencyDigest: campaignDigest("running-cancel-create-idempotency"), RequestFingerprint: campaignDigest("running-cancel-create-request"),
		Operation:                  protocol.HomebrewPolicyOperationV1Install,
		Target:                     protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/sl"},
		TargetEndpointIDs:          endpoints,
		CumulativeStageBasisPoints: []uint64{protocol.OperationCampaignV1StagedRatioBasisPointsDenominator},
	})
	if err != nil {
		t.Fatal(err)
	}
	runningBinding := bindings[0]
	for _, binding := range bindings[1:] {
		if binding.EndpointID > runningBinding.EndpointID {
			runningBinding = binding
		}
	}
	offer, err := commandStore.NextOffer(ctx, runningBinding)
	if err != nil {
		t.Fatal(err)
	}
	journal := campaignEncodeDigest(campaignDigest("running-cancel-journal"))
	acknowledgedAt := uint64(time.Now().Unix()) // #nosec G115 -- the current test time is nonnegative.
	if _, err := commandStore.Acknowledge(ctx, runningBinding, protocol.OperationAcknowledgementRequestV1{
		OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationAcknowledgementRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
		OperationID:     offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest,
		JournalDigest: journal, AcknowledgedAt: acknowledgedAt,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := commandStore.Start(ctx, runningBinding, protocol.OperationStartRequestV1{
		OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationStartRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
		OperationID:     offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest,
		JournalDigest: journal, PolicyIdentity: offer.PolicyIdentity,
		PreStateDigest: campaignEncodeDigest(campaignDigest("running-cancel-pre-state")), RequestedAt: acknowledgedAt,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Cancel(ctx, MutationInput{
		OwnerUserID: ownerID, SessionID: sessionID, CampaignID: created.CampaignID,
		IdempotencyDigest: campaignDigest("running-cancel-idempotency"), RequestFingerprint: campaignDigest("running-cancel-request"),
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("cancel with running target error = %v, want ErrConflict", err)
	}
	unchanged, err := store.Read(ctx, ownerID, sessionID, created.CampaignID)
	if err != nil {
		t.Fatal(err)
	}
	if unchanged.State != "active" || unchanged.Counts.Running != 1 || unchanged.Counts.Queued != 2 || unchanged.Counts.Cancelled != 0 {
		t.Fatalf("campaign after refused cancellation = %#v", unchanged)
	}
}

func TestCaskUpgradeCampaignCarriesPolicyAcrossBatchesAndRejectsInvalidChoices(t *testing.T) {
	t.Parallel()
	harness := startCampaignDatabase(t)
	ctx := context.Background()
	ownerID, sessionID := seedCampaignOwner(ctx, t, harness)
	total := int(protocol.OperationCommandOperationTargets) + 2
	endpoints := make([]string, 0, total)
	for index := 0; index < total; index++ {
		endpointID := seedCampaignEndpoint(ctx, t, harness, ownerID)
		seedCampaignPolicy(ctx, t, harness, endpointID, int64(index+1))
		endpoints = append(endpoints, endpointID)
	}
	sort.Strings(endpoints)
	commandStore := command.NewStore(harness.ApplicationPool())
	store := NewStore(harness.ApplicationPool(), commandStore)

	skipPolicy := protocol.HomebrewCaskUpgradePolicyV1SkipSelfUpdating
	invalidPolicy := protocol.HomebrewCaskUpgradePolicyV1("always")
	rejected := []struct {
		name      string
		operation protocol.HomebrewPolicyOperationV1
		policy    *protocol.HomebrewCaskUpgradePolicyV1
	}{
		{name: "cask install without policy", operation: protocol.HomebrewPolicyOperationV1Install, policy: nil},
		{name: "cask install with policy", operation: protocol.HomebrewPolicyOperationV1Install, policy: &skipPolicy},
		{name: "cask upgrade without policy", operation: protocol.HomebrewPolicyOperationV1Upgrade, policy: nil},
		{name: "cask upgrade with invalid policy", operation: protocol.HomebrewPolicyOperationV1Upgrade, policy: &invalidPolicy},
	}
	for index, tc := range rejected {
		_, err := store.Create(ctx, CreateInput{
			OwnerUserID: ownerID, SessionID: sessionID,
			IdempotencyDigest:          campaignDigest("rejected-cask-idem-" + strconv.Itoa(index)),
			RequestFingerprint:         campaignDigest("rejected-cask-req-" + strconv.Itoa(index)),
			Operation:                  tc.operation,
			Target:                     protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Cask, Identity: "homebrew/cask/example"},
			CaskUpgradePolicy:          tc.policy,
			TargetEndpointIDs:          endpoints,
			CumulativeStageBasisPoints: []uint64{protocol.OperationCampaignV1StagedRatioBasisPointsDenominator},
		})
		if !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s error = %v, want ErrInvalid", tc.name, err)
		}
	}
	var campaignsCount, opsCount, targetsCount, receiptsCount int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT
		(SELECT count(*) FROM operation_campaigns),
		(SELECT count(*) FROM operations),
		(SELECT count(*) FROM operation_targets),
		(SELECT count(*) FROM operation_campaign_mutation_receipts)`).Scan(&campaignsCount, &opsCount, &targetsCount, &receiptsCount); err != nil {
		t.Fatal(err)
	}
	if campaignsCount != 0 || opsCount != 0 || targetsCount != 0 || receiptsCount != 0 {
		t.Fatalf("rejected cask choices queued work: campaigns=%d ops=%d targets=%d receipts=%d", campaignsCount, opsCount, targetsCount, receiptsCount)
	}

	includePolicy := protocol.HomebrewCaskUpgradePolicyV1IncludeSelfUpdating
	created, err := store.Create(ctx, CreateInput{
		OwnerUserID: ownerID, SessionID: sessionID,
		IdempotencyDigest:          campaignDigest("cask-upgrade-create-idem"),
		RequestFingerprint:         campaignDigest("cask-upgrade-create-req"),
		Operation:                  protocol.HomebrewPolicyOperationV1Upgrade,
		Target:                     protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Cask, Identity: "homebrew/cask/example"},
		CaskUpgradePolicy:          &includePolicy,
		TargetEndpointIDs:          endpoints,
		CumulativeStageBasisPoints: []uint64{protocol.OperationCampaignV1StagedRatioBasisPointsDenominator},
	})
	if err != nil {
		t.Fatal(err)
	}
	if created.CaskUpgradePolicy == nil || *created.CaskUpgradePolicy != includePolicy {
		t.Fatalf("created campaign cask upgrade policy = %v, want %s", created.CaskUpgradePolicy, includePolicy)
	}
	if len(created.Children) != 2 {
		t.Fatalf("cask upgrade campaign batch count = %d, want 2", len(created.Children))
	}
	for _, child := range created.Children {
		var kind, pkgKind, policyText string
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT command_kind,package_kind,coalesce(cask_upgrade_policy,'')
			FROM operations WHERE id=$1`, child.OperationID).Scan(&kind, &pkgKind, &policyText); err != nil {
			t.Fatal(err)
		}
		if kind != "homebrew-upgrade" || pkgKind != "cask" || policyText != string(includePolicy) {
			t.Fatalf("child batch %d operation = (%s,%s,%s), want (homebrew-upgrade,cask,%s)", child.BatchNumber, kind, pkgKind, policyText, includePolicy)
		}
	}

	// Verify both batch 1 and batch 2 deliver the selected cask upgrade mode to devices.
	batch1Binding := seedCampaignDeviceSession(ctx, t, harness, created.Targets[0].EndpointID)
	batch2Binding := seedCampaignDeviceSession(ctx, t, harness, created.Targets[protocol.OperationCommandOperationTargets].EndpointID)
	offer1, err := commandStore.NextOffer(ctx, batch1Binding)
	if err != nil {
		t.Fatal(err)
	}
	offer2, err := commandStore.NextOffer(ctx, batch2Binding)
	if err != nil {
		t.Fatal(err)
	}
	for label, offer := range map[string]protocol.OperationOfferV1{"batch 1": offer1, "batch 2": offer2} {
		if offer.Operation != protocol.HomebrewPolicyOperationV1Upgrade || offer.Target.Kind != protocol.HomebrewPackageKindV1Cask ||
			offer.CaskUpgradePolicy == nil || *offer.CaskUpgradePolicy != includePolicy {
			t.Fatalf("%s offer = (%s,%s,%v), want cask upgrade with %s", label, offer.Operation, offer.Target.Kind, offer.CaskUpgradePolicy, includePolicy)
		}
	}
	if offer1.OperationID == offer2.OperationID {
		t.Fatalf("expected distinct batch operations, got %s", offer1.OperationID)
	}

	// Verify containment remains enforced before a cask upgrade batch target can complete.
	journal := campaignEncodeDigest(campaignDigest("cask-upgrade-journal"))
	preState := campaignEncodeDigest(campaignDigest("cask-upgrade-pre"))
	postState := campaignEncodeDigest(campaignDigest("cask-upgrade-post"))
	nowUnix := uint64(time.Now().Unix()) // #nosec G115 -- current time is positive.
	if _, err := commandStore.Acknowledge(ctx, batch1Binding, protocol.OperationAcknowledgementRequestV1{
		OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationAcknowledgementRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
		OperationID:     offer1.OperationID, DeliveryAttemptID: offer1.DeliveryAttemptID, OfferDigest: offer1.OfferDigest,
		JournalDigest: journal, AcknowledgedAt: nowUnix,
	}); err != nil {
		t.Fatal(err)
	}
	startReceipt, err := commandStore.Start(ctx, batch1Binding, protocol.OperationStartRequestV1{
		OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationStartRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
		OperationID:     offer1.OperationID, DeliveryAttemptID: offer1.DeliveryAttemptID, OfferDigest: offer1.OfferDigest,
		JournalDigest: journal, PolicyIdentity: offer1.PolicyIdentity, PreStateDigest: preState, RequestedAt: nowUnix,
	})
	if err != nil {
		t.Fatal(err)
	}
	emptyHash := sha256.Sum256(nil)
	manifest := protocol.OperationOutputManifestV1{
		OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationOutputManifestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
		Disposition:     "not-captured", ChunkDigests: []string{}, AggregateDigest: campaignEncodeDigest(emptyHash[:]),
	}
	uncontainedResult := protocol.OperationResultV1{
		OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationResultV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
		OperationID:     offer1.OperationID, DeliveryAttemptID: offer1.DeliveryAttemptID, OfferDigest: offer1.OfferDigest,
		JournalDigest: journal, PostStateDigest: &postState,
		ContainmentReportDigest: campaignEncodeDigest(campaignDigest("missing-containment-report")),
		OutputManifest:          manifest, CompletedAt: nowUnix,
	}
	if _, err := commandStore.AcceptResult(ctx, batch1Binding, uncontainedResult); !errors.Is(err, command.ErrConflict) {
		t.Fatalf("result without matching containment report error = %v, want command.ErrConflict", err)
	}
	reportDigest := seedCampaignContainmentReport(ctx, t, harness, batch1Binding.EndpointID, offer1, startReceipt.PolicyIdentity, preState, &postState, protocol.HomebrewContainmentOutcomeV1ExecutedContained)
	containedResult := uncontainedResult
	containedResult.ContainmentReportDigest = reportDigest
	if _, err := commandStore.AcceptResult(ctx, batch1Binding, containedResult); err != nil {
		t.Fatalf("contained cask upgrade result error = %v", err)
	}
}

func TestStopRemainingBatchesLeavesRunningTargetToFinishAndCancelsQueuedBatches(t *testing.T) {
	t.Parallel()
	harness := startCampaignDatabase(t)
	ctx := context.Background()
	ownerID, sessionID := seedCampaignOwner(ctx, t, harness)
	total := int(protocol.OperationCommandOperationTargets) + 4
	endpoints := make([]string, 0, total)
	for index := 0; index < total; index++ {
		endpointID := seedCampaignEndpoint(ctx, t, harness, ownerID)
		seedCampaignPolicy(ctx, t, harness, endpointID, int64(index+1))
		endpoints = append(endpoints, endpointID)
	}
	commandStore := command.NewStore(harness.ApplicationPool())
	store := NewStore(harness.ApplicationPool(), commandStore)
	skipPolicy := protocol.HomebrewCaskUpgradePolicyV1SkipSelfUpdating
	created, err := store.Create(ctx, CreateInput{
		OwnerUserID: ownerID, SessionID: sessionID,
		IdempotencyDigest:  campaignDigest("stop-remaining-create-idem"),
		RequestFingerprint: campaignDigest("stop-remaining-create-req"),
		Operation:          protocol.HomebrewPolicyOperationV1Upgrade,
		Target:             protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Cask, Identity: "homebrew/cask/example"},
		CaskUpgradePolicy:  &skipPolicy,
		TargetEndpointIDs:  endpoints,
		CumulativeStageBasisPoints: []uint64{
			9900,
			protocol.OperationCampaignV1StagedRatioBasisPointsDenominator,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(created.Children) != 2 || len(created.Stages) != 2 {
		t.Fatalf("expected 2 stage-1 batches and 2 stages, got children=%d stages=%d", len(created.Children), len(created.Stages))
	}

	runningBinding := seedCampaignDeviceSession(ctx, t, harness, created.Targets[0].EndpointID)
	offeredBinding := seedCampaignDeviceSession(ctx, t, harness, created.Targets[1].EndpointID)
	queuedBatch1Binding := seedCampaignDeviceSession(ctx, t, harness, created.Targets[2].EndpointID)
	queuedBatch2Binding := seedCampaignDeviceSession(ctx, t, harness, created.Targets[protocol.OperationCommandOperationTargets].EndpointID)
	pendingStage2Binding := seedCampaignDeviceSession(ctx, t, harness, created.Targets[len(created.Targets)-1].EndpointID)

	runningOffer, err := commandStore.NextOffer(ctx, runningBinding)
	if err != nil {
		t.Fatal(err)
	}
	offeredOffer, err := commandStore.NextOffer(ctx, offeredBinding)
	if err != nil {
		t.Fatal(err)
	}
	journal := campaignEncodeDigest(campaignDigest("stop-remaining-journal"))
	preState := campaignEncodeDigest(campaignDigest("stop-remaining-pre"))
	postState := campaignEncodeDigest(campaignDigest("stop-remaining-post"))
	nowUnix := uint64(time.Now().Unix()) // #nosec G115 -- current time is positive.
	if _, err := commandStore.Acknowledge(ctx, runningBinding, protocol.OperationAcknowledgementRequestV1{
		OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationAcknowledgementRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
		OperationID:     runningOffer.OperationID, DeliveryAttemptID: runningOffer.DeliveryAttemptID, OfferDigest: runningOffer.OfferDigest,
		JournalDigest: journal, AcknowledgedAt: nowUnix,
	}); err != nil {
		t.Fatal(err)
	}
	startReceipt, err := commandStore.Start(ctx, runningBinding, protocol.OperationStartRequestV1{
		OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationStartRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
		OperationID:     runningOffer.OperationID, DeliveryAttemptID: runningOffer.DeliveryAttemptID, OfferDigest: runningOffer.OfferDigest,
		JournalDigest: journal, PolicyIdentity: runningOffer.PolicyIdentity, PreStateDigest: preState, RequestedAt: nowUnix,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Ordinary cancel stays all-or-nothing and refuses while a device is running.
	if _, err := store.Cancel(ctx, MutationInput{
		OwnerUserID: ownerID, SessionID: sessionID, CampaignID: created.CampaignID,
		IdempotencyDigest: campaignDigest("stop-remaining-ordinary-cancel-idem"), RequestFingerprint: campaignDigest("stop-remaining-ordinary-cancel-req"),
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("ordinary cancel with running target error = %v, want ErrConflict", err)
	}

	stopMutation := MutationInput{
		OwnerUserID: ownerID, SessionID: sessionID, CampaignID: created.CampaignID,
		IdempotencyDigest: campaignDigest("stop-remaining-idem"), RequestFingerprint: campaignDigest("stop-remaining-req"),
	}
	stopped, err := store.StopRemaining(ctx, stopMutation)
	if err != nil {
		t.Fatal(err)
	}
	wantCancelled := uint64(total - 1)
	if stopped.State != "stopping" || stopped.Counts.Running != 1 || stopped.Counts.Queued != 0 || stopped.Counts.Offered != 0 ||
		stopped.Counts.Acknowledged != 0 || stopped.Counts.Pending != 0 || stopped.Counts.Cancelled != wantCancelled {
		t.Fatalf("stopped campaign = %#v, want state=stopping running=1 cancelled=%d", stopped, wantCancelled)
	}

	// Replay succeeds; changed fingerprint and fresh mutations conflict.
	replayed, err := store.StopRemaining(ctx, stopMutation)
	if err != nil || !replayed.Replayed || replayed.State != "stopping" {
		t.Fatalf("stop-remaining replay = (%#v, %v)", replayed, err)
	}
	changed := stopMutation
	changed.RequestFingerprint = campaignDigest("stop-remaining-changed-req")
	if _, err := store.StopRemaining(ctx, changed); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed stop-remaining replay error = %v, want ErrConflict", err)
	}
	if _, err := store.StopRemaining(ctx, MutationInput{
		OwnerUserID: ownerID, SessionID: sessionID, CampaignID: created.CampaignID,
		IdempotencyDigest: campaignDigest("stop-remaining-second-idem"), RequestFingerprint: campaignDigest("stop-remaining-second-req"),
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("second stop-remaining on stopping campaign error = %v, want ErrConflict", err)
	}
	if _, err := store.Promote(ctx, MutationInput{
		OwnerUserID: ownerID, SessionID: sessionID, CampaignID: created.CampaignID,
		IdempotencyDigest: campaignDigest("stop-remaining-promote-idem"), RequestFingerprint: campaignDigest("stop-remaining-promote-req"),
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("promote on stopping campaign error = %v, want ErrConflict", err)
	}
	if _, err := store.Cancel(ctx, MutationInput{
		OwnerUserID: ownerID, SessionID: sessionID, CampaignID: created.CampaignID,
		IdempotencyDigest: campaignDigest("stop-remaining-cancel-after-idem"), RequestFingerprint: campaignDigest("stop-remaining-cancel-after-req"),
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("cancel on stopping campaign error = %v, want ErrConflict", err)
	}

	// Audit event + outbox record must exist for operation.campaign.remaining-stopped.
	var auditCount, outboxCount int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*), count(outbox.payload)
		FROM audit_events AS event
		LEFT JOIN outbox_events AS outbox ON outbox.payload->>'auditEventId' = event.id::text
		WHERE event.event_type='operation.campaign.remaining-stopped'
		  AND event.actor_user_id=$1 AND event.subject_id=$2 AND event.data='{}'::jsonb`, ownerID, created.CampaignID).Scan(&auditCount, &outboxCount); err != nil {
		t.Fatal(err)
	}
	if auditCount != 1 || outboxCount != 1 {
		t.Fatalf("stop-remaining audit=%d outbox=%d, want 1/1", auditCount, outboxCount)
	}

	// Queued batches and later stages never start; offered target cannot acknowledge.
	for label, binding := range map[string]command.DeviceBinding{
		"queued batch 1":  queuedBatch1Binding,
		"queued batch 2":  queuedBatch2Binding,
		"pending stage 2": pendingStage2Binding,
	} {
		if _, err := commandStore.NextOffer(ctx, binding); !errors.Is(err, command.ErrNotFound) {
			t.Fatalf("%s NextOffer after stop-remaining error = %v, want command.ErrNotFound", label, err)
		}
	}
	if _, err := commandStore.Acknowledge(ctx, offeredBinding, protocol.OperationAcknowledgementRequestV1{
		OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationAcknowledgementRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
		OperationID:     offeredOffer.OperationID, DeliveryAttemptID: offeredOffer.DeliveryAttemptID, OfferDigest: offeredOffer.OfferDigest,
		JournalDigest: campaignEncodeDigest(campaignDigest("offered-late-ack")), AcknowledgedAt: nowUnix,
	}); !errors.Is(err, command.ErrConflict) {
		t.Fatalf("cancelled offered target Acknowledge error = %v, want command.ErrConflict", err)
	}

	// The device already running finishes cleanly and settles the stopping campaign to cancelled.
	emptyHash := sha256.Sum256(nil)
	reportDigest := seedCampaignContainmentReport(ctx, t, harness, runningBinding.EndpointID, runningOffer, startReceipt.PolicyIdentity, preState, &postState, protocol.HomebrewContainmentOutcomeV1ExecutedContained)
	if _, err := commandStore.AcceptResult(ctx, runningBinding, protocol.OperationResultV1{
		OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationResultV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
		OperationID:     runningOffer.OperationID, DeliveryAttemptID: runningOffer.DeliveryAttemptID, OfferDigest: runningOffer.OfferDigest,
		JournalDigest: journal, PostStateDigest: &postState, ContainmentReportDigest: reportDigest,
		OutputManifest: protocol.OperationOutputManifestV1{
			OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationOutputManifestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
			Disposition:     "not-captured", ChunkDigests: []string{}, AggregateDigest: campaignEncodeDigest(emptyHash[:]),
		},
		CompletedAt: nowUnix,
	}); err != nil {
		t.Fatalf("running target AcceptResult after stop-remaining error = %v", err)
	}
	settled, err := store.Read(ctx, ownerID, sessionID, created.CampaignID)
	if err != nil {
		t.Fatal(err)
	}
	if settled.State != "cancelled" || settled.Counts.Succeeded != 1 || settled.Counts.Running != 0 ||
		settled.Counts.Queued != 0 || settled.Counts.Pending != 0 || settled.Counts.Cancelled != wantCancelled {
		t.Fatalf("settled campaign after running device finished = %#v", settled)
	}

	// When no device is running, StopRemaining settles straight to cancelled.
	queuedOnly, err := store.Create(ctx, CreateInput{
		OwnerUserID: ownerID, SessionID: sessionID,
		IdempotencyDigest:          campaignDigest("stop-remaining-idle-create-idem"),
		RequestFingerprint:         campaignDigest("stop-remaining-idle-create-req"),
		Operation:                  protocol.HomebrewPolicyOperationV1Upgrade,
		Target:                     protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Cask, Identity: "homebrew/cask/example"},
		CaskUpgradePolicy:          &skipPolicy,
		TargetEndpointIDs:          endpoints[:3],
		CumulativeStageBasisPoints: []uint64{protocol.OperationCampaignV1StagedRatioBasisPointsDenominator},
	})
	if err != nil {
		t.Fatal(err)
	}
	idleStopped, err := store.StopRemaining(ctx, MutationInput{
		OwnerUserID: ownerID, SessionID: sessionID, CampaignID: queuedOnly.CampaignID,
		IdempotencyDigest: campaignDigest("stop-remaining-idle-idem"), RequestFingerprint: campaignDigest("stop-remaining-idle-req"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if idleStopped.State != "cancelled" || idleStopped.Counts.Cancelled != 3 || idleStopped.Counts.Queued != 0 {
		t.Fatalf("idle stop-remaining campaign = %#v, want cancelled with 3 cancelled", idleStopped)
	}
}

func seedCampaignContainmentReport(ctx context.Context, t *testing.T, harness *testdb.Harness, endpointID string, offer protocol.OperationOfferV1, policy protocol.PolicyIdentityV1, pre string, post *string, outcome protocol.HomebrewContainmentOutcomeV1) string {
	t.Helper()
	report := protocol.HomebrewContainmentReportV1{
		SchemaID: protocol.HomebrewContainmentReportV1SchemaID, ProtocolVersion: protocol.HomebrewContainmentReportV1ProtocolVersion,
		ExecutionID: offer.OperationID, Operation: offer.Operation, Target: offer.Target,
		EffectiveRevision: policy.EffectiveRevision, AuthenticatedEnvelopeDigest: policy.AuthenticatedEnvelopeDigest,
		PlanDigest: campaignEncodeDigest(campaignDigest("plan-" + offer.OperationID)), PreStateDigest: pre, PostStateDigest: post, Outcome: outcome,
		UnexpectedChanges: []protocol.HomebrewContainmentChangeV1{},
	}
	digest, err := protocol.HashHomebrewContainmentReportV1(report)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO homebrew_containment_reports(device_id,execution_id,request_digest,operation,target_kind,target_identity,effective_revision,authenticated_envelope_digest,plan_digest,pre_state_digest,post_state_digest,outcome,compliance_status,accepted_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,'compliant',clock_timestamp())`, endpointID, offer.OperationID, digest[:], offer.Operation, offer.Target.Kind, offer.Target.Identity, policy.EffectiveRevision, policy.AuthenticatedEnvelopeDigest, report.PlanDigest, pre, post, outcome); err != nil {
		t.Fatal(err)
	}
	return protocol.EncodeHomebrewContainmentReportDigestV1(digest)
}

func TestCampaignCancelLockOrderDoesNotDeadlockTerminalReconciliation(t *testing.T) {
	t.Parallel()
	harness := startCampaignDatabase(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ownerID, sessionID := seedCampaignOwner(ctx, t, harness)
	endpointID := seedCampaignEndpoint(ctx, t, harness, ownerID)
	seedCampaignPolicy(ctx, t, harness, endpointID, 1)
	store := NewStore(harness.ApplicationPool(), command.NewStore(harness.ApplicationPool()))
	created, err := store.Create(ctx, CreateInput{
		OwnerUserID: ownerID, SessionID: sessionID,
		IdempotencyDigest: campaignDigest("cancel-lock-order-create-idempotency"), RequestFingerprint: campaignDigest("cancel-lock-order-create-request"),
		Operation:                  protocol.HomebrewPolicyOperationV1Install,
		Target:                     protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/sl"},
		TargetEndpointIDs:          []string{endpointID},
		CumulativeStageBasisPoints: []uint64{protocol.OperationCampaignV1StagedRatioBasisPointsDenominator},
	})
	if err != nil {
		t.Fatal(err)
	}
	terminalTx, err := harness.AdminPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = terminalTx.Rollback(context.Background()) }()
	if _, err := terminalTx.Exec(ctx, `SELECT id FROM managed_endpoints WHERE id=$1 FOR UPDATE`, endpointID); err != nil {
		t.Fatal(err)
	}
	if _, err := terminalTx.Exec(ctx, `SELECT endpoint_id FROM operation_targets
		WHERE operation_id=$1 AND endpoint_id=$2 FOR UPDATE`, created.Children[0].OperationID, endpointID); err != nil {
		t.Fatal(err)
	}
	cancelResult := make(chan error, 1)
	go func() {
		_, cancelErr := store.Cancel(ctx, MutationInput{
			OwnerUserID: ownerID, SessionID: sessionID, CampaignID: created.CampaignID,
			IdempotencyDigest: campaignDigest("cancel-lock-order-idempotency"), RequestFingerprint: campaignDigest("cancel-lock-order-request"),
		})
		cancelResult <- cancelErr
	}()
	waitForDatabaseLock(ctx, t, harness, "SELECT id FROM managed_endpoints WHERE id=ANY($1::uuid[]) ORDER BY id FOR UPDATE")
	if _, err := terminalTx.Exec(ctx, `UPDATE operation_targets
		SET state='succeeded',terminal_at=clock_timestamp(),terminal_disposition='succeeded'
		WHERE operation_id=$1 AND endpoint_id=$2`, created.Children[0].OperationID, endpointID); err != nil {
		t.Fatalf("terminal reconciliation while cancel waited: %v", err)
	}
	if err := terminalTx.Commit(ctx); err != nil {
		t.Fatalf("terminal commit while cancel waited: %v", err)
	}
	if err := <-cancelResult; !errors.Is(err, ErrConflict) {
		t.Fatalf("campaign cancel after concurrent completion = %v, want ErrConflict", err)
	}
	var state string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT state FROM operation_campaigns WHERE id=$1`, created.CampaignID).Scan(&state); err != nil || state != "completed" {
		t.Fatalf("campaign state after concurrent completion = %q, %v", state, err)
	}
}

func TestGenericOperationRetentionSkipsCampaignChildrenWithoutWedgingTheBatch(t *testing.T) {
	t.Parallel()
	harness := startCampaignDatabase(t)
	ctx := context.Background()
	ownerID, sessionID := seedCampaignOwner(ctx, t, harness)
	endpointID := seedCampaignEndpoint(ctx, t, harness, ownerID)
	seedCampaignPolicy(ctx, t, harness, endpointID, 1)
	commandStore := command.NewStore(harness.ApplicationPool())
	store := NewStore(harness.ApplicationPool(), commandStore)
	campaignView, err := store.Create(ctx, CreateInput{
		OwnerUserID: ownerID, SessionID: sessionID,
		IdempotencyDigest: campaignDigest("retention-campaign-idempotency"), RequestFingerprint: campaignDigest("retention-campaign-request"),
		Operation:                  protocol.HomebrewPolicyOperationV1Install,
		Target:                     protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/sl"},
		TargetEndpointIDs:          []string{endpointID},
		CumulativeStageBasisPoints: []uint64{protocol.OperationCampaignV1StagedRatioBasisPointsDenominator},
	})
	if err != nil {
		t.Fatal(err)
	}
	direct, err := commandStore.Create(ctx, command.CreateInput{
		OwnerUserID: ownerID, SessionID: sessionID,
		IdempotencyDigest: campaignDigest("retention-direct-idempotency"), RequestFingerprint: campaignDigest("retention-direct-request"),
		Operation:         protocol.HomebrewPolicyOperationV1Install,
		Target:            protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/figlet"},
		TargetEndpointIDs: []string{endpointID},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE operation_targets
		SET state='succeeded',terminal_at=clock_timestamp()-interval '2 hours',terminal_disposition='succeeded'
		WHERE operation_id IN ($1,$2)`, campaignView.Children[0].OperationID, direct.Request.OperationID); err != nil {
		t.Fatal(err)
	}
	affected, err := retentiondb.New(harness.ApplicationPool()).DeleteExpiredTerminalOperations(ctx, retentiondb.DeleteExpiredTerminalOperationsParams{
		CutoffAt: pgtype.Timestamptz{Time: time.Now().Add(-time.Hour), Valid: true}, BatchSize: 1,
	})
	if err != nil || affected == 0 {
		t.Fatalf("generic operation retention = affected %d, %v", affected, err)
	}
	var directExists, campaignChildExists bool
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT
		EXISTS(SELECT 1 FROM operations WHERE id=$1),
		EXISTS(SELECT 1 FROM operations WHERE id=$2)`, direct.Request.OperationID, campaignView.Children[0].OperationID).Scan(&directExists, &campaignChildExists); err != nil {
		t.Fatal(err)
	}
	if directExists || !campaignChildExists {
		t.Fatalf("retention existence direct=%t campaignChild=%t, want false/true", directExists, campaignChildExists)
	}
}

func TestCreateResolvedFreezesTheExactStaticGroupRevision(t *testing.T) {
	t.Parallel()
	harness := startCampaignDatabase(t)
	ctx := context.Background()
	ownerID, sessionID := seedCampaignOwner(ctx, t, harness)
	first := seedCampaignEndpoint(ctx, t, harness, ownerID)
	second := seedCampaignEndpoint(ctx, t, harness, ownerID)
	seedCampaignPolicy(ctx, t, harness, first, 1)
	seedCampaignPolicy(ctx, t, harness, second, 2)
	groupID := uuid.NewString()
	firstDigest := campaignDigest("exact-group-revision-one")
	tx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO device_groups
		(id,name,current_revision,created_by_user_id,created_at,updated_at)
		VALUES($1,'Exact campaign group',0,$2,clock_timestamp(),clock_timestamp())`, groupID, ownerID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions
		(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
		VALUES($1,1,'Exact campaign group',$2,$3,clock_timestamp())`, groupID, firstDigest, ownerID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id)
		VALUES($1,1,$2)`, groupID, first); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE device_groups SET current_revision=1 WHERE id=$1`, groupID); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	store := NewStore(harness.ApplicationPool(), command.NewStore(harness.ApplicationPool()))
	created, err := store.CreateResolved(ctx, CreateInput{
		OwnerUserID: ownerID, SessionID: sessionID,
		IdempotencyDigest: campaignDigest("exact-group-create-idempotency"), RequestFingerprint: campaignDigest("exact-group-create-request"),
		Operation:                  protocol.HomebrewPolicyOperationV1Install,
		Target:                     protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/sl"},
		CumulativeStageBasisPoints: []uint64{protocol.OperationCampaignV1StagedRatioBasisPointsDenominator},
	}, func(ctx context.Context, tx pgx.Tx) ([]string, *GroupProvenance, error) {
		var name string
		var digest []byte
		if err := tx.QueryRow(ctx, `SELECT name_snapshot,membership_digest FROM device_group_revisions
			WHERE group_id=$1 AND revision=1`, groupID).Scan(&name, &digest); err != nil {
			return nil, nil, err
		}
		rows, err := tx.Query(ctx, `SELECT endpoint_id::text FROM device_group_memberships
			WHERE group_id=$1 AND revision=1 ORDER BY endpoint_id`, groupID)
		if err != nil {
			return nil, nil, err
		}
		defer rows.Close()
		var endpoints []string
		for rows.Next() {
			var endpointID string
			if err := rows.Scan(&endpointID); err != nil {
				return nil, nil, err
			}
			endpoints = append(endpoints, endpointID)
		}
		if err := rows.Err(); err != nil {
			return nil, nil, err
		}
		return endpoints, &GroupProvenance{GroupID: groupID, Revision: 1, Name: name, MembershipDigest: campaignEncodeDigest(digest)}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	secondDigest := campaignDigest("exact-group-revision-two")
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_group_revisions
		(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at,previous_revision)
		VALUES($1,2,'Changed campaign group',$2,$3,clock_timestamp(),1)`, groupID, secondDigest, ownerID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `SELECT end_device_group_memberships($1,2,NULL,NULL)`, groupID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id)
		VALUES($1,2,$2)`, groupID, second); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE device_groups
		SET name='Changed campaign group',current_revision=2,updated_at=clock_timestamp() WHERE id=$1`, groupID); err != nil {
		t.Fatal(err)
	}
	frozen, err := store.Read(ctx, ownerID, sessionID, created.CampaignID)
	if err != nil {
		t.Fatal(err)
	}
	if frozen.Group == nil || frozen.Group.GroupID != groupID || frozen.Group.Revision != 1 || frozen.Group.Name != "Exact campaign group" ||
		frozen.Group.MembershipDigest != campaignEncodeDigest(firstDigest) || len(frozen.Targets) != 1 || frozen.Targets[0].EndpointID != first {
		t.Fatalf("frozen campaign after later group revision = %#v", frozen)
	}
}

var (
	campaignSchemaOnce   sync.Once
	campaignSchemaCached appschema.Source
	campaignSchemaErr    error
)

func startCampaignDatabase(t *testing.T) *testdb.Harness {
	t.Helper()
	campaignSchemaOnce.Do(func() {
		campaignSchemaCached, campaignSchemaErr = dbschema.Source()
	})
	if campaignSchemaErr != nil {
		t.Fatal(campaignSchemaErr)
	}
	return testdb.StartWithSchema(t, campaignSchemaCached)
}

func readCampaignSnapshot(ctx context.Context, t *testing.T, harness *testdb.Harness, campaignID string) []byte {
	t.Helper()
	var raw []byte
	if err := harness.AdminPool().QueryRow(ctx, `SELECT target_snapshot_json
		FROM operation_campaigns WHERE id=$1`, campaignID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	return raw
}

func setCampaignSnapshot(ctx context.Context, t *testing.T, harness *testdb.Harness, campaignID string, raw []byte) {
	t.Helper()
	hash := sha256.New()
	_, _ = hash.Write([]byte("brewmdm.operation-campaign-target-snapshot.v1\x00"))
	_, _ = hash.Write(raw)
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE operation_campaigns
		SET target_snapshot_json=$2,target_snapshot_digest=$3 WHERE id=$1`, campaignID, raw, hash.Sum(nil)); err != nil {
		t.Fatal(err)
	}
}

func seedCampaignOwner(ctx context.Context, t *testing.T, harness *testdb.Harness) (string, string) {
	t.Helper()
	var ownerID, sessionID string
	if err := harness.ApplicationPool().QueryRow(ctx, `WITH person AS (INSERT INTO users(state) VALUES ('active') RETURNING id),
		owner AS (
			INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person RETURNING user_id AS id
	) INSERT INTO sessions (user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at)
		SELECT id,'general',$1,$2,clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour'
		FROM owner RETURNING user_id::text,id::text`, campaignDigest("owner-token"), campaignDigest("owner-csrf")).Scan(&ownerID, &sessionID); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(ctx, t, harness.ApplicationPool(), sessionID)
	return ownerID, sessionID
}

func seedCampaignEndpoint(ctx context.Context, t *testing.T, harness *testdb.Harness, ownerID string) string {
	t.Helper()
	endpointID, keyID := uuid.New(), uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints
		(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
		VALUES($1,$2,'test','active',$3,clock_timestamp(),'macos','/opt/homebrew')`, endpointID, endpointID.String(), ownerID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_keys
		(id,device_id,generation,public_key,status,created_at)
		VALUES($1,$2,1,$3,'active',clock_timestamp())`, keyID, endpointID, []byte(uuid.NewString())); err != nil {
		t.Fatal(err)
	}
	return endpointID.String()
}

func seedCampaignDeviceSession(ctx context.Context, t *testing.T, harness *testdb.Harness, endpointID string) command.DeviceBinding {
	t.Helper()
	var keyID string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT id::text FROM device_keys
		WHERE device_id=$1 AND status='active'`, endpointID).Scan(&keyID); err != nil {
		t.Fatal(err)
	}
	challengeID, sessionID := uuid.New(), uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_authentication_challenges
		(id,device_id,key_id,challenge_digest,body_digest,purpose,status,issued_at,expires_at)
		VALUES($1,$2,$3,$4,$5,'device-session','consumed',clock_timestamp(),clock_timestamp()+interval '1 hour')`,
		challengeID, endpointID, keyID, campaignDigest("challenge-"+sessionID.String()), campaignDigest("body-"+sessionID.String())); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_sessions
		(id,device_id,key_id,authentication_challenge_id,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at)
		VALUES($1,$2,$3,$4,$5,'active',clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`,
		sessionID, endpointID, keyID, challengeID, campaignDigest("session-"+sessionID.String())); err != nil {
		t.Fatal(err)
	}
	return command.DeviceBinding{EndpointID: endpointID, KeyID: keyID, SessionID: sessionID.String()}
}

func seedCampaignPolicy(ctx context.Context, t *testing.T, harness *testdb.Harness, endpointID string, unique int64) {
	t.Helper()
	publicKey := make([]byte, 65)
	publicKey[0] = 4
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO policy_signing_roots
		(epoch,instance_id,public_key,public_key_fingerprint,wrapping_key_version,nonce,ciphertext,tag,state,created_at)
		SELECT 1,instance_id,$1,$2,1,$3,$4,$5,'active',clock_timestamp()
		FROM brewmdm_instance_identity WHERE singleton ON CONFLICT (epoch) DO NOTHING`,
		publicKey, campaignDigest("root"), make([]byte, 12), make([]byte, 32), make([]byte, 16)); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO policy_baselines
		(id,revision,activated_by_owner_user_id,activated_at,signing_epoch,canonical_payload,canonical_payload_digest)
		SELECT $1,1,enrollment_approving_owner_user_id,clock_timestamp(),1,$2,$3
		FROM managed_endpoints WHERE id=$4 ON CONFLICT (revision) DO NOTHING`,
		uuid.New(), []byte("campaign-policy"), campaignDigest("baseline"), endpointID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO policy_effective_bundles
		(device_id,effective_revision,baseline_revision,signing_epoch,issued_at,canonical_payload_digest,authenticated_envelope_digest,transport,transport_digest)
		VALUES($1,$2,1,1,clock_timestamp(),$3,$4,$5,$6)`, endpointID, unique,
		campaignDigest("effective-"+endpointID), campaignDigest("envelope-"+endpointID), []byte("transport"), campaignDigest("transport-"+endpointID)); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE policy_state SET current_baseline_revision=1,active_signing_epoch=1 WHERE singleton`); err != nil {
		t.Fatal(err)
	}
}

func waitForDatabaseLock(ctx context.Context, t *testing.T, harness *testdb.Harness, queryFragment string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var waiting bool
		if err := harness.AdminPool().QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM pg_stat_activity
			WHERE datname = current_database() AND wait_event_type='Lock' AND query LIKE '%' || $1 || '%'
		)`, queryFragment).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
	t.Fatalf("database query containing %q did not reach a lock wait", queryFragment)
}

func campaignDigest(value string) []byte {
	digest := sha256.Sum256([]byte("campaign-test:" + strconv.Quote(value)))
	return digest[:]
}

func campaignGCD(left, right uint64) uint64 {
	for right != 0 {
		left, right = right, left%right
	}
	return left
}

// A Linux device that only a later stage would reach is refused when the
// campaign is created, not when that stage is promoted.
func TestCreateRefusesALinuxTargetInALaterStage(t *testing.T) {
	t.Parallel()
	harness := startCampaignDatabase(t)
	ctx := context.Background()
	ownerID, sessionID := seedCampaignOwner(ctx, t, harness)
	endpoints := make([]string, 0, 2)
	for index := 0; index < 2; index++ {
		endpointID := seedCampaignEndpoint(ctx, t, harness, ownerID)
		seedCampaignPolicy(ctx, t, harness, endpointID, int64(index+1))
		endpoints = append(endpoints, endpointID)
	}
	// Targets are staged in identifier order, so the last one is in stage two.
	sort.Strings(endpoints)
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE managed_endpoints SET platform='linux', homebrew_prefix='/home/linuxbrew/.linuxbrew' WHERE id=$1`, endpoints[1]); err != nil {
		t.Fatal(err)
	}
	_, err := NewStore(harness.ApplicationPool(), command.NewStore(harness.ApplicationPool())).Create(ctx, CreateInput{
		OwnerUserID: ownerID, SessionID: sessionID,
		IdempotencyDigest: campaignDigest("linux-idempotency"), RequestFingerprint: campaignDigest("linux-request"),
		Operation:         protocol.HomebrewPolicyOperationV1Install,
		Target:            protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/sl"},
		TargetEndpointIDs: endpoints,
		CumulativeStageBasisPoints: []uint64{
			protocol.OperationCampaignV1AutomaticHaltFailureRatioBasisPoints,
			protocol.OperationCampaignV1StagedRatioBasisPointsDenominator,
		},
	})
	if !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "Linux") {
		t.Fatalf("Create() with a Linux device error = %v, want a conflict naming Linux", err)
	}
}

func TestPromotionRequiresSoftwareForNewTap(t *testing.T) {
	t.Parallel()
	harness := startCampaignDatabase(t)
	ctx := context.Background()
	ownerID, sessionID := seedCampaignOwner(ctx, t, harness)
	endpoints := make([]string, 0, 3)
	for index := 0; index < 3; index++ {
		endpointID := seedCampaignEndpoint(ctx, t, harness, ownerID)
		seedCampaignPolicy(ctx, t, harness, endpointID, int64(index+1))
		endpoints = append(endpoints, endpointID)
	}
	store := NewStore(harness.ApplicationPool(), command.NewStore(harness.ApplicationPool()))
	created, err := store.Create(ctx, CreateInput{
		OwnerUserID: ownerID, SessionID: sessionID,
		IdempotencyDigest: campaignDigest("promotion-create-idempotency"), RequestFingerprint: campaignDigest("promotion-create-request"),
		Operation:         protocol.HomebrewPolicyOperationV1Install,
		Target:            protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "owner/tools/sl"},
		TargetEndpointIDs: endpoints,
		CumulativeStageBasisPoints: []uint64{
			protocol.OperationCampaignV1AutomaticHaltFailureRatioBasisPoints,
			protocol.OperationCampaignV1StagedRatioBasisPointsDenominator,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE operation_targets
		SET state='succeeded',terminal_at=clock_timestamp(),terminal_disposition='succeeded'
		WHERE operation_id=$1`, created.Children[0].OperationID); err != nil {
		t.Fatal(err)
	}
	var persistedState string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT state FROM operation_campaigns WHERE id=$1`, created.CampaignID).Scan(&persistedState); err != nil || persistedState != "awaiting-promotion" {
		t.Fatalf("persisted campaign state = %q, %v", persistedState, err)
	}
	waiting, err := store.Read(ctx, ownerID, sessionID, created.CampaignID)
	if err != nil || waiting.State != "awaiting-promotion" {
		t.Fatalf("waiting campaign = (%#v, %v)", waiting, err)
	}
	mutation := MutationInput{
		OwnerUserID: ownerID, SessionID: sessionID, CampaignID: created.CampaignID,
		IdempotencyDigest: campaignDigest("promote-idempotency"), RequestFingerprint: campaignDigest("promote-request"),
	}
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE access_assignments SET role='operator' WHERE user_id=$1`, ownerID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Promote(ctx, mutation); !errors.Is(err, ErrForbidden) {
		t.Fatalf("promote new source: %v", err)
	}
}
