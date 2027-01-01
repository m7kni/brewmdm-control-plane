package command

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func testUnixNow() uint64 {
	now := time.Now().Unix()
	if now < 0 {
		panic("test clock precedes Unix epoch")
	}
	return uint64(now)
}

const operationReadTestPageItems uint64 = 50

type operationReadResult struct {
	view OperationView
	err  error
}

func TestOperationReadAndListUseOneRepeatableReadSnapshot(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name string
		read func(context.Context, *Store, string, string, string) (OperationView, error)
	}{
		{
			name: "detail",
			read: func(ctx context.Context, service *Store, ownerID, sessionID, operationID string) (OperationView, error) {
				return service.Read(ctx, ReadInput{OwnerUserID: ownerID, SessionID: sessionID, OperationID: operationID, PageItems: operationReadTestPageItems})
			},
		},
		{
			name: "filtered-list",
			read: func(ctx context.Context, service *Store, ownerID, sessionID, _ string) (OperationView, error) {
				result, err := service.List(ctx, ListInput{OwnerUserID: ownerID, SessionID: sessionID, PageItems: operationReadTestPageItems, Filter: ListFilter{State: "active"}})
				if err != nil {
					return OperationView{}, err
				}
				if len(result.Operations) != 1 {
					return OperationView{}, fmt.Errorf("active operation count = %d, want 1", len(result.Operations))
				}
				return result.Operations[0], nil
			},
		},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			harness := startOperationSchema(t)
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			ownerID, sessionID := seedOperationOwner(ctx, t, harness)
			endpoint := seedOperationEndpoint(ctx, t, harness, ownerID)
			seedOperationEffectivePolicy(ctx, t, harness, endpoint.endpointID, 1)
			service := NewStore(harness.ApplicationPool())
			created, err := service.Create(ctx, operationCreateInput(ownerID, sessionID, []string{endpoint.endpointID}, "repeatable-read-"+test.name))
			if err != nil {
				t.Fatal(err)
			}

			if _, err := harness.MigrationPool().Exec(ctx, `
ALTER TABLE operation_targets RENAME TO operation_targets_snapshot_base;
CREATE FUNCTION operation_read_snapshot_wait() RETURNS boolean
LANGUAGE sql VOLATILE
AS 'SELECT true FROM pg_sleep(1)';
CREATE VIEW operation_targets AS
SELECT base.*
FROM operation_targets_snapshot_base base
	WHERE operation_read_snapshot_wait();
GRANT SELECT ON operation_targets TO brewmdm_app;`); err != nil {
				t.Fatalf("install operation read snapshot barrier: %v", err)
			}
			result := make(chan operationReadResult, 1)
			go func() {
				view, readErr := test.read(ctx, service, ownerID, sessionID, created.Request.OperationID)
				result <- operationReadResult{view: view, err: readErr}
			}()
			waitForOperationReadSnapshotBarrier(ctx, t, harness, result)

			if _, err := harness.AdminPool().Exec(ctx, `UPDATE operation_targets_snapshot_base
SET state='succeeded', terminal_at=clock_timestamp(), terminal_disposition='succeeded'
WHERE operation_id=$1`, created.Request.OperationID); err != nil {
				t.Fatalf("commit concurrent target transition: %v", err)
			}

			read := <-result
			if read.err != nil {
				t.Fatalf("read through concurrent target transition: %v", read.err)
			}
			if read.view.Counts.Queued != 1 || read.view.Counts.Succeeded != 0 {
				t.Fatalf("snapshot target counts = %#v, want pre-transition queued state", read.view.Counts)
			}
			if test.name == "detail" && (len(read.view.Targets) != 1 || read.view.Targets[0].State != TargetQueued) {
				t.Fatalf("snapshot targets = %#v, want pre-transition queued state", read.view.Targets)
			}
			var state string
			if err := harness.AdminPool().QueryRow(ctx, `SELECT state FROM operation_targets_snapshot_base WHERE operation_id=$1`, created.Request.OperationID).Scan(&state); err != nil || state != string(TargetSucceeded) {
				t.Fatalf("committed target state = %q, %v, want succeeded", state, err)
			}
		})
	}
}

func TestOperationListSurvivesConcurrentSessionRefresh(t *testing.T) {
	t.Parallel()
	harness := startOperationSchema(t)
	// The deadline bounds the test's own work, not the schema reset before it.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	ownerID, sessionID := seedOperationOwner(ctx, t, harness)
	endpoint := seedOperationEndpoint(ctx, t, harness, ownerID)
	seedOperationEffectivePolicy(ctx, t, harness, endpoint.endpointID, 1)
	service := NewStore(harness.ApplicationPool())
	if _, err := service.Create(ctx, operationCreateInput(ownerID, sessionID, []string{endpoint.endpointID}, "session-refresh-list")); err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	blocker, err := harness.AdminPool().BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		t.Fatalf("begin session refresh: %v", err)
	}
	defer func() { _ = blocker.Rollback(context.Background()) }()
	if _, err := blocker.Exec(ctx, `UPDATE sessions
		SET last_seen_at = last_seen_at
		WHERE id = $1`, sessionID); err != nil {
		t.Fatalf("refresh session: %v", err)
	}

	type listResult struct {
		page ListResult
		err  error
	}
	listed := make(chan listResult, 1)
	go func() {
		page, listErr := service.List(ctx, ListInput{OwnerUserID: ownerID, SessionID: sessionID, PageItems: operationReadTestPageItems})
		listed <- listResult{page: page, err: listErr}
	}()

	// The old read path locked the session row inside the Repeatable Read
	// transaction. If it reaches that lock after this refresh is uncommitted,
	// PostgreSQL aborts it with SQLSTATE 40001 when the refresh commits. The
	// read-only authority path must not wait on that mutable session row.
	for {
		var waiting bool
		if err := harness.AdminPool().QueryRow(ctx, `SELECT EXISTS (
			SELECT 1
			FROM pg_stat_activity
			WHERE datname = current_database() AND usename = 'brewmdm_app'
			  AND wait_event_type = 'Lock'
			  AND query LIKE '%FOR UPDATE OF session, user_record%'
		)`).Scan(&waiting); err != nil {
			t.Fatalf("inspect session refresh lock: %v", err)
		}
		if waiting {
			break
		}
		select {
		case result := <-listed:
			if result.err != nil {
				t.Fatalf("operation list during session refresh: %v", result.err)
			}
			if err := blocker.Commit(ctx); err != nil {
				t.Fatalf("commit session refresh: %v", err)
			}
			if len(result.page.Operations) != 1 {
				t.Fatalf("operation list during session refresh = %d items, want 1", len(result.page.Operations))
			}
			return
		case <-ctx.Done():
			t.Fatalf("operation list did not finish or wait for session refresh: %v", ctx.Err())
		default:
			time.Sleep(10 * time.Millisecond)
		}
	}

	if err := blocker.Commit(ctx); err != nil {
		t.Fatalf("commit session refresh: %v", err)
	}
	result := <-listed
	if result.err != nil {
		t.Fatalf("operation list after session refresh: %v", result.err)
	}
	if len(result.page.Operations) != 1 {
		t.Fatalf("operation list after session refresh = %d items, want 1", len(result.page.Operations))
	}
}

func waitForOperationReadSnapshotBarrier(ctx context.Context, t *testing.T, harness *testdb.Harness, result <-chan operationReadResult) {
	t.Helper()
	for {
		var waiting bool
		if err := harness.AdminPool().QueryRow(ctx, `SELECT EXISTS (
SELECT 1
FROM pg_stat_activity
WHERE datname = current_database() AND usename='brewmdm_app'
  AND wait_event_type='Timeout'
  AND wait_event='PgSleep'
  AND query LIKE '%operation_targets%'
)`).Scan(&waiting); err != nil {
			t.Fatalf("observe operation read snapshot barrier: %v", err)
		}
		if waiting {
			return
		}
		select {
		case completed := <-result:
			t.Fatalf("operation read completed before snapshot barrier: view=%#v error=%v", completed.view, completed.err)
		case <-ctx.Done():
			t.Fatalf("wait for operation read snapshot barrier: %v", ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func TestCreateBindsScopedDevicePolicyRatherThanFleetFallback(t *testing.T) {
	t.Parallel()
	harness := startOperationSchema(t)
	ctx := context.Background()
	ownerID, sessionID := seedOperationOwner(ctx, t, harness)
	endpointFixture := seedOperationEndpoint(ctx, t, harness, ownerID)
	seedOperationEffectivePolicy(ctx, t, harness, endpointFixture.endpointID, 1)
	seedOperationScopedEffectivePolicy(ctx, t, harness, endpointFixture.endpointID, 2)

	created, err := NewStore(harness.ApplicationPool()).Create(ctx, operationCreateInput(ownerID, sessionID, []string{endpointFixture.endpointID}, "scoped-policy-binding"))
	if err != nil {
		t.Fatal(err)
	}
	if len(created.Targets) != 1 || created.Targets[0].PolicyIdentity.EffectiveRevision != 2 || created.Targets[0].PolicyIdentity.AuthenticatedEnvelopeDigest != encodedDigest("scoped-policy-envelope-"+endpointFixture.endpointID) {
		t.Fatalf("created scoped policy snapshot = %#v", created.Targets)
	}
}

func TestCaskUpgradePolicyPersistsIntoSignedOffer(t *testing.T) {
	t.Parallel()
	harness := startOperationSchema(t)
	// The deadline bounds the test's own work, not the schema reset before it.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	ownerID, sessionID := seedOperationOwner(ctx, t, harness)
	endpoint := seedOperationEndpoint(ctx, t, harness, ownerID)
	seedOperationEffectivePolicy(ctx, t, harness, endpoint.endpointID, 1)
	binding := DeviceBinding{
		EndpointID: endpoint.endpointID,
		KeyID:      endpoint.keyID,
		SessionID:  seedOperationDeviceSession(ctx, t, harness, endpoint),
	}
	policy := protocol.HomebrewCaskUpgradePolicyV1IncludeSelfUpdating
	input := operationCreateInput(ownerID, sessionID, []string{endpoint.endpointID}, "cask-upgrade-policy")
	input.Operation = protocol.HomebrewPolicyOperationV1Upgrade
	input.Target = protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Cask, Identity: "homebrew/cask/iterm2"}
	input.CaskUpgradePolicy = &policy
	created, err := NewStore(harness.ApplicationPool()).Create(ctx, input)
	if err != nil {
		t.Fatalf("Create() = %v", err)
	}
	if created.Request.CaskUpgradePolicy == nil || *created.Request.CaskUpgradePolicy != policy {
		t.Fatalf("created request cask upgrade policy = %v, want %q", created.Request.CaskUpgradePolicy, policy)
	}
	var storedPolicy *string
	var requestJSON []byte
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT cask_upgrade_policy,request_json FROM operations WHERE id=$1`, created.Request.OperationID).Scan(&storedPolicy, &requestJSON); err != nil {
		t.Fatalf("read persisted cask upgrade policy: %v", err)
	}
	if storedPolicy == nil || *storedPolicy != string(policy) {
		t.Fatalf("persisted cask upgrade policy = %v, want %q", storedPolicy, policy)
	}
	request, err := protocol.DecodeOperationRequestV1(requestJSON)
	if err != nil || request.CaskUpgradePolicy == nil || *request.CaskUpgradePolicy != policy {
		t.Fatalf("persisted request = (%#v, %v), want cask upgrade policy %q", request, err, policy)
	}
	offer, err := NewStore(harness.ApplicationPool()).NextOffer(ctx, binding)
	if err != nil {
		t.Fatalf("NextOffer() = %v", err)
	}
	if offer.CaskUpgradePolicy == nil || *offer.CaskUpgradePolicy != policy || !protocol.VerifyOperationOfferDigestV1(offer) {
		t.Fatalf("offer = %#v, want signed cask upgrade policy %q", offer, policy)
	}
	skip := protocol.HomebrewCaskUpgradePolicyV1SkipSelfUpdating
	changed, err := protocol.BuildOperationOfferV1(protocol.OperationOfferDraftV1{
		OperationID: offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, RequestDigest: offer.RequestDigest,
		TargetBinding: offer.TargetBinding, Operation: offer.Operation, Target: offer.Target, CaskUpgradePolicy: &skip,
		PolicyIdentity: offer.PolicyIdentity, OfferedAt: offer.OfferedAt, LeaseExpiresAt: offer.LeaseExpiresAt,
	})
	if err != nil {
		t.Fatalf("build changed-policy offer: %v", err)
	}
	if !protocol.VerifyOperationOfferDigestV1(changed) || changed.OfferDigest == offer.OfferDigest {
		t.Fatalf("changed-policy offer digest = %q, original = %q", changed.OfferDigest, offer.OfferDigest)
	}
	for _, update := range []string{
		"SET cask_upgrade_policy=NULL",
		"SET command_kind='homebrew-install',cask_upgrade_policy=NULL",
		"SET package_kind='formula'",
	} {
		t.Run(update, func(t *testing.T) {
			tx, err := harness.MigrationPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			_, err = tx.Exec(ctx, "UPDATE operations "+update+" WHERE id=$1", created.Request.OperationID)
			var state interface{ SQLState() string }
			if !errors.As(err, &state) || state.SQLState() != "23514" {
				t.Fatalf("invalid persisted policy combination = %v, want check violation", err)
			}
		})
	}

}

// waitForEndpointLockWaiters returns once want brewmdm_app sessions are blocked on a
// managed_endpoints lock whose statement matches queryLike. A contender blocks inside the
// store, so its pg_stat_activity lock wait is the only observable sign that it has
// arrived, and how long that takes depends on host load: the wait is event-driven and
// has no fixed window. premature reports (non-empty) a contender that returned while the
// lock was still held, which it cannot do legitimately, so the test fails at once and
// names it. Otherwise the wait is bounded by the context deadline, or, for a context
// without one, by the test binary's own deadline (when it has one), so a stuck wait fails the test cleanly.
func waitForEndpointLockWaiters(ctx context.Context, t *testing.T, pool interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}, queryLike string, want int, premature func() string) {
	t.Helper()
	if _, bounded := ctx.Deadline(); !bounded {
		if deadline, ok := t.Deadline(); ok {
			var cancel context.CancelFunc
			// Leave room to clean up, but never more than half of what remains.
			ctx, cancel = context.WithDeadline(ctx, deadline.Add(-min(30*time.Second, time.Until(deadline)/2)))
			defer cancel()
		}
	}
	for waiters := 0; ; {
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity
			WHERE datname = current_database() AND usename='brewmdm_app' AND wait_event_type='Lock' AND query LIKE $1`, queryLike).Scan(&waiters); err != nil {
			t.Fatalf("inspect endpoint lock waiters (last count %d): %v", waiters, err)
		}
		if waiters == want {
			return
		}
		if early := premature(); early != "" {
			t.Fatalf("%s while the endpoint lock was held with %d of %d waiters", early, waiters, want)
		}
		select {
		case <-ctx.Done():
			t.Fatalf("endpoint lock waiters = %d, want %d: %v", waiters, want, ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func TestOperationLifecyclePostgres(t *testing.T) {
	t.Parallel()

	t.Run("authorized transaction materializes without browser session material", func(t *testing.T) {
		harness := startOperationSchema(t)
		ctx := context.Background()
		ownerID, _ := seedOperationOwner(ctx, t, harness)
		endpoint := seedOperationEndpoint(ctx, t, harness, ownerID)
		seedOperationEffectivePolicy(ctx, t, harness, endpoint.endpointID, 1)
		service := NewStore(harness.ApplicationPool())
		tx, err := harness.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatalf("begin authorized materialization: %v", err)
		}
		defer func() { _ = tx.Rollback(context.Background()) }()
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			t.Fatalf("read materialization database time: %v", err)
		}
		created, err := service.MaterializeAuthorizedInTx(ctx, tx, now, MaterializeInput{
			CreatorUserID:      ownerID,
			IdempotencyDigest:  digestBytes("authorized-materialization"),
			RequestFingerprint: digestBytes("authorized-materialization-request"),
			Operation:          protocol.HomebrewPolicyOperationV1Install,
			Target:             protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/example"},
			TargetEndpointIDs:  []string{endpoint.endpointID},
		})
		if err != nil {
			t.Fatalf("MaterializeAuthorizedInTx() error = %v", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatalf("commit authorized materialization: %v", err)
		}
		if created.Request.Creator.Kind != "console-user" || created.Request.Creator.UserID == nil || *created.Request.Creator.UserID != ownerID || len(created.Targets) != 1 {
			t.Fatalf("authorized materialization result = %#v", created)
		}
		var operations, targets, receipts int
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT
			(SELECT count(*) FROM operations),
			(SELECT count(*) FROM operation_targets),
			(SELECT count(*) FROM operation_create_receipts)`).Scan(&operations, &targets, &receipts); err != nil {
			t.Fatalf("read authorized materialization effects: %v", err)
		}
		if operations != 1 || targets != 1 || receipts != 1 {
			t.Fatalf("authorized materialization effects operations=%d targets=%d receipts=%d", operations, targets, receipts)
		}
	})

	t.Run("exact group revision resolves and persists inside the authorized creation transaction", func(t *testing.T) {
		harness := startOperationSchema(t)
		ctx := context.Background()
		ownerID, sessionID := seedOperationOwner(ctx, t, harness)
		endpoint := seedOperationEndpoint(ctx, t, harness, ownerID)
		seedOperationEffectivePolicy(ctx, t, harness, endpoint.endpointID, 1)
		groupID := uuid.NewString()
		membershipDigest := digestBytes("group-membership")
		tx, err := harness.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatalf("begin group fixture: %v", err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_groups
			(id,name,current_revision,created_by_user_id,created_at,updated_at)
			VALUES ($1,'Exact group',0,$2,clock_timestamp(),clock_timestamp())`, groupID, ownerID); err != nil {
			t.Fatalf("insert group: %v", err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions
			(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
			VALUES ($1,1,'Exact group',$2,$3,clock_timestamp())`, groupID, membershipDigest, ownerID); err != nil {
			t.Fatalf("insert group revision: %v", err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_group_membership_spans (group_id,added_revision,endpoint_id) VALUES ($1,1,$2)`, groupID, endpoint.endpointID); err != nil {
			t.Fatalf("insert group membership: %v", err)
		}
		if _, err := tx.Exec(ctx, `UPDATE device_groups SET current_revision=1 WHERE id=$1`, groupID); err != nil {
			t.Fatalf("publish group revision: %v", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatalf("commit group fixture: %v", err)
		}

		input := operationCreateInput(ownerID, sessionID, nil, "group-create")
		service := NewStore(harness.ApplicationPool())
		created, err := service.CreateResolved(ctx, input, func(_ context.Context, tx pgx.Tx) ([]string, *GroupProvenance, error) {
			var name string
			var digest []byte
			var endpointID string
			if err := tx.QueryRow(ctx, `SELECT revision.name_snapshot,revision.membership_digest,membership.endpoint_id::text
				FROM device_group_revisions AS revision
				JOIN device_group_memberships AS membership ON (membership.group_id,membership.revision)=(revision.group_id,revision.revision)
				WHERE revision.group_id=$1 AND revision.revision=1`, groupID).Scan(&name, &digest, &endpointID); err != nil {
				return nil, nil, err
			}
			return []string{endpointID}, &GroupProvenance{GroupID: groupID, Revision: 1, Name: name, MembershipDigest: encodeDigest(digest)}, nil
		})
		if err != nil {
			t.Fatalf("CreateResolved() error = %v", err)
		}
		if created.Group == nil || created.Group.GroupID != groupID || len(created.Targets) != 1 {
			t.Fatalf("group creation result = %#v", created)
		}
		var storedGroup string
		var storedRevision, storedCount int64
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT group_id::text,revision,membership_count
			FROM operation_device_group_provenance WHERE operation_id=$1`, created.Request.OperationID).Scan(&storedGroup, &storedRevision, &storedCount); err != nil {
			t.Fatalf("read group provenance: %v", err)
		}
		if storedGroup != groupID || storedRevision != 1 || storedCount != 1 {
			t.Fatalf("stored group provenance = %s/%d count=%d", storedGroup, storedRevision, storedCount)
		}
		view, err := service.Read(ctx, ReadInput{OwnerUserID: ownerID, SessionID: sessionID, OperationID: created.Request.OperationID, PageItems: 10})
		if err != nil {
			t.Fatalf("Read(group operation) error = %v", err)
		}
		if view.Group == nil || !reflect.DeepEqual(view.Group, created.Group) {
			t.Fatalf("read group provenance = %#v, want %#v", view.Group, created.Group)
		}
	})

	t.Run("revalidated creation checks an existing receipt before rerunning mutable evidence", func(t *testing.T) {
		harness := startOperationSchema(t)
		ctx := context.Background()
		ownerID, sessionID := seedOperationOwner(ctx, t, harness)
		endpoint := seedOperationEndpoint(ctx, t, harness, ownerID)
		seedOperationEffectivePolicy(ctx, t, harness, endpoint.endpointID, 1)
		service := NewStore(harness.ApplicationPool())
		input := operationCreateInput(ownerID, sessionID, []string{endpoint.endpointID}, "revalidated-replay")
		calls := 0
		created, err := service.CreateRevalidated(ctx, input, func(context.Context, pgx.Tx, RevalidationCoordinates) error {
			calls++
			return nil
		})
		if err != nil {
			t.Fatalf("first CreateRevalidated() error = %v", err)
		}
		replayed, err := service.CreateRevalidated(ctx, input, func(context.Context, pgx.Tx, RevalidationCoordinates) error {
			calls++
			return ErrConflict
		})
		if err != nil {
			t.Fatalf("replayed CreateRevalidated() error = %v", err)
		}
		if calls != 1 || !replayed.Replayed || replayed.Request.OperationID != created.Request.OperationID {
			t.Fatalf("calls=%d created=%#v replayed=%#v", calls, created, replayed)
		}
		// Command creation is routine (#1550): the replay is refused once the
		// session has idled out, not for the age of its sign-in proof alone.
		if _, err := harness.AdminPool().Exec(ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day', idle_expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, sessionID); err != nil {
			t.Fatal(err)
		}
		if _, err := service.CreateRevalidated(ctx, input, func(context.Context, pgx.Tx, RevalidationCoordinates) error {
			t.Fatal("idled-out replay consulted mutable evidence")
			return nil
		}); !errors.Is(err, ErrForbidden) {
			t.Fatalf("stale CreateRevalidated() replay error = %v, want forbidden", err)
		}
	})

	t.Run("revalidated creation locks targets before mutable inventory evidence", func(t *testing.T) {
		harness := startOperationSchema(t)
		ctx := context.Background()
		ownerID, sessionID := seedOperationOwner(ctx, t, harness)
		endpoint := seedOperationEndpoint(ctx, t, harness, ownerID)
		seedOperationEffectivePolicy(ctx, t, harness, endpoint.endpointID, 1)
		observationID := uuid.New()
		evidenceDigest := digestBytes("revalidation-lock-order-evidence")
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO homebrew_inventory_evidence_descriptors
			(device_id,evidence_digest,codec,raw_byte_length,created_at) VALUES($1,$2,'gzip',1,clock_timestamp())`, endpoint.endpointID, evidenceDigest); err != nil {
			t.Fatal(err)
		}
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO homebrew_inventory_observations
			(device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,last_seen_accepted_at,agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome)
			VALUES($1,$2,clock_timestamp(),clock_timestamp(),clock_timestamp(),clock_timestamp(),'test','test',$3,$4,true,'baseline')`, endpoint.endpointID, observationID, "revalidation-lock-order", evidenceDigest); err != nil {
			t.Fatal(err)
		}
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_homebrew_inventory_heads
			(device_id,observation_id,history_observation_id,collected_at,content_hash,catalogue_metadata,accepted_at)
			VALUES($1,$2,$2,clock_timestamp(),$3,'[]'::jsonb,clock_timestamp())`, endpoint.endpointID, observationID, "revalidation-lock-order"); err != nil {
			t.Fatal(err)
		}

		inventoryTx, err := harness.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = inventoryTx.Rollback(context.Background()) }()
		if _, err := inventoryTx.Exec(ctx, `SELECT id FROM managed_endpoints WHERE id=$1 FOR UPDATE`, endpoint.endpointID); err != nil {
			t.Fatal(err)
		}

		resolverReached := make(chan struct{}, 1)
		result := make(chan error, 1)
		go func() {
			input := operationCreateInput(ownerID, sessionID, []string{endpoint.endpointID}, "revalidated-lock-order")
			_, createErr := NewStore(harness.ApplicationPool()).CreateRevalidated(ctx, input, func(ctx context.Context, tx pgx.Tx, coordinates RevalidationCoordinates) error {
				resolverReached <- struct{}{}
				if coordinates.BaselineRevision != 1 || coordinates.SigningEpoch != 1 {
					return ErrConflict
				}
				_, lockErr := tx.Exec(ctx, `SELECT observation_id FROM device_homebrew_inventory_heads WHERE device_id=$1 FOR SHARE`, endpoint.endpointID)
				return lockErr
			})
			result <- createErr
		}()

		waitForEndpointLockWaiters(ctx, t, harness.AdminPool(), "%FROM managed_endpoints%", 1, func() string {
			select {
			case createErr := <-result:
				return fmt.Sprintf("CreateRevalidated returned %v", createErr)
			case <-resolverReached:
				return "mutable evidence resolver ran before the endpoint lock"
			default:
				return ""
			}
		})
		select {
		case <-resolverReached:
			t.Fatal("mutable evidence resolver ran before the endpoint lock")
		default:
		}
		if _, err := inventoryTx.Exec(ctx, `SELECT observation_id FROM device_homebrew_inventory_heads WHERE device_id=$1 FOR UPDATE`, endpoint.endpointID); err != nil {
			t.Fatal(err)
		}
		if err := inventoryTx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if err := <-result; err != nil {
			t.Fatalf("CreateRevalidated() error = %v", err)
		}
	})

	t.Run("revalidated creation rejects an oversized target set before transaction work", func(t *testing.T) {
		harness := startOperationSchema(t)
		ctx := context.Background()
		ownerID, sessionID := seedOperationOwner(ctx, t, harness)
		targets := make([]string, protocol.OperationCommandOperationTargets+1)
		for index := range targets {
			targets[index] = uuid.NewString()
		}
		input := operationCreateInput(ownerID, sessionID, targets, "revalidated-target-limit")
		called := false
		_, err := NewStore(harness.ApplicationPool()).CreateRevalidated(ctx, input, func(context.Context, pgx.Tx, RevalidationCoordinates) error {
			called = true
			return nil
		})
		if !errors.Is(err, ErrInvalid) || called {
			t.Fatalf("CreateRevalidated() = called %t, error %v; want pre-transaction invalid", called, err)
		}
	})

	t.Run("create derives immutable snapshot and replays atomically", func(t *testing.T) {
		harness := startOperationSchema(t)
		ctx := context.Background()
		ownerID, ownerSessionID := seedOperationOwner(ctx, t, harness)
		first := seedOperationEndpoint(ctx, t, harness, ownerID)
		second := seedOperationEndpoint(ctx, t, harness, ownerID)
		seedOperationEffectivePolicy(ctx, t, harness, first.endpointID, 1)
		seedOperationEffectivePolicy(ctx, t, harness, second.endpointID, 1)
		service := NewStore(harness.ApplicationPool())
		input := operationCreateInput(ownerID, ownerSessionID, []string{second.endpointID, first.endpointID}, "create-replay")
		created, err := service.Create(ctx, input)
		if err != nil {
			t.Fatalf("Create() error = %v", err)
		}
		if len(created.Targets) != 2 || created.Targets[0].TargetBinding.EndpointID >= created.Targets[1].TargetBinding.EndpointID {
			t.Fatalf("snapshot targets are not canonical: %#v", created.Targets)
		}
		replayed, err := service.Create(ctx, input)
		if err != nil || !replayed.Replayed || !reflect.DeepEqual(replayed.Request, created.Request) {
			t.Fatalf("Create() replay = (%#v, %v)", replayed, err)
		}
		conflict := input
		conflict.RequestFingerprint = digestBytes("changed-create-request")
		if _, err := service.Create(ctx, conflict); !errors.Is(err, ErrConflict) {
			t.Fatalf("changed idempotency replay error = %v, want conflict", err)
		}
		var operations, audits, outbox int
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT
			(SELECT count(*) FROM operations),
			(SELECT count(*) FROM audit_events WHERE event_type='operation.created'),
			(SELECT count(*) FROM outbox_events)`).Scan(&operations, &audits, &outbox); err != nil {
			t.Fatal(err)
		}
		if operations != 1 || audits != 1 || outbox != 1 {
			t.Fatalf("effects operations=%d audit=%d outbox=%d", operations, audits, outbox)
		}
		view, err := service.Read(ctx, ReadInput{OwnerUserID: ownerID, SessionID: ownerSessionID, OperationID: created.Request.OperationID, PageItems: operationReadTestPageItems})
		if err != nil || !reflect.DeepEqual(view.Request, created.Request) || len(view.Targets) != 2 || view.Counts.Queued != 2 {
			t.Fatalf("Read() = (%#v, %v)", view, err)
		}
		listed, err := service.List(ctx, ListInput{OwnerUserID: ownerID, SessionID: ownerSessionID, PageItems: operationReadTestPageItems})
		if err != nil || len(listed.Operations) != 1 || !reflect.DeepEqual(listed.Operations[0].Request, created.Request) {
			t.Fatalf("List() = (%#v, %v)", listed, err)
		}
		if _, err := service.Read(ctx, ReadInput{OwnerUserID: ownerID, SessionID: uuid.NewString(), OperationID: created.Request.OperationID, PageItems: operationReadTestPageItems}); !errors.Is(err, ErrForbidden) {
			t.Fatalf("Read() without fresh authority error = %v", err)
		}
	})

	t.Run("audit failure rolls back create", func(t *testing.T) {
		harness := startOperationSchema(t)
		ctx := context.Background()
		ownerID, ownerSessionID := seedOperationOwner(ctx, t, harness)
		endpoint := seedOperationEndpoint(ctx, t, harness, ownerID)
		seedOperationEffectivePolicy(ctx, t, harness, endpoint.endpointID, 1)
		service := NewStore(harness.ApplicationPool(), failingOperationAppender{})
		if _, err := service.Create(ctx, operationCreateInput(ownerID, ownerSessionID, []string{endpoint.endpointID}, "audit-failure")); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("Create() error = %v, want unavailable", err)
		}
		var count int
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM operations`).Scan(&count); err != nil || count != 0 {
			t.Fatalf("rolled-back operations = %d, error = %v", count, err)
		}
	})

	t.Run("create maps cancelled endpoint row iteration to unavailable", func(t *testing.T) {
		harness := startOperationSchema(t)
		ctx := context.Background()
		ownerID, ownerSessionID := seedOperationOwner(ctx, t, harness)
		endpoint := seedOperationEndpoint(ctx, t, harness, ownerID)
		seedOperationEffectivePolicy(ctx, t, harness, endpoint.endpointID, 1)
		lockTx, err := harness.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatalf("begin endpoint lock: %v", err)
		}
		defer func() { _ = lockTx.Rollback(context.Background()) }()
		if _, err := lockTx.Exec(ctx, `SELECT id FROM managed_endpoints WHERE id=$1 FOR UPDATE`, endpoint.endpointID); err != nil {
			t.Fatalf("hold endpoint lock: %v", err)
		}

		createCtx, cancel := context.WithCancel(context.Background())
		defer cancel()
		result := make(chan error, 1)
		go func() {
			_, err := NewStore(harness.ApplicationPool()).Create(createCtx, operationCreateInput(ownerID, ownerSessionID, []string{endpoint.endpointID}, "cancelled-create-rows"))
			result <- err
		}()

		waitForEndpointLockWaiters(ctx, t, harness.AdminPool(), "%FROM managed_endpoints%", 1, func() string {
			select {
			case createErr := <-result:
				return fmt.Sprintf("Create returned %v", createErr)
			default:
				return ""
			}
		})
		cancel()
		if err := <-result; !errors.Is(err, ErrUnavailable) {
			t.Fatalf("Create() after endpoint row iteration cancellation = %v, want unavailable", err)
		}
	})

	t.Run("operation reads use current role capability but not freshness", func(t *testing.T) {
		harness := startOperationSchema(t)
		ctx := context.Background()
		ownerID, sessionID := seedOperationOwner(ctx, t, harness)
		endpoint := seedOperationEndpoint(ctx, t, harness, ownerID)
		seedOperationEffectivePolicy(ctx, t, harness, endpoint.endpointID, 1)
		service := NewStore(harness.ApplicationPool())
		created, err := service.Create(ctx, operationCreateInput(ownerID, sessionID, []string{endpoint.endpointID}, "read-authority"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := harness.AdminPool().Exec(ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day' WHERE id=$1`, sessionID); err != nil {
			t.Fatal(err)
		}
		if _, err := service.Read(ctx, ReadInput{OwnerUserID: ownerID, SessionID: sessionID, OperationID: created.Request.OperationID, PageItems: operationReadTestPageItems}); err != nil {
			t.Fatalf("nonfresh current Owner Read error = %v", err)
		}
		if _, err := harness.AdminPool().Exec(ctx, `UPDATE sessions SET scope='recovery',oidc_identity_id=NULL WHERE id=$1`, sessionID); err != nil {
			t.Fatal(err)
		}
		if _, err := service.Read(ctx, ReadInput{OwnerUserID: ownerID, SessionID: sessionID, OperationID: created.Request.OperationID, PageItems: operationReadTestPageItems}); !errors.Is(err, ErrForbidden) {
			t.Fatalf("recovery Owner Read error = %v", err)
		}
		if _, err := harness.AdminPool().Exec(ctx, `UPDATE sessions SET scope='general' WHERE id=$1`, sessionID); err != nil {
			t.Fatal(err)
		}
		testdb.SignIn(ctx, t, harness.AdminPool(), sessionID)
		for _, role := range []string{"owner", "admin", "operator", "auditor"} {
			if _, err := harness.AdminPool().Exec(ctx, `UPDATE access_assignments SET role=$2 WHERE user_id=$1`, ownerID, role); err != nil {
				t.Fatal(err)
			}
			if _, err := service.List(ctx, ListInput{OwnerUserID: ownerID, SessionID: sessionID, PageItems: operationReadTestPageItems}); err != nil {
				t.Fatalf("%s List error = %v, want OperationsRead authority", role, err)
			}
		}
	})

	t.Run("list combines state endpoint time and package filters in the database", func(t *testing.T) {
		harness := startOperationSchema(t)
		ctx := context.Background()
		ownerID, sessionID := seedOperationOwner(ctx, t, harness)
		activeEndpoint := seedOperationEndpoint(ctx, t, harness, ownerID)
		cancelledEndpoint := seedOperationEndpoint(ctx, t, harness, ownerID)
		terminalEndpoint := seedOperationEndpoint(ctx, t, harness, ownerID)
		for _, endpoint := range []operationEndpointFixture{activeEndpoint, cancelledEndpoint, terminalEndpoint} {
			seedOperationEffectivePolicy(ctx, t, harness, endpoint.endpointID, 1)
		}
		service := NewStore(harness.ApplicationPool())
		active, err := service.Create(ctx, operationCreateInput(ownerID, sessionID, []string{activeEndpoint.endpointID}, "filtered-active"))
		if err != nil {
			t.Fatal(err)
		}
		cancelled, err := service.Create(ctx, operationCreateInput(ownerID, sessionID, []string{cancelledEndpoint.endpointID}, "filtered-cancelled"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := service.Cancel(ctx, CancelInput{OwnerUserID: ownerID, SessionID: sessionID, OperationID: cancelled.Request.OperationID, IdempotencyDigest: digestBytes("filtered-cancel"), RequestFingerprint: digestBytes("filtered-cancel-request")}); err != nil {
			t.Fatal(err)
		}
		terminal, err := service.Create(ctx, operationCreateInput(ownerID, sessionID, []string{terminalEndpoint.endpointID}, "filtered-terminal"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := harness.AdminPool().Exec(ctx, `UPDATE operation_targets SET state='succeeded',terminal_at=clock_timestamp(),terminal_disposition='succeeded' WHERE operation_id=$1`, terminal.Request.OperationID); err != nil {
			t.Fatal(err)
		}
		firstPage, err := service.List(ctx, ListInput{OwnerUserID: ownerID, SessionID: sessionID, PageItems: 1})
		if err != nil || len(firstPage.Operations) != 1 || firstPage.NextOperationID == nil {
			t.Fatalf("first bounded List() = (%#v, %v)", firstPage, err)
		}
		secondPage, err := service.List(ctx, ListInput{OwnerUserID: ownerID, SessionID: sessionID, PageItems: 1, BeforeOperationID: *firstPage.NextOperationID})
		if err != nil || len(secondPage.Operations) != 1 || secondPage.Operations[0].Request.OperationID == firstPage.Operations[0].Request.OperationID {
			t.Fatalf("continued bounded List() = (%#v, %v)", secondPage, err)
		}
		var createdAt time.Time
		if err := harness.AdminPool().QueryRow(ctx, `SELECT created_at FROM operations WHERE id=$1`, active.Request.OperationID).Scan(&createdAt); err != nil {
			t.Fatal(err)
		}
		from, to := createdAt.Add(-time.Minute), createdAt.Add(time.Minute)
		listed, err := service.List(ctx, ListInput{OwnerUserID: ownerID, SessionID: sessionID, PageItems: operationReadTestPageItems, Filter: ListFilter{
			State: "active", EndpointID: activeEndpoint.endpointID, From: &from, To: &to, Search: "core/s",
		}})
		if err != nil || len(listed.Operations) != 1 || listed.Operations[0].Request.OperationID != active.Request.OperationID {
			t.Fatalf("active filtered List() = (%#v, %v)", listed, err)
		}
		for _, filter := range []struct {
			name, state, endpointID, want string
		}{
			{name: "cancelled", state: "cancelled", endpointID: cancelledEndpoint.endpointID, want: cancelled.Request.OperationID},
			{name: "terminal", state: "terminal", endpointID: terminalEndpoint.endpointID, want: terminal.Request.OperationID},
		} {
			t.Run(filter.name, func(t *testing.T) {
				result, listErr := service.List(ctx, ListInput{OwnerUserID: ownerID, SessionID: sessionID, PageItems: operationReadTestPageItems, Filter: ListFilter{State: filter.state, EndpointID: filter.endpointID}})
				if listErr != nil || len(result.Operations) != 1 || result.Operations[0].Request.OperationID != filter.want {
					t.Fatalf("%s filtered List() = (%#v, %v)", filter.name, result, listErr)
				}
			})
		}
		result, err := service.List(ctx, ListInput{OwnerUserID: ownerID, SessionID: sessionID, PageItems: operationReadTestPageItems, Filter: ListFilter{Search: "does-not-exist"}})
		if err != nil || len(result.Operations) != 0 {
			t.Fatalf("package filtered List() = (%#v, %v)", result, err)
		}
		if _, err := harness.AdminPool().Exec(ctx, "UPDATE operation_targets SET state='failed',terminal_at=clock_timestamp(),terminal_disposition='failed' WHERE operation_id=$1", active.Request.OperationID); err != nil {
			t.Fatal(err)
		}
		for _, key := range []OperationListSort{OperationListSortCreatedAt, OperationListSortPackageIdentity} {
			page, err := service.List(ctx, ListInput{OwnerUserID: ownerID, SessionID: sessionID, PageItems: 1, Filter: ListFilter{State: "completed-with-failures", Sort: key, Direction: OperationSortDescending}})
			if err != nil || len(page.Operations) != 1 || page.Operations[0].Request.OperationID != active.Request.OperationID || page.NextOperationID != nil {
				t.Fatalf("completed failures by %s = %#v, %v", key, page, err)
			}
		}
	})

	t.Run("retained list sorts remain complete across aggregate state updates", func(t *testing.T) {
		for _, sortKey := range []OperationListSort{OperationListSortCreatedAt, OperationListSortPackageIdentity} {
			for _, direction := range []OperationSortDirection{OperationSortAscending, OperationSortDescending} {
				t.Run(string(sortKey)+"-"+string(direction), func(t *testing.T) {
					harness := startOperationSchema(t)
					ctx := context.Background()
					ownerID, sessionID := seedOperationOwner(ctx, t, harness)
					endpoint := seedOperationEndpoint(ctx, t, harness, ownerID)
					seedOperationEffectivePolicy(ctx, t, harness, endpoint.endpointID, 1)
					service := NewStore(harness.ApplicationPool())
					created := make([]CreateResult, 0, 4)
					for index, identity := range []string{"homebrew/core/hello", "homebrew/core/jq", "homebrew/core/sl", "homebrew/core/tree"} {
						input := operationCreateInput(ownerID, sessionID, []string{endpoint.endpointID}, fmt.Sprintf("stable-page-%s-%s-%d", sortKey, direction, index))
						input.Target.Identity = identity
						result, err := service.Create(ctx, input)
						if err != nil {
							t.Fatalf("Create(%s) error = %v", identity, err)
						}
						created = append(created, result)
						createdAt := time.Date(2026, time.August, 8, 10+index, 0, 0, 0, time.UTC)
						if _, err := harness.AdminPool().Exec(ctx, `UPDATE operations SET created_at=$2 WHERE id=$1`, result.Request.OperationID, createdAt); err != nil {
							t.Fatal(err)
						}
					}
					filter := ListFilter{Sort: sortKey, Direction: direction}
					first, err := service.List(ctx, ListInput{OwnerUserID: ownerID, SessionID: sessionID, Filter: filter, PageItems: 2})
					if err != nil || len(first.Operations) != 2 || first.NextOperationID == nil {
						t.Fatalf("first List() = (%#v, %v), want two items and continuation", first, err)
					}
					if _, err := harness.AdminPool().Exec(ctx, `UPDATE operation_targets
						SET state='succeeded', terminal_at=clock_timestamp(), terminal_disposition='succeeded'`); err != nil {
						t.Fatal(err)
					}
					second, err := service.List(ctx, ListInput{
						OwnerUserID: ownerID, SessionID: sessionID, Filter: filter, PageItems: 2, BeforeOperationID: *first.NextOperationID,
					})
					if err != nil || len(second.Operations) != 2 || second.NextOperationID != nil {
						t.Fatalf("continued List() = (%#v, %v), want final two items", second, err)
					}
					seen := make(map[string]bool, len(created))
					for _, page := range [][]OperationView{first.Operations, second.Operations} {
						for _, operation := range page {
							if seen[operation.Request.OperationID] {
								t.Fatalf("duplicate operation %s across pages", operation.Request.OperationID)
							}
							seen[operation.Request.OperationID] = true
						}
					}
					for _, operation := range created {
						if !seen[operation.Request.OperationID] {
							t.Fatalf("operation %s omitted across pages: %#v %#v", operation.Request.OperationID, first, second)
						}
					}
				})
			}
		}
	})

	t.Run("operation mutations use fresh role capabilities", func(t *testing.T) {
		for _, candidate := range []struct {
			role    string
			allowed bool
		}{
			{role: "owner", allowed: true},
			{role: "admin", allowed: true},
			{role: "operator", allowed: true},
			{role: "auditor", allowed: false},
		} {
			candidate := candidate
			t.Run(candidate.role, func(t *testing.T) {
				harness := startOperationSchema(t)
				ctx := context.Background()
				approverID, _ := seedOperationOwner(ctx, t, harness)
				userID, sessionID := seedOperationUser(ctx, t, harness, candidate.role)
				endpoint := seedOperationEndpoint(ctx, t, harness, approverID)
				seedOperationEffectivePolicy(ctx, t, harness, endpoint.endpointID, 1)
				service := NewStore(harness.ApplicationPool())
				created, err := service.Create(ctx, operationCreateInput(userID, sessionID, []string{endpoint.endpointID}, "role-"+candidate.role))
				if !candidate.allowed {
					if !errors.Is(err, ErrForbidden) {
						t.Fatalf("Create() %s error = %v, want forbidden", candidate.role, err)
					}
					return
				}
				if err != nil {
					t.Fatalf("Create() %s error = %v", candidate.role, err)
				}
				_, err = service.Cancel(ctx, CancelInput{
					OwnerUserID: userID, SessionID: sessionID, OperationID: created.Request.OperationID,
					IdempotencyDigest: digestBytes("cancel-role-" + candidate.role), RequestFingerprint: digestBytes("cancel-request-role-" + candidate.role),
				})
				if err != nil {
					t.Fatalf("Cancel() %s error = %v", candidate.role, err)
				}
			})
		}
	})

	t.Run("concurrent offer allocation returns one canonical offer", func(t *testing.T) {
		harness := startOperationSchema(t)
		ctx := context.Background()
		service, binding, _ := prepareQueuedOperation(ctx, t, harness, "concurrent-offer")
		start := make(chan struct{})
		results := make(chan protocol.OperationOfferV1, 2)
		errs := make(chan error, 2)
		var wait sync.WaitGroup
		for range 2 {
			wait.Add(1)
			go func() {
				defer wait.Done()
				<-start
				offer, err := service.NextOffer(ctx, binding)
				results <- offer
				errs <- err
			}()
		}
		close(start)
		wait.Wait()
		close(results)
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatalf("NextOffer() error = %v", err)
			}
		}
		var offers []protocol.OperationOfferV1
		for offer := range results {
			offers = append(offers, offer)
		}
		if len(offers) != 2 || offers[0] != offers[1] || !protocol.VerifyOperationOfferDigestV1(offers[0]) {
			t.Fatalf("offers are not exact replay: %#v", offers)
		}
	})

	t.Run("create and live effective fetch share policy-first lock order", func(t *testing.T) {
		harness := startOperationSchema(t)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		policyService, ownerID, ownerSessionID, endpointFixture, _, token := seedLivePolicyEndpoint(ctx, t, harness)
		commandService := NewStore(harness.ApplicationPool())
		start := make(chan struct{})
		var created CreateResult
		var createErr, effectiveErr error
		var wait sync.WaitGroup
		wait.Add(2)
		go func() {
			defer wait.Done()
			<-start
			created, createErr = commandService.Create(ctx, operationCreateInput(ownerID, ownerSessionID, []string{endpointFixture.endpointID}, "live-policy-create"))
		}()
		go func() {
			defer wait.Done()
			<-start
			_, effectiveErr = policyService.Effective(ctx, token)
		}()
		close(start)
		wait.Wait()
		if createErr != nil || effectiveErr != nil || ctx.Err() != nil {
			t.Fatalf("concurrent Create/Effective errors = %v / %v, context = %v", createErr, effectiveErr, ctx.Err())
		}
		if len(created.Targets) != 1 || created.Targets[0].PolicyIdentity.EffectiveRevision == 0 {
			t.Fatalf("created policy snapshot = %#v", created.Targets)
		}
	})

	t.Run("start and successor effective fetch terminalize policy changed without deadlock", func(t *testing.T) {
		harness := startOperationSchema(t)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		policyService, ownerID, ownerSessionID, endpointFixture, deviceSessionID, token := seedLivePolicyEndpoint(ctx, t, harness)
		commandService := NewStore(harness.ApplicationPool())
		created, err := commandService.Create(ctx, operationCreateInput(ownerID, ownerSessionID, []string{endpointFixture.endpointID}, "live-policy-start"))
		if err != nil {
			t.Fatal(err)
		}
		binding := DeviceBinding{EndpointID: endpointFixture.endpointID, KeyID: endpointFixture.keyID, SessionID: deviceSessionID}
		offer, err := commandService.NextOffer(ctx, binding)
		if err != nil {
			t.Fatal(err)
		}
		journal := encodedDigest("live-policy-received-journal")
		ack := protocol.OperationAcknowledgementRequestV1{
			OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationAcknowledgementRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
			OperationID:     offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest,
			JournalDigest: journal, AcknowledgedAt: testUnixNow(),
		}
		if _, err := commandService.Acknowledge(ctx, binding, ack); err != nil {
			t.Fatal(err)
		}
		activateLivePolicy(ctx, t, policyService, ownerID, ownerSessionID, 1, "successor", protocol.EffectivePolicyAdmissionV2Open)
		startRequest := operationStart(offer, journal, offer.PolicyIdentity, "live-policy-pre-state")
		start := make(chan struct{})
		var startErr, effectiveErr error
		var wait sync.WaitGroup
		wait.Add(2)
		go func() {
			defer wait.Done()
			<-start
			_, startErr = commandService.Start(ctx, binding, startRequest)
		}()
		go func() {
			defer wait.Done()
			<-start
			_, effectiveErr = policyService.Effective(ctx, token)
		}()
		close(start)
		wait.Wait()
		if !errors.Is(startErr, ErrConflict) || effectiveErr != nil || ctx.Err() != nil {
			t.Fatalf("concurrent Start/Effective errors = %v / %v, context = %v", startErr, effectiveErr, ctx.Err())
		}
		var state, disposition string
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT state,terminal_disposition FROM operation_targets WHERE operation_id=$1 AND endpoint_id=$2`, created.Request.OperationID, endpointFixture.endpointID).Scan(&state, &disposition); err != nil {
			t.Fatal(err)
		}
		if state != "failed" || disposition != "policy-changed" {
			t.Fatalf("successor policy target = %q/%q", state, disposition)
		}
	})

	t.Run("start revalidates immutable per-device policy", func(t *testing.T) {
		harness := startOperationSchema(t)
		ctx := context.Background()
		service, binding, offer, journal := prepareAcknowledgedOperation(ctx, t, harness, "policy-change")
		seedOperationEffectivePolicy(ctx, t, harness, binding.EndpointID, 2)
		newPolicy := protocol.PolicyIdentityV1{EffectiveRevision: 2, AuthenticatedEnvelopeDigest: encodedDigest("policy-envelope-" + binding.EndpointID + "-2")}
		_, err := service.Start(ctx, binding, operationStart(offer, journal, newPolicy, "policy-change-start"))
		if !errors.Is(err, ErrConflict) {
			t.Fatalf("Start() error = %v, want conflict", err)
		}
		var targetState, attemptState, disposition string
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT target.state,attempt.state,target.terminal_disposition
			FROM operation_targets AS target JOIN operation_delivery_attempts AS attempt
			ON attempt.id=target.current_delivery_attempt_id
			WHERE target.operation_id=$1 AND target.endpoint_id=$2`, offer.OperationID, binding.EndpointID).Scan(&targetState, &attemptState, &disposition); err != nil {
			t.Fatal(err)
		}
		if targetState != "failed" || attemptState != "completed" || disposition != "policy-changed" {
			t.Fatalf("terminal state = %q/%q/%q", targetState, attemptState, disposition)
		}
	})

	t.Run("post-start key revocation terminalizes and fences old binding", func(t *testing.T) {
		harness := startOperationSchema(t)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		service, binding, offer, _ := prepareRunningOperation(ctx, t, harness, "post-start-key-revocation")

		var startJSON []byte
		var ownerID, ownerSessionID string
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT start_record.request_json,operation.creator_user_id::text,session.id::text
			FROM operation_starts AS start_record
			JOIN operations AS operation ON operation.id=start_record.operation_id
			JOIN sessions AS session ON session.user_id=operation.creator_user_id
			WHERE start_record.operation_id=$1 AND start_record.endpoint_id=$2
			AND session.scope='general' AND session.revoked_at IS NULL`, offer.OperationID, binding.EndpointID).Scan(&startJSON, &ownerID, &ownerSessionID); err != nil {
			t.Fatalf("read stored start and Owner: %v", err)
		}
		exactStart, err := protocol.DecodeOperationStartRequestV1(startJSON)
		if err != nil {
			t.Fatalf("decode stored start: %v", err)
		}

		terminalize := func() {
			t.Helper()
			tx, err := harness.ApplicationPool().Begin(ctx)
			if err != nil {
				t.Fatalf("begin authority transaction: %v", err)
			}
			defer func() { _ = tx.Rollback(context.Background()) }()
			if _, err := tx.Exec(ctx, `SELECT id FROM managed_endpoints WHERE id=$1 FOR UPDATE`, binding.EndpointID); err != nil {
				t.Fatalf("lock endpoint authority: %v", err)
			}
			var now time.Time
			if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
				t.Fatalf("read authority time: %v", err)
			}
			if err := service.TerminalizeAuthorityTx(ctx, tx, AuthorityTerminalization{EndpointID: binding.EndpointID, At: now}); err != nil {
				t.Fatalf("TerminalizeAuthorityTx() error = %v", err)
			}
			if _, err := tx.Exec(ctx, `UPDATE device_keys SET status='revoked',revoked_at=$2 WHERE device_id=$1 AND id=$3 AND status='active'`, binding.EndpointID, now, binding.KeyID); err != nil {
				t.Fatalf("revoke device key: %v", err)
			}
			if _, err := tx.Exec(ctx, `UPDATE device_sessions SET status='revoked',revoked_at=$2 WHERE device_id=$1 AND id=$3 AND status='active'`, binding.EndpointID, now, binding.SessionID); err != nil {
				t.Fatalf("revoke device session: %v", err)
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatalf("commit authority transaction: %v", err)
			}
		}
		terminalize()

		// A replayed authority terminalization has no live target left and must
		// not append a second terminal evidence chain.
		replayTx, err := harness.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatalf("begin terminalization replay: %v", err)
		}
		defer func() { _ = replayTx.Rollback(context.Background()) }()
		if err := service.TerminalizeAuthorityTx(ctx, replayTx, AuthorityTerminalization{EndpointID: binding.EndpointID}); err != nil {
			t.Fatalf("TerminalizeAuthorityTx() replay error = %v", err)
		}
		if err := replayTx.Commit(ctx); err != nil {
			t.Fatalf("commit terminalization replay: %v", err)
		}

		if _, err := service.Start(ctx, binding, exactStart); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("exact Start replay with revoked key error = %v, want unauthorized", err)
		}
		payload := canonicalOutputSummaryPayload(t, "succeeded")
		chunk := protocol.OperationOutputChunkV1{
			OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationOutputChunkV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
			OperationID:     offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest,
			Ordinal: 0, PayloadDigest: encodedBytesDigest(payload), Payload: base64.RawURLEncoding.EncodeToString(payload),
		}
		if _, err := service.StoreOutputChunk(ctx, binding, chunk); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("output with revoked key error = %v, want unauthorized", err)
		}
		manifest := protocol.OperationOutputManifestV1{
			OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationOutputManifestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
			Disposition:     "not-captured", ChunkDigests: []string{}, AggregateDigest: encodedBytesDigest(nil),
		}
		result := protocol.OperationResultV1{
			OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationResultV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
			OperationID:     offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest,
			JournalDigest: exactStart.JournalDigest, ContainmentReportDigest: encodedDigest("revoked-key-late-report"),
			OutputManifest: manifest, CompletedAt: testUnixNow(),
		}
		if _, err := service.AcceptResult(ctx, binding, result); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("result with revoked key error = %v, want unauthorized", err)
		}
		if _, err := service.AcceptFailure(ctx, binding, operationFailure(offer, exactStart.JournalDigest, "post-start", "target-authority-changed")); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("failure with revoked key error = %v, want unauthorized", err)
		}

		var targetState, targetDisposition, attemptState, attemptDisposition, keyState, sessionState, auditState, auditDisposition string
		var acknowledgements, starts, chunks, manifests, results, failures, terminalAudits, terminalOutbox int
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT target.state,target.terminal_disposition,attempt.state,attempt.terminal_disposition,
			device_key.status,device_session.status,audit_record.data->>'targetState',audit_record.data->>'terminalDisposition',
			(SELECT count(*) FROM operation_acknowledgements WHERE operation_id=$1 AND endpoint_id=$2),
			(SELECT count(*) FROM operation_starts WHERE operation_id=$1 AND endpoint_id=$2),
			(SELECT count(*) FROM operation_output_chunks WHERE operation_id=$1 AND endpoint_id=$2),
			(SELECT count(*) FROM operation_output_manifests WHERE operation_id=$1 AND endpoint_id=$2),
			(SELECT count(*) FROM operation_result_receipts WHERE operation_id=$1 AND endpoint_id=$2),
			(SELECT count(*) FROM operation_failure_receipts WHERE operation_id=$1 AND endpoint_id=$2),
			(SELECT count(*) FROM audit_events WHERE event_type='operation.target.terminal' AND subject_id=$2 AND data->>'operationId'=$1::text),
			(SELECT count(*) FROM outbox_events AS outbox JOIN audit_events AS terminal_audit ON terminal_audit.id=(outbox.payload->>'auditEventId')::uuid
				WHERE terminal_audit.event_type='operation.target.terminal' AND terminal_audit.subject_id=$2 AND terminal_audit.data->>'operationId'=$1::text)
			FROM operation_targets AS target
			JOIN operation_delivery_attempts AS attempt ON attempt.id=target.current_delivery_attempt_id
			JOIN device_keys AS device_key ON device_key.device_id=target.endpoint_id AND device_key.id=target.active_key_id
			JOIN device_sessions AS device_session ON device_session.device_id=target.endpoint_id AND device_session.key_id=target.active_key_id
			JOIN audit_events AS audit_record ON audit_record.event_type='operation.target.terminal' AND audit_record.subject_id=target.endpoint_id AND audit_record.data->>'operationId'=target.operation_id::text
			WHERE target.operation_id=$1 AND target.endpoint_id=$2`, offer.OperationID, binding.EndpointID).Scan(
			&targetState, &targetDisposition, &attemptState, &attemptDisposition, &keyState, &sessionState, &auditState, &auditDisposition,
			&acknowledgements, &starts, &chunks, &manifests, &results, &failures, &terminalAudits, &terminalOutbox,
		); err != nil {
			t.Fatal(err)
		}
		if targetState != "target-authority-revoked" || targetDisposition != "authority-revoked-postcondition-unavailable" ||
			attemptState != "target-authority-revoked" || attemptDisposition != "authority-revoked-postcondition-unavailable" ||
			keyState != "revoked" || sessionState != "revoked" || auditState != "target-authority-revoked" || auditDisposition != "authority-revoked-postcondition-unavailable" ||
			acknowledgements != 1 || starts != 1 || chunks != 0 || manifests != 0 || results != 0 || failures != 0 || terminalAudits != 1 || terminalOutbox != 1 {
			t.Fatalf("post-start authority fence target=%s/%s attempt=%s/%s authority=%s/%s audit=%s/%s evidence=%d/%d/%d/%d/%d/%d/%d/%d",
				targetState, targetDisposition, attemptState, attemptDisposition, keyState, sessionState, auditState, auditDisposition,
				acknowledgements, starts, chunks, manifests, results, failures, terminalAudits, terminalOutbox)
		}
		if acquired := harness.ApplicationPool().Stat().AcquiredConns(); acquired != 0 {
			t.Fatalf("application connections still acquired after authority fence = %d", acquired)
		}
		view, err := service.Read(ctx, ReadInput{OwnerUserID: ownerID, SessionID: ownerSessionID, OperationID: offer.OperationID, PageItems: operationReadTestPageItems})
		if err != nil || len(view.Targets) != 1 || view.Targets[0].State != TargetAuthorityRevoked {
			t.Fatalf("Read() after authority fence = (%#v, %v)", view, err)
		}
	})

	t.Run("result is report-derived and binds output manifest", func(t *testing.T) {
		harness := startOperationSchema(t)
		ctx := context.Background()
		service, binding, offer, startReceipt := prepareRunningOperation(ctx, t, harness, "result")
		payload := canonicalOutputSummaryPayload(t, "succeeded")
		chunk := protocol.OperationOutputChunkV1{
			OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationOutputChunkV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
			OperationID:     offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest,
			Ordinal: 0, PayloadDigest: encodedBytesDigest(payload), Payload: base64.RawURLEncoding.EncodeToString(payload),
		}
		raw := chunk
		rawPayload := []byte("redacted output")
		raw.Payload = base64.RawURLEncoding.EncodeToString(rawPayload)
		raw.PayloadDigest = encodedBytesDigest(rawPayload)
		if _, err := service.StoreOutputChunk(ctx, binding, raw); !errors.Is(err, ErrInvalid) {
			t.Fatalf("StoreOutputChunk() raw payload error = %v, want invalid", err)
		}
		chunkReceipt, err := service.StoreOutputChunk(ctx, binding, chunk)
		if err != nil {
			t.Fatalf("StoreOutputChunk() error = %v", err)
		}
		if replay, err := service.StoreOutputChunk(ctx, binding, chunk); err != nil || replay != chunkReceipt {
			t.Fatalf("StoreOutputChunk() replay error = %v", err)
		}
		post := encodedDigest("post-state-result")
		reportDigest := seedContainmentReport(ctx, t, harness, binding.EndpointID, offer, startReceipt.PolicyIdentity, encodedDigest("pre-state-result"), &post, protocol.HomebrewContainmentOutcomeV1ExecutedContained)
		manifest := protocol.OperationOutputManifestV1{
			OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationOutputManifestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
			Disposition:     "captured", ChunkDigests: []string{chunk.PayloadDigest}, AggregateDigest: encodedBytesDigest(payload), RedactedBytes: uint64(len(payload)),
		}
		result := protocol.OperationResultV1{
			OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationResultV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
			OperationID:     offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest,
			JournalDigest: encodedDigest("terminal-journal-result"), PostStateDigest: &post,
			ContainmentReportDigest: reportDigest, OutputManifest: manifest, CompletedAt: testUnixNow(),
		}
		notCaptured := result
		notCaptured.OutputManifest = protocol.OperationOutputManifestV1{
			OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationOutputManifestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
			Disposition:     "not-captured", ChunkDigests: []string{}, AggregateDigest: encodedBytesDigest(nil),
		}
		if _, err := service.AcceptResult(ctx, binding, notCaptured); !errors.Is(err, ErrConflict) {
			t.Fatalf("not-captured manifest with stored chunk error = %v", err)
		}
		wrongCoordinates := chunk
		wrongCoordinates.OperationID = "33333333-3333-4333-8333-333333333333"
		wrongChunkJSON, err := json.Marshal(wrongCoordinates)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := harness.AdminPool().Exec(ctx, `UPDATE operation_output_chunks SET chunk_json=$3 WHERE operation_id=$1 AND endpoint_id=$2`, offer.OperationID, binding.EndpointID, wrongChunkJSON); err != nil {
			t.Fatal(err)
		}
		if _, err := service.AcceptResult(ctx, binding, result); !errors.Is(err, ErrConflict) {
			t.Fatalf("AcceptResult() with swapped output coordinates error = %v, want conflict", err)
		}
		chunkJSON, err := json.Marshal(chunk)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := harness.AdminPool().Exec(ctx, `UPDATE operation_output_chunks SET chunk_json=$3 WHERE operation_id=$1 AND endpoint_id=$2`, offer.OperationID, binding.EndpointID, chunkJSON); err != nil {
			t.Fatal(err)
		}
		receipt, err := service.AcceptResult(ctx, binding, result)
		if err != nil || receipt.TargetState != "succeeded" {
			t.Fatalf("AcceptResult() = (%#v, %v)", receipt, err)
		}
		var ownerID, ownerSessionID string
		if err := harness.AdminPool().QueryRow(ctx, `SELECT operation.creator_user_id, session.id
			FROM operations AS operation JOIN sessions AS session ON session.user_id=operation.creator_user_id
			WHERE operation.id=$1 AND session.scope='general' AND session.revoked_at IS NULL`, offer.OperationID).Scan(&ownerID, &ownerSessionID); err != nil {
			t.Fatal(err)
		}
		view, err := service.Read(ctx, ReadInput{OwnerUserID: ownerID, SessionID: ownerSessionID, OperationID: offer.OperationID, PageItems: operationReadTestPageItems})
		if err != nil || len(view.Targets) != 1 || view.Targets[0].Manifest == nil ||
			view.Targets[0].Manifest.Disposition != manifest.Disposition ||
			view.Targets[0].Manifest.AggregateDigest != manifest.AggregateDigest ||
			len(view.Targets[0].Manifest.ChunkDigests) != 1 || view.Targets[0].Manifest.ChunkDigests[0] != chunk.PayloadDigest ||
			view.Targets[0].OutputSummary == nil || view.Targets[0].OutputSummary.Termination != "succeeded" ||
			len(view.Targets[0].OutputSummary.StdoutCategories) != 1 || view.Targets[0].OutputSummary.StdoutCategories[0] != "progress-install" {
			t.Fatalf("Read() manifest projection = (%#v, %v)", view, err)
		}
		if _, err := harness.AdminPool().Exec(ctx, `UPDATE operation_output_chunks SET chunk_json=$3 WHERE operation_id=$1 AND endpoint_id=$2`, offer.OperationID, binding.EndpointID, wrongChunkJSON); err != nil {
			t.Fatal(err)
		}
		if _, err := service.Read(ctx, ReadInput{OwnerUserID: ownerID, SessionID: ownerSessionID, OperationID: offer.OperationID, PageItems: operationReadTestPageItems}); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("Read() with swapped output coordinates error = %v, want unavailable", err)
		}
		if _, err := harness.AdminPool().Exec(ctx, `UPDATE operation_output_chunks SET chunk_json=$3 WHERE operation_id=$1 AND endpoint_id=$2`, offer.OperationID, binding.EndpointID, chunkJSON); err != nil {
			t.Fatal(err)
		}
		if _, err := harness.AdminPool().Exec(ctx, `UPDATE operation_output_manifests SET chunk_count=2 WHERE operation_id=$1 AND endpoint_id=$2`, offer.OperationID, binding.EndpointID); err == nil {
			t.Fatal("manifest accepted a chunk count inconsistent with chunk_digests")
		}
		if _, err := harness.AdminPool().Exec(ctx, `UPDATE operation_output_manifests SET capture_disposition='not-captured',truncated=false WHERE operation_id=$1 AND endpoint_id=$2`, offer.OperationID, binding.EndpointID); err == nil {
			t.Fatal("not-captured manifest accepted non-empty chunk_digests")
		}
		changedResult := result
		changedResult.CompletedAt++
		if _, err := service.AcceptResult(ctx, binding, changedResult); !errors.Is(err, ErrConflict) {
			t.Fatalf("unequal terminal result replay error = %v, want conflict", err)
		}
		expectedResultJSON, err := json.Marshal(result)
		if err != nil {
			t.Fatal(err)
		}
		var targetState, targetDisposition, attemptState, attemptDisposition string
		var storedResultJSON []byte
		var resultReceipts, manifests, terminalAudits, terminalOutbox int
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT target.state,target.terminal_disposition,
			attempt.state,attempt.terminal_disposition,result_record.result_json,
			(SELECT count(*) FROM operation_result_receipts WHERE operation_id=$1 AND endpoint_id=$2),
			(SELECT count(*) FROM operation_output_manifests WHERE operation_id=$1 AND endpoint_id=$2),
			(SELECT count(*) FROM audit_events WHERE event_type='operation.target.terminal' AND subject_id=$2 AND data->>'operationId'=$1::text),
			(SELECT count(*) FROM outbox_events AS outbox JOIN audit_events AS audit_record ON audit_record.id=(outbox.payload->>'auditEventId')::uuid
				WHERE audit_record.event_type='operation.target.terminal' AND audit_record.subject_id=$2 AND audit_record.data->>'operationId'=$1::text)
			FROM operation_targets AS target
			JOIN operation_delivery_attempts AS attempt ON attempt.id=target.current_delivery_attempt_id
			JOIN operation_result_receipts AS result_record ON result_record.operation_id=target.operation_id AND result_record.endpoint_id=target.endpoint_id
			WHERE target.operation_id=$1 AND target.endpoint_id=$2`, offer.OperationID, binding.EndpointID).Scan(
			&targetState, &targetDisposition, &attemptState, &attemptDisposition, &storedResultJSON,
			&resultReceipts, &manifests, &terminalAudits, &terminalOutbox,
		); err != nil {
			t.Fatal(err)
		}
		if targetState != "succeeded" || targetDisposition != "succeeded" || attemptState != "completed" || attemptDisposition != "succeeded" ||
			!bytes.Equal(storedResultJSON, expectedResultJSON) || resultReceipts != 1 || manifests != 1 || terminalAudits != 1 || terminalOutbox != 1 {
			t.Fatalf("unequal result replay changed terminal evidence target=%s/%s attempt=%s/%s result=%t receipts=%d manifests=%d audit=%d outbox=%d",
				targetState, targetDisposition, attemptState, attemptDisposition, bytes.Equal(storedResultJSON, expectedResultJSON),
				resultReceipts, manifests, terminalAudits, terminalOutbox)
		}
		replay, err := service.AcceptResult(ctx, binding, result)
		if err != nil || replay != receipt {
			t.Fatalf("AcceptResult() replay after unequal reuse = (%#v, %v)", replay, err)
		}
		if replay, err := service.StoreOutputChunk(ctx, binding, chunk); err != nil || replay != chunkReceipt {
			t.Fatalf("terminal StoreOutputChunk() replay = (%#v, %v)", replay, err)
		}
		changedChunk := chunk
		changedPayload := canonicalOutputSummaryPayload(t, "exited-nonzero")
		changedChunk.Payload = base64.RawURLEncoding.EncodeToString(changedPayload)
		changedChunk.PayloadDigest = encodedBytesDigest(changedPayload)
		if _, err := service.StoreOutputChunk(ctx, binding, changedChunk); !errors.Is(err, ErrConflict) {
			t.Fatalf("unequal terminal chunk replay error = %v", err)
		}
		lateChunk := chunk
		lateChunk.Ordinal = 1
		if _, err := service.StoreOutputChunk(ctx, binding, lateChunk); !errors.Is(err, ErrInvalid) {
			t.Fatalf("non-singleton output chunk error = %v, want invalid", err)
		}
	})

	t.Run("application cannot mutate lease acknowledgement or start evidence", func(t *testing.T) {
		harness := startOperationSchema(t)
		ctx := context.Background()
		service, binding, offer, _ := prepareRunningOperation(ctx, t, harness, "immutable-evidence")
		_ = service
		if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE operation_delivery_attempts SET lease_expires_at=clock_timestamp()+interval '1 hour' WHERE id=$1`, offer.DeliveryAttemptID); err == nil {
			t.Fatal("application mutated immutable lease expiry")
		}
		for _, statement := range []string{
			`UPDATE operation_acknowledgements SET journal_digest=$2 WHERE delivery_attempt_id=$1`,
			`DELETE FROM operation_acknowledgements WHERE delivery_attempt_id=$1`,
			`UPDATE operation_starts SET pre_state_digest=$2 WHERE delivery_attempt_id=$1`,
			`DELETE FROM operation_starts WHERE delivery_attempt_id=$1`,
		} {
			if _, err := harness.ApplicationPool().Exec(ctx, statement, offer.DeliveryAttemptID, digestBytes("mutation")); err == nil {
				t.Fatalf("application mutated evidence with %q", statement)
			}
		}
		_ = binding
	})

	t.Run("final lease loss dead-letters atomically and replays", func(t *testing.T) {
		harness := startOperationSchema(t)
		ctx := context.Background()
		service, binding, _ := prepareQueuedOperation(ctx, t, harness, "dead-letter")
		var last protocol.OperationOfferV1
		for attempt := uint64(1); attempt <= protocol.OperationTransportMaximumDeliveryAttempts; attempt++ {
			offer, err := service.NextOffer(ctx, binding)
			if err != nil {
				t.Fatalf("NextOffer(%d) error = %v", attempt, err)
			}
			last = offer
			if _, err := harness.AdminPool().Exec(ctx, `UPDATE operation_delivery_attempts
				SET offered_at=clock_timestamp()-interval '3 minutes',lease_expires_at=clock_timestamp()-interval '1 second'
				WHERE id=$1`, offer.DeliveryAttemptID); err != nil {
				t.Fatal(err)
			}
			if _, err := service.NextOffer(ctx, binding); !errors.Is(err, ErrNotFound) {
				t.Fatalf("NextOffer self-reclaim(%d) error = %v", attempt, err)
			}
			if attempt < protocol.OperationTransportMaximumDeliveryAttempts {
				if _, err := harness.AdminPool().Exec(ctx, `UPDATE operation_targets SET next_eligible_at=clock_timestamp()-interval '1 second' WHERE operation_id=$1 AND endpoint_id=$2`, offer.OperationID, binding.EndpointID); err != nil {
					t.Fatal(err)
				}
			}
		}
		if err := service.ReclaimLease(ctx, binding.EndpointID, last.OperationID, last.DeliveryAttemptID); err != nil {
			t.Fatalf("ReclaimLease() replay error = %v", err)
		}
		var state, disposition string
		var deadLetters int
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT state,terminal_disposition,
			(SELECT count(*) FROM operation_dead_letters WHERE operation_id=$1 AND endpoint_id=$2)
			FROM operation_targets WHERE operation_id=$1 AND endpoint_id=$2`, last.OperationID, binding.EndpointID).Scan(&state, &disposition, &deadLetters); err != nil {
			t.Fatal(err)
		}
		if state != "failed" || disposition != "attempts-exhausted" || deadLetters != 1 {
			t.Fatalf("dead letter state = %q/%q count=%d", state, disposition, deadLetters)
		}
	})

	t.Run("concurrent final lease loss dead-letters exactly once", func(t *testing.T) {
		harness := startOperationSchema(t)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		service, binding, _ := prepareQueuedOperation(ctx, t, harness, "concurrent-dead-letter")
		for attempt := uint64(1); attempt < protocol.OperationTransportMaximumDeliveryAttempts; attempt++ {
			offer, err := service.NextOffer(ctx, binding)
			if err != nil {
				t.Fatalf("NextOffer(%d) error = %v", attempt, err)
			}
			if _, err := harness.AdminPool().Exec(ctx, `UPDATE operation_delivery_attempts
				SET offered_at=clock_timestamp()-interval '3 minutes',lease_expires_at=clock_timestamp()-interval '1 second'
				WHERE id=$1`, offer.DeliveryAttemptID); err != nil {
				t.Fatal(err)
			}
			if err := service.ReclaimLease(ctx, binding.EndpointID, offer.OperationID, offer.DeliveryAttemptID); err != nil {
				t.Fatalf("ReclaimLease(%d) error = %v", attempt, err)
			}
			if _, err := harness.AdminPool().Exec(ctx, `UPDATE operation_targets SET next_eligible_at=clock_timestamp()-interval '1 second' WHERE operation_id=$1 AND endpoint_id=$2`, offer.OperationID, binding.EndpointID); err != nil {
				t.Fatal(err)
			}
		}

		last, err := service.NextOffer(ctx, binding)
		if err != nil {
			t.Fatalf("NextOffer(final) error = %v", err)
		}
		if _, err := harness.AdminPool().Exec(ctx, `UPDATE operation_delivery_attempts
			SET offered_at=clock_timestamp()-interval '3 minutes',lease_expires_at=clock_timestamp()-interval '1 second'
			WHERE id=$1`, last.DeliveryAttemptID); err != nil {
			t.Fatal(err)
		}
		lockTx, err := harness.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatalf("begin endpoint lock: %v", err)
		}
		defer func() { _ = lockTx.Rollback(context.Background()) }()
		if _, err := lockTx.Exec(ctx, `SELECT id FROM managed_endpoints WHERE id=$1 FOR UPDATE`, binding.EndpointID); err != nil {
			t.Fatalf("hold endpoint lock: %v", err)
		}

		type outcome struct {
			name string
			err  error
		}
		start := make(chan struct{})
		outcomes := make(chan outcome, 3)
		var wait sync.WaitGroup
		for _, name := range []string{"first-reclaimer", "second-reclaimer"} {
			wait.Add(1)
			go func(name string) {
				defer wait.Done()
				<-start
				outcomes <- outcome{name: name, err: service.ReclaimLease(ctx, binding.EndpointID, last.OperationID, last.DeliveryAttemptID)}
			}(name)
		}
		wait.Add(1)
		go func() {
			defer wait.Done()
			<-start
			_, err := service.NextOffer(ctx, binding)
			outcomes <- outcome{name: "poll", err: err}
		}()
		close(start)
		waitForEndpointLockWaiters(ctx, t, harness.AdminPool(), "%managed_endpoints%", 3, func() string {
			select {
			case early := <-outcomes:
				return fmt.Sprintf("%s returned %v", early.name, early.err)
			default:
				return ""
			}
		})
		if err := lockTx.Rollback(ctx); err != nil {
			t.Fatalf("release endpoint lock: %v", err)
		}
		wait.Wait()
		close(outcomes)
		for outcome := range outcomes {
			switch outcome.name {
			case "first-reclaimer", "second-reclaimer":
				if outcome.err != nil {
					t.Fatalf("%s error = %v", outcome.name, outcome.err)
				}
			case "poll":
				if !errors.Is(outcome.err, ErrNotFound) {
					t.Fatalf("poll error = %v, want unavailable", outcome.err)
				}
			default:
				t.Fatalf("unknown contender %q", outcome.name)
			}
		}
		if ctx.Err() != nil {
			t.Fatalf("concurrent final reclaim context = %v", ctx.Err())
		}

		var targetState, targetDisposition, attemptState, attemptDisposition string
		var noCurrentAttempt bool
		var deadLetterAttemptID, deadLetterAuditAttemptID, deadLetterAuditDisposition, terminalAuditState, terminalAuditDisposition string
		var deadLetterFailureDigest []byte
		var deadLetters, deadLetterAudits, terminalAudits, terminalOutbox, acknowledgements, starts, chunks, manifests, results, failures int
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT target.state,target.terminal_disposition,
			target.current_delivery_attempt_id IS NULL,attempt.state,attempt.terminal_disposition,
			(SELECT count(*) FROM operation_dead_letters WHERE operation_id=$1 AND endpoint_id=$2),
			(SELECT delivery_attempt_id::text FROM operation_dead_letters WHERE operation_id=$1 AND endpoint_id=$2),
			(SELECT failure_digest FROM operation_dead_letters WHERE operation_id=$1 AND endpoint_id=$2),
			(SELECT count(*) FROM audit_events WHERE event_type='operation.target.dead-lettered' AND subject_id=$2 AND data->>'operationId'=$1::text),
			(SELECT data->>'deliveryAttemptId' FROM audit_events WHERE event_type='operation.target.dead-lettered' AND subject_id=$2 AND data->>'operationId'=$1::text),
			(SELECT data->>'terminalDisposition' FROM audit_events WHERE event_type='operation.target.dead-lettered' AND subject_id=$2 AND data->>'operationId'=$1::text),
			(SELECT count(*) FROM audit_events WHERE event_type='operation.target.terminal' AND subject_id=$2 AND data->>'operationId'=$1::text),
			(SELECT data->>'targetState' FROM audit_events WHERE event_type='operation.target.terminal' AND subject_id=$2 AND data->>'operationId'=$1::text),
			(SELECT data->>'terminalDisposition' FROM audit_events WHERE event_type='operation.target.terminal' AND subject_id=$2 AND data->>'operationId'=$1::text),
			(SELECT count(*) FROM outbox_events AS outbox JOIN audit_events AS audit_record ON audit_record.id=(outbox.payload->>'auditEventId')::uuid WHERE audit_record.event_type IN ('operation.target.dead-lettered','operation.target.terminal') AND audit_record.subject_id=$2 AND audit_record.data->>'operationId'=$1::text),
			(SELECT count(*) FROM operation_acknowledgements WHERE operation_id=$1 AND endpoint_id=$2),
			(SELECT count(*) FROM operation_starts WHERE operation_id=$1 AND endpoint_id=$2),
			(SELECT count(*) FROM operation_output_chunks WHERE operation_id=$1 AND endpoint_id=$2),
			(SELECT count(*) FROM operation_output_manifests WHERE operation_id=$1 AND endpoint_id=$2),
			(SELECT count(*) FROM operation_result_receipts WHERE operation_id=$1 AND endpoint_id=$2),
			(SELECT count(*) FROM operation_failure_receipts WHERE operation_id=$1 AND endpoint_id=$2)
			FROM operation_targets AS target JOIN operation_delivery_attempts AS attempt ON attempt.id=$3
			WHERE target.operation_id=$1 AND target.endpoint_id=$2`, last.OperationID, binding.EndpointID, last.DeliveryAttemptID).Scan(
			&targetState, &targetDisposition, &noCurrentAttempt, &attemptState, &attemptDisposition,
			&deadLetters, &deadLetterAttemptID, &deadLetterFailureDigest,
			&deadLetterAudits, &deadLetterAuditAttemptID, &deadLetterAuditDisposition,
			&terminalAudits, &terminalAuditState, &terminalAuditDisposition, &terminalOutbox,
			&acknowledgements, &starts, &chunks, &manifests, &results, &failures,
		); err != nil {
			t.Fatal(err)
		}
		offerDigest, err := base64.RawURLEncoding.DecodeString(last.OfferDigest)
		if err != nil {
			t.Fatalf("decode final offer digest: %v", err)
		}
		expectedFailureDigest := sha256.Sum256(append([]byte("brewmdm.operation.dead-letter.v1\x00"), offerDigest...))
		if targetState != "failed" || targetDisposition != "attempts-exhausted" || !noCurrentAttempt ||
			attemptState != "dead-lettered" || attemptDisposition != "attempts-exhausted" ||
			deadLetters != 1 || deadLetterAudits != 1 || terminalAudits != 1 || terminalOutbox != 2 ||
			deadLetterAttemptID != last.DeliveryAttemptID || !bytes.Equal(deadLetterFailureDigest, expectedFailureDigest[:]) ||
			deadLetterAuditAttemptID != last.DeliveryAttemptID || deadLetterAuditDisposition != "attempts-exhausted" ||
			terminalAuditState != "failed" || terminalAuditDisposition != "attempts-exhausted" ||
			acknowledgements != 0 || starts != 0 || chunks != 0 || manifests != 0 || results != 0 || failures != 0 {
			t.Fatalf("final contention target=%s/%s current=%t attempt=%s/%s deadletters=%d/%s/%x audits=%d/%s/%s/%d/%s/%s outbox=%d ingress=%d/%d/%d/%d/%d/%d",
				targetState, targetDisposition, noCurrentAttempt, attemptState, attemptDisposition,
				deadLetters, deadLetterAttemptID, deadLetterFailureDigest,
				deadLetterAudits, deadLetterAuditAttemptID, deadLetterAuditDisposition, terminalAudits, terminalAuditState, terminalAuditDisposition, terminalOutbox,
				acknowledgements, starts, chunks, manifests, results, failures)
		}

		if err := service.ReclaimLease(ctx, binding.EndpointID, last.OperationID, last.DeliveryAttemptID); err != nil {
			t.Fatalf("post-race ReclaimLease() error = %v", err)
		}
		if _, err := service.NextOffer(ctx, binding); !errors.Is(err, ErrNotFound) {
			t.Fatalf("post-race NextOffer() error = %v, want unavailable", err)
		}
		var finalDeadLetters, finalAudits, finalOutbox int
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT
			(SELECT count(*) FROM operation_dead_letters WHERE operation_id=$1 AND endpoint_id=$2),
			(SELECT count(*) FROM audit_events WHERE event_type IN ('operation.target.dead-lettered','operation.target.terminal') AND subject_id=$2 AND data->>'operationId'=$1::text),
			(SELECT count(*) FROM outbox_events AS outbox JOIN audit_events AS audit_record ON audit_record.id=(outbox.payload->>'auditEventId')::uuid WHERE audit_record.event_type IN ('operation.target.dead-lettered','operation.target.terminal') AND audit_record.subject_id=$2 AND audit_record.data->>'operationId'=$1::text)`, last.OperationID, binding.EndpointID).Scan(&finalDeadLetters, &finalAudits, &finalOutbox); err != nil {
			t.Fatal(err)
		}
		if finalDeadLetters != deadLetters || finalAudits != deadLetterAudits+terminalAudits || finalOutbox != terminalOutbox {
			t.Fatalf("post-race replay changed evidence deadletters=%d audits=%d outbox=%d", finalDeadLetters, finalAudits, finalOutbox)
		}
	})

	t.Run("new store replays running delivery without duplicate evidence", func(t *testing.T) {
		harness := startOperationSchema(t)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_, binding, offer, startReceipt := prepareRunningOperation(ctx, t, harness, "running-restart")

		var acknowledgementRequestJSON, acknowledgementReceiptJSON, startRequestJSON []byte
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT acknowledgement.request_json,acknowledgement.receipt_json,start_record.request_json
			FROM operation_acknowledgements AS acknowledgement
			JOIN operation_starts AS start_record ON start_record.delivery_attempt_id=acknowledgement.delivery_attempt_id
			WHERE acknowledgement.operation_id=$1 AND acknowledgement.endpoint_id=$2`, offer.OperationID, binding.EndpointID).Scan(
			&acknowledgementRequestJSON, &acknowledgementReceiptJSON, &startRequestJSON,
		); err != nil {
			t.Fatalf("read stored delivery requests: %v", err)
		}
		acknowledgementRequest, err := protocol.DecodeOperationAcknowledgementRequestV1(acknowledgementRequestJSON)
		if err != nil {
			t.Fatalf("decode stored acknowledgement request: %v", err)
		}
		acknowledgementReceipt, err := protocol.DecodeOperationAcknowledgementReceiptV1(acknowledgementReceiptJSON)
		if err != nil {
			t.Fatalf("decode stored acknowledgement receipt: %v", err)
		}
		startRequest, err := protocol.DecodeOperationStartRequestV1(startRequestJSON)
		if err != nil {
			t.Fatalf("decode stored start request: %v", err)
		}

		restarted := NewStore(harness.ApplicationPool())
		if replay, err := restarted.Acknowledge(ctx, binding, acknowledgementRequest); err != nil || replay != acknowledgementReceipt {
			t.Fatalf("Acknowledge() after store restart = (%#v, %v)", replay, err)
		}
		if replay, err := restarted.Start(ctx, binding, startRequest); err != nil || replay != startReceipt {
			t.Fatalf("Start() after store restart = (%#v, %v)", replay, err)
		}
		if _, err := restarted.NextOffer(ctx, binding); !errors.Is(err, ErrNotFound) {
			t.Fatalf("NextOffer() for recovered running target error = %v, want not found", err)
		}

		expectedOfferJSON, err := json.Marshal(offer)
		if err != nil {
			t.Fatal(err)
		}
		expectedOfferDigest, err := decodeDigest(offer.OfferDigest)
		if err != nil {
			t.Fatal(err)
		}
		expectedKeyFingerprint, err := decodeDigest(offer.TargetBinding.DeviceKeyFingerprint)
		if err != nil {
			t.Fatal(err)
		}
		expectedPolicyDigest, err := decodeDigest(offer.PolicyIdentity.AuthenticatedEnvelopeDigest)
		if err != nil {
			t.Fatal(err)
		}

		var targetState, attemptState, currentAttemptID, keyID string
		var keyFingerprint, policyDigest, storedOfferDigest, storedOfferJSON []byte
		var authorityVersion, policyRevision, attemptNumber int64
		var attempts, acknowledgements, starts, chunks, manifests, results, failures, terminalAudits int
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT target.state,attempt.state,target.current_delivery_attempt_id::text,target.active_key_id::text,
			target.active_key_fingerprint,target.authority_version,target.policy_effective_revision,target.policy_envelope_digest,
			attempt.attempt_number,attempt.offer_digest,attempt.offer_json,
			(SELECT count(*) FROM operation_delivery_attempts WHERE operation_id=$1 AND endpoint_id=$2),
			(SELECT count(*) FROM operation_acknowledgements WHERE operation_id=$1 AND endpoint_id=$2),
			(SELECT count(*) FROM operation_starts WHERE operation_id=$1 AND endpoint_id=$2),
			(SELECT count(*) FROM operation_output_chunks WHERE operation_id=$1 AND endpoint_id=$2),
			(SELECT count(*) FROM operation_output_manifests WHERE operation_id=$1 AND endpoint_id=$2),
			(SELECT count(*) FROM operation_result_receipts WHERE operation_id=$1 AND endpoint_id=$2),
			(SELECT count(*) FROM operation_failure_receipts WHERE operation_id=$1 AND endpoint_id=$2),
			(SELECT count(*) FROM audit_events WHERE event_type='operation.target.terminal' AND subject_id=$2 AND data->>'operationId'=$1::text)
			FROM operation_targets AS target
			JOIN operation_delivery_attempts AS attempt ON attempt.id=target.current_delivery_attempt_id
			WHERE target.operation_id=$1 AND target.endpoint_id=$2`, offer.OperationID, binding.EndpointID).Scan(
			&targetState, &attemptState, &currentAttemptID, &keyID, &keyFingerprint, &authorityVersion, &policyRevision, &policyDigest,
			&attemptNumber, &storedOfferDigest, &storedOfferJSON,
			&attempts, &acknowledgements, &starts, &chunks, &manifests, &results, &failures, &terminalAudits,
		); err != nil {
			t.Fatal(err)
		}
		if targetState != "running" || attemptState != "running" || currentAttemptID != offer.DeliveryAttemptID || keyID != offer.TargetBinding.DeviceKeyID ||
			!bytes.Equal(keyFingerprint, expectedKeyFingerprint) || authorityVersion < 0 || uint64(authorityVersion) != offer.TargetBinding.AuthorityVersion ||
			policyRevision < 0 || uint64(policyRevision) != offer.PolicyIdentity.EffectiveRevision || !bytes.Equal(policyDigest, expectedPolicyDigest) ||
			attemptNumber != 1 || !bytes.Equal(storedOfferDigest, expectedOfferDigest) || !bytes.Equal(storedOfferJSON, expectedOfferJSON) ||
			attempts != 1 || acknowledgements != 1 || starts != 1 || chunks != 0 || manifests != 0 || results != 0 || failures != 0 || terminalAudits != 0 {
			t.Fatalf("running restart state=%s/%s current=%s authority=%s/%t/%d policy=%t/%d attempt=%d/%t/%t evidence=%d/%d/%d/%d/%d/%d/%d/%d",
				targetState, attemptState, currentAttemptID, keyID, bytes.Equal(keyFingerprint, expectedKeyFingerprint), authorityVersion,
				bytes.Equal(policyDigest, expectedPolicyDigest), policyRevision, attemptNumber,
				bytes.Equal(storedOfferDigest, expectedOfferDigest), bytes.Equal(storedOfferJSON, expectedOfferJSON),
				attempts, acknowledgements, starts, chunks, manifests, results, failures, terminalAudits)
		}
		if acquired := harness.ApplicationPool().Stat().AcquiredConns(); acquired != 0 {
			t.Fatalf("application connections still acquired after store restart replay = %d", acquired)
		}
	})

	t.Run("acknowledged offer is replayed and an expired lease blocks first start", func(t *testing.T) {
		harness := startOperationSchema(t)
		ctx := context.Background()
		service, binding, offer, journal := prepareAcknowledgedOperation(ctx, t, harness, "ack-offer-replay")
		if replay, err := service.NextOffer(ctx, binding); err != nil || replay != offer {
			t.Fatalf("acknowledged NextOffer replay = (%#v, %v)", replay, err)
		}
		if _, err := harness.AdminPool().Exec(ctx, `UPDATE operation_delivery_attempts SET offered_at=clock_timestamp()-interval '3 minutes',lease_expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, offer.DeliveryAttemptID); err != nil {
			t.Fatal(err)
		}
		if _, err := service.Start(ctx, binding, operationStart(offer, journal, offer.PolicyIdentity, "expired-start")); !errors.Is(err, ErrConflict) {
			t.Fatalf("expired first Start error = %v", err)
		}
		if _, err := service.NextOffer(ctx, binding); !errors.Is(err, ErrNotFound) {
			t.Fatalf("expired acknowledged NextOffer reclaim = %v", err)
		}
	})

	t.Run("start binds acknowledgement journal digest", func(t *testing.T) {
		harness := startOperationSchema(t)
		ctx := context.Background()
		service, binding, offer, _ := prepareAcknowledgedOperation(ctx, t, harness, "journal-bind")
		if _, err := service.Start(ctx, binding, operationStart(offer, encodedDigest("swapped-journal"), offer.PolicyIdentity, "journal-bind")); !errors.Is(err, ErrConflict) {
			t.Fatalf("swapped journal Start error = %v", err)
		}
	})

	t.Run("expired start racing reclaim never enters running", func(t *testing.T) {
		harness := startOperationSchema(t)
		ctx := context.Background()
		service, binding, offer, journal := prepareAcknowledgedOperation(ctx, t, harness, "start-reclaim-race")
		if _, err := harness.AdminPool().Exec(ctx, `UPDATE operation_delivery_attempts SET offered_at=clock_timestamp()-interval '3 minutes',lease_expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, offer.DeliveryAttemptID); err != nil {
			t.Fatal(err)
		}
		start := make(chan struct{})
		errs := make(chan error, 2)
		go func() {
			<-start
			_, err := service.Start(ctx, binding, operationStart(offer, journal, offer.PolicyIdentity, "race-pre"))
			errs <- err
		}()
		go func() { <-start; _, err := service.NextOffer(ctx, binding); errs <- err }()
		close(start)
		for range 2 {
			if err := <-errs; !errors.Is(err, ErrConflict) && !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrUnauthorized) {
				t.Fatalf("race error = %v", err)
			}
		}
		var state string
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT state FROM operation_targets WHERE operation_id=$1 AND endpoint_id=$2`, offer.OperationID, binding.EndpointID).Scan(&state); err != nil || state != "queued" {
			t.Fatalf("post-race state = %q, %v", state, err)
		}
	})

	t.Run("result rejects containment report staged before start", func(t *testing.T) {
		harness := startOperationSchema(t)
		ctx := context.Background()
		service, binding, offer, journal := prepareAcknowledgedOperation(ctx, t, harness, "pre-staged-report")
		pre := encodedDigest("pre-staged-pre")
		reportDigest := seedContainmentReport(ctx, t, harness, binding.EndpointID, offer, offer.PolicyIdentity, pre, nil, protocol.HomebrewContainmentOutcomeV1ExecutedContained)
		if _, err := harness.AdminPool().Exec(ctx, `UPDATE homebrew_containment_reports SET accepted_at=clock_timestamp()-interval '1 hour' WHERE device_id=$1 AND execution_id=$2`, binding.EndpointID, offer.OperationID); err != nil {
			t.Fatal(err)
		}
		if _, err := service.Start(ctx, binding, operationStart(offer, journal, offer.PolicyIdentity, "pre-staged-pre")); err != nil {
			t.Fatal(err)
		}
		manifest := protocol.OperationOutputManifestV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationOutputManifestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, Disposition: "not-captured", ChunkDigests: []string{}, AggregateDigest: encodedBytesDigest(nil)}
		result := protocol.OperationResultV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationResultV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest, JournalDigest: journal, ContainmentReportDigest: reportDigest, OutputManifest: manifest, CompletedAt: testUnixNow()}
		if _, err := service.AcceptResult(ctx, binding, result); !errors.Is(err, ErrConflict) {
			t.Fatalf("pre-staged report result error = %v", err)
		}
	})

	t.Run("expired device session does not revoke target authority", func(t *testing.T) {
		harness := startOperationSchema(t)
		ctx := context.Background()
		service, binding, created := prepareQueuedOperation(ctx, t, harness, "expired-session")
		if _, err := harness.AdminPool().Exec(ctx, `UPDATE device_sessions SET idle_expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, binding.SessionID); err != nil {
			t.Fatal(err)
		}
		if _, err := service.NextOffer(ctx, binding); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("NextOffer() error = %v, want unauthorized", err)
		}
		var state string
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT state FROM operation_targets WHERE operation_id=$1 AND endpoint_id=$2`, created.Request.OperationID, binding.EndpointID).Scan(&state); err != nil || state != "queued" {
			t.Fatalf("target state = %q, error = %v", state, err)
		}
	})

	t.Run("owner cancellation is exact and atomic", func(t *testing.T) {
		harness := startOperationSchema(t)
		ctx := context.Background()
		ownerID, sessionID := seedOperationOwner(ctx, t, harness)
		endpoint := seedOperationEndpoint(ctx, t, harness, ownerID)
		seedOperationEffectivePolicy(ctx, t, harness, endpoint.endpointID, 1)
		service := NewStore(harness.ApplicationPool())
		created, err := service.Create(ctx, operationCreateInput(ownerID, sessionID, []string{endpoint.endpointID}, "cancel"))
		if err != nil {
			t.Fatal(err)
		}
		input := CancelInput{OwnerUserID: ownerID, SessionID: sessionID, OperationID: created.Request.OperationID, IdempotencyDigest: digestBytes("cancel-idempotency"), RequestFingerprint: digestBytes("cancel-request")}
		cancelled, err := service.Cancel(ctx, input)
		if err != nil || cancelled.Replayed {
			t.Fatalf("Cancel() = (%#v, %v)", cancelled, err)
		}
		replayed, err := service.Cancel(ctx, input)
		if err != nil || !replayed.Replayed || !replayed.CancelledAt.Equal(cancelled.CancelledAt) {
			t.Fatalf("Cancel() replay = (%#v, %v)", replayed, err)
		}
		changed := input
		changed.RequestFingerprint = digestBytes("changed-cancel-request")
		if _, err := service.Cancel(ctx, changed); !errors.Is(err, ErrConflict) {
			t.Fatalf("changed cancellation replay error = %v", err)
		}
	})

	t.Run("cancellation serializes with acknowledgement and start", func(t *testing.T) {
		for _, ingress := range []string{"acknowledgement", "start"} {
			t.Run(ingress, func(t *testing.T) {
				harness := startOperationSchema(t)
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()

				var service *Store
				var binding DeviceBinding
				var offer protocol.OperationOfferV1
				var journal string
				switch ingress {
				case "acknowledgement":
					var err error
					service, binding, _ = prepareQueuedOperation(ctx, t, harness, "cancel-acknowledgement-race")
					offer, err = service.NextOffer(ctx, binding)
					if err != nil {
						t.Fatalf("NextOffer() error = %v", err)
					}
					journal = encodedDigest("cancel-acknowledgement-race-journal")
				case "start":
					service, binding, offer, journal = prepareAcknowledgedOperation(ctx, t, harness, "cancel-start-race")
				default:
					t.Fatalf("unknown ingress %q", ingress)
				}

				var ownerID, ownerSessionID string
				if err := harness.ApplicationPool().QueryRow(ctx, `SELECT operation.creator_user_id::text,session.id::text
					FROM operations AS operation JOIN sessions AS session ON session.user_id=operation.creator_user_id
					WHERE operation.id=$1 AND session.scope='general' AND session.revoked_at IS NULL`, offer.OperationID).Scan(&ownerID, &ownerSessionID); err != nil {
					t.Fatalf("read operation Owner: %v", err)
				}
				cancelInput := CancelInput{
					OwnerUserID: ownerID, SessionID: ownerSessionID, OperationID: offer.OperationID,
					IdempotencyDigest:  digestBytes("cancel-" + ingress + "-race-idempotency"),
					RequestFingerprint: digestBytes("cancel-" + ingress + "-race-request"),
				}

				lockTx, err := harness.ApplicationPool().Begin(ctx)
				if err != nil {
					t.Fatalf("begin endpoint lock: %v", err)
				}
				defer func() { _ = lockTx.Rollback(context.Background()) }()
				if _, err := lockTx.Exec(ctx, `SELECT id FROM managed_endpoints WHERE id=$1 FOR UPDATE`, binding.EndpointID); err != nil {
					t.Fatalf("hold endpoint lock: %v", err)
				}

				type raceOutcome struct {
					kind string
					err  error
				}
				start := make(chan struct{})
				outcomes := make(chan raceOutcome, 2)
				var wait sync.WaitGroup
				wait.Add(2)
				go func() {
					defer wait.Done()
					<-start
					_, err := service.Cancel(ctx, cancelInput)
					outcomes <- raceOutcome{kind: "cancel", err: err}
				}()
				go func() {
					defer wait.Done()
					<-start
					var err error
					switch ingress {
					case "acknowledgement":
						_, err = service.Acknowledge(ctx, binding, protocol.OperationAcknowledgementRequestV1{
							OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationAcknowledgementRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
							OperationID:     offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest,
							JournalDigest: journal, AcknowledgedAt: testUnixNow(),
						})
					case "start":
						_, err = service.Start(ctx, binding, operationStart(offer, journal, offer.PolicyIdentity, "cancel-start-race-pre-state"))
					}
					outcomes <- raceOutcome{kind: ingress, err: err}
				}()
				close(start)

				waitForEndpointLockWaiters(ctx, t, harness.AdminPool(), "%managed_endpoints%", 2, func() string {
					select {
					case early := <-outcomes:
						return fmt.Sprintf("%s returned %v", early.kind, early.err)
					default:
						return ""
					}
				})
				if err := lockTx.Rollback(ctx); err != nil {
					t.Fatalf("release endpoint lock: %v", err)
				}
				wait.Wait()
				close(outcomes)

				var cancelErr, ingressErr error
				for outcome := range outcomes {
					switch outcome.kind {
					case "cancel":
						cancelErr = outcome.err
					case ingress:
						ingressErr = outcome.err
					default:
						t.Fatalf("unknown race outcome %q", outcome.kind)
					}
				}
				if ctx.Err() != nil {
					t.Fatalf("cancellation/%s race context = %v", ingress, ctx.Err())
				}
				if acquired := harness.ApplicationPool().Stat().AcquiredConns(); acquired != 0 {
					t.Fatalf("application connections still acquired after race = %d", acquired)
				}

				var targetState, attemptState string
				var acknowledgements, starts, cancelReceipts, targetCancelAudits, operationCancelAudits int
				if err := harness.ApplicationPool().QueryRow(ctx, `SELECT target.state,attempt.state,
					(SELECT count(*) FROM operation_acknowledgements WHERE operation_id=$1 AND endpoint_id=$2),
					(SELECT count(*) FROM operation_starts WHERE operation_id=$1 AND endpoint_id=$2),
					(SELECT count(*) FROM operation_cancel_receipts WHERE operation_id=$1),
					(SELECT count(*) FROM audit_events WHERE event_type='operation.target.terminal' AND subject_id=$2 AND data->>'operationId'=$1::text AND data->>'terminalDisposition'='cancelled'),
					(SELECT count(*) FROM audit_events WHERE event_type='operation.cancelled' AND subject_id=$1)
					FROM operation_targets AS target JOIN operation_delivery_attempts AS attempt ON attempt.id=target.current_delivery_attempt_id
					WHERE target.operation_id=$1 AND target.endpoint_id=$2`, offer.OperationID, binding.EndpointID).Scan(
					&targetState, &attemptState, &acknowledgements, &starts, &cancelReceipts, &targetCancelAudits, &operationCancelAudits,
				); err != nil {
					t.Fatal(err)
				}

				switch ingress {
				case "acknowledgement":
					if cancelErr != nil || (ingressErr != nil && !errors.Is(ingressErr, ErrConflict)) {
						t.Fatalf("race errors cancel=%v acknowledgement=%v", cancelErr, ingressErr)
					}
					wantAcknowledgements := 1
					if errors.Is(ingressErr, ErrConflict) {
						wantAcknowledgements = 0
					}
					if targetState != "cancelled" || attemptState != "cancelled" || acknowledgements != wantAcknowledgements || starts != 0 ||
						cancelReceipts != 1 || targetCancelAudits != 1 || operationCancelAudits != 1 {
						t.Fatalf("acknowledgement race state=%s/%s evidence ack=%d starts=%d cancellation=%d/%d/%d errors=%v/%v",
							targetState, attemptState, acknowledgements, starts, cancelReceipts, targetCancelAudits, operationCancelAudits, ingressErr, cancelErr)
					}
				case "start":
					startWon := ingressErr == nil && errors.Is(cancelErr, ErrConflict)
					cancelWon := errors.Is(ingressErr, ErrConflict) && cancelErr == nil
					if !startWon && !cancelWon {
						t.Fatalf("non-serial start race errors start=%v cancel=%v", ingressErr, cancelErr)
					}
					if startWon && (targetState != "running" || attemptState != "running" || acknowledgements != 1 || starts != 1 || cancelReceipts != 0 || targetCancelAudits != 0 || operationCancelAudits != 0) {
						t.Fatalf("start winner state=%s/%s evidence ack=%d starts=%d cancellation=%d/%d/%d",
							targetState, attemptState, acknowledgements, starts, cancelReceipts, targetCancelAudits, operationCancelAudits)
					}
					if cancelWon && (targetState != "cancelled" || attemptState != "cancelled" || acknowledgements != 1 || starts != 0 || cancelReceipts != 1 || targetCancelAudits != 1 || operationCancelAudits != 1) {
						t.Fatalf("cancellation winner state=%s/%s evidence ack=%d starts=%d cancellation=%d/%d/%d",
							targetState, attemptState, acknowledgements, starts, cancelReceipts, targetCancelAudits, operationCancelAudits)
					}
				}

				if _, err := service.Read(ctx, ReadInput{OwnerUserID: ownerID, SessionID: ownerSessionID, OperationID: offer.OperationID, PageItems: operationReadTestPageItems}); err != nil {
					t.Fatalf("Read() after cancellation/%s race error = %v", ingress, err)
				}
			})
		}
	})

	t.Run("expiry sweep commits target and audit", func(t *testing.T) {
		harness := startOperationSchema(t)
		ctx := context.Background()
		service, _, created := prepareQueuedOperation(ctx, t, harness, "expiry")
		if _, err := harness.AdminPool().Exec(ctx, `UPDATE operations SET created_at=clock_timestamp()-interval '2 days',expires_at=clock_timestamp()-interval '1 day' WHERE id=$1`, created.Request.OperationID); err != nil {
			t.Fatal(err)
		}
		count, err := service.ExpireDueTargets(ctx)
		if err != nil || count != 1 {
			t.Fatalf("ExpireDueTargets() = (%d, %v)", count, err)
		}
		var state, disposition string
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT state,terminal_disposition FROM operation_targets WHERE operation_id=$1`, created.Request.OperationID).Scan(&state, &disposition); err != nil || state != "expired" || disposition != "expired" {
			t.Fatalf("expired target = %q/%q, error = %v", state, disposition, err)
		}
	})

	t.Run("current attempt foreign key is target scoped", func(t *testing.T) {
		harness := startOperationSchema(t)
		ctx := context.Background()
		service, _, created := prepareQueuedOperation(ctx, t, harness, "cross-target-first")
		_ = service
		ownerID, ownerSessionID := seedOperationOwner(ctx, t, harness)
		second := seedOperationEndpoint(ctx, t, harness, ownerID)
		seedOperationEffectivePolicy(ctx, t, harness, second.endpointID, 1)
		other, err := NewStore(harness.ApplicationPool()).Create(ctx, operationCreateInput(ownerID, ownerSessionID, []string{second.endpointID}, "cross-target-second"))
		if err != nil {
			t.Fatal(err)
		}
		var attemptID string
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT current_delivery_attempt_id FROM operation_targets WHERE operation_id=$1`, created.Request.OperationID).Scan(&attemptID); err == nil {
			t.Fatal("queued target unexpectedly has an attempt")
		}
		firstEndpoint := created.Targets[0].TargetBinding.EndpointID
		firstSession := seedOperationDeviceSession(ctx, t, harness, operationEndpointFixture{endpointID: firstEndpoint, keyID: created.Targets[0].TargetBinding.DeviceKeyID})
		offer, err := NewStore(harness.ApplicationPool()).NextOffer(ctx, DeviceBinding{EndpointID: firstEndpoint, KeyID: created.Targets[0].TargetBinding.DeviceKeyID, SessionID: firstSession})
		if err != nil {
			t.Fatal(err)
		}
		_, err = harness.ApplicationPool().Exec(ctx, `UPDATE operation_targets SET current_delivery_attempt_id=$1,state='offered' WHERE operation_id=$2 AND endpoint_id=$3`, offer.DeliveryAttemptID, other.Request.OperationID, second.endpointID)
		if err == nil {
			t.Fatal("cross-target current attempt was accepted")
		}
	})

	t.Run("attempt storage failure is unavailable rather than unauthorized", func(t *testing.T) {
		harness := startOperationSchema(t)
		ctx := context.Background()
		service, binding, offer, journal := prepareAcknowledgedOperation(ctx, t, harness, "attempt-storage-failure")
		if _, err := harness.AdminPool().Exec(ctx, `REVOKE SELECT ON operation_delivery_attempts FROM brewmdm_app`); err != nil {
			t.Fatal(err)
		}
		_, err := service.Start(ctx, binding, operationStart(offer, journal, offer.PolicyIdentity, "storage-failure"))
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("attempt storage failure = %v, want unavailable", err)
		}
	})

	t.Run("owner read storage failures are unavailable rather than forbidden", func(t *testing.T) {
		harness := startOperationSchema(t)
		ctx := context.Background()
		ownerID, sessionID := seedOperationOwner(ctx, t, harness)
		endpoint := seedOperationEndpoint(ctx, t, harness, ownerID)
		seedOperationEffectivePolicy(ctx, t, harness, endpoint.endpointID, 1)
		service := NewStore(harness.ApplicationPool())
		created, err := service.Create(ctx, operationCreateInput(ownerID, sessionID, []string{endpoint.endpointID}, "read-storage-failure"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := harness.AdminPool().Exec(ctx, `REVOKE SELECT ON sessions FROM brewmdm_app`); err != nil {
			t.Fatal(err)
		}
		if _, err := service.Read(ctx, ReadInput{OwnerUserID: ownerID, SessionID: sessionID, OperationID: created.Request.OperationID, PageItems: operationReadTestPageItems}); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("Read storage failure = %v, want unavailable", err)
		}
		if _, err := service.List(ctx, ListInput{OwnerUserID: ownerID, SessionID: sessionID, PageItems: operationReadTestPageItems}); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("List storage failure = %v, want unavailable", err)
		}
	})

	t.Run("containment report storage failure is unavailable rather than conflict", func(t *testing.T) {
		harness := startOperationSchema(t)
		ctx := context.Background()
		service, binding, offer, startReceipt := prepareRunningOperation(ctx, t, harness, "report-storage-failure")
		pre := encodedDigest("pre-state-report-storage-failure")
		reportDigest := seedContainmentReport(ctx, t, harness, binding.EndpointID, offer, startReceipt.PolicyIdentity, pre, nil, protocol.HomebrewContainmentOutcomeV1ExecutedContained)
		if _, err := harness.AdminPool().Exec(ctx, `REVOKE SELECT ON homebrew_containment_reports FROM brewmdm_app`); err != nil {
			t.Fatal(err)
		}
		manifest := protocol.OperationOutputManifestV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationOutputManifestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, Disposition: "not-captured", ChunkDigests: []string{}, AggregateDigest: encodedBytesDigest(nil)}
		result := protocol.OperationResultV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationResultV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest, JournalDigest: encodedDigest("result-storage-journal"), ContainmentReportDigest: reportDigest, OutputManifest: manifest, CompletedAt: testUnixNow()}
		if _, err := service.AcceptResult(ctx, binding, result); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("containment report storage failure = %v, want unavailable", err)
		}
	})

	t.Run("mirror admission failures end the target at prelaunch", func(t *testing.T) {
		for _, reason := range []string{"mirror-admission-refused", "mirror-admission-unavailable"} {
			harness := startOperationSchema(t)
			ctx := context.Background()
			service, binding, _ := prepareQueuedOperation(ctx, t, harness, "failure-"+reason)
			offer, err := service.NextOffer(ctx, binding)
			if err != nil {
				t.Fatal(err)
			}
			offerDigest, err := decodeDigest(offer.OfferDigest)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := harness.AdminPool().Exec(ctx, `INSERT INTO operation_failure_receipts
				(operation_id,endpoint_id,delivery_attempt_id,offer_digest,failure_digest,failure_json,receipt_json,journal_digest,stage,failure_reason,failed_at,accepted_at)
				VALUES($1,$2,$3,$4,$5,$6,$7,$8,'post-start',$9,1,clock_timestamp())`,
				offer.OperationID, binding.EndpointID, offer.DeliveryAttemptID, offerDigest, digestBytes("schema-failure"), []byte(`{}`), []byte(`{}`), digestBytes("schema-journal"), reason); err == nil {
				t.Fatalf("failure schema accepted %s after start", reason)
			}
			receipt, err := service.AcceptFailure(ctx, binding, operationFailure(offer, encodedDigest("mirror-journal-"+reason), "prelaunch", reason))
			if err != nil || receipt.TargetState != "failed" || receipt.FailureReason != reason {
				t.Fatalf("AcceptFailure(%s) = (%#v, %v)", reason, receipt, err)
			}
			var stored, targetState string
			if err := harness.ApplicationPool().QueryRow(ctx, `SELECT failure.failure_reason,target.state
				FROM operation_failure_receipts AS failure
				JOIN operation_targets AS target ON target.operation_id=failure.operation_id AND target.endpoint_id=failure.endpoint_id
				WHERE failure.operation_id=$1 AND failure.endpoint_id=$2`, offer.OperationID, binding.EndpointID).Scan(&stored, &targetState); err != nil {
				t.Fatal(err)
			}
			if stored != reason || targetState != "failed" {
				t.Fatalf("stored failure = %s target %s, want %s failed", stored, targetState, reason)
			}
		}
	})

	t.Run("failure ingress is atomic, replayable, and fenced", func(t *testing.T) {
		harness := startOperationSchema(t)
		ctx := context.Background()
		service, binding, created := prepareQueuedOperation(ctx, t, harness, "failure-replay")
		offer, err := service.NextOffer(ctx, binding)
		if err != nil {
			t.Fatal(err)
		}
		offerDigest, err := decodeDigest(offer.OfferDigest)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := harness.AdminPool().Exec(ctx, `INSERT INTO operation_failure_receipts
			(operation_id,endpoint_id,delivery_attempt_id,offer_digest,failure_digest,failure_json,receipt_json,journal_digest,stage,failure_reason,failed_at,accepted_at)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,'prelaunch','report-construction-or-reservation-unavailable',1,clock_timestamp())`,
			offer.OperationID, binding.EndpointID, offer.DeliveryAttemptID, offerDigest, digestBytes("schema-failure"), []byte(`{}`), []byte(`{}`), digestBytes("schema-journal")); err == nil {
			t.Fatal("failure schema accepted a post-start-only reason for prelaunch")
		}
		input := operationFailure(offer, encodedDigest("failure-replay-journal"), "prelaunch", "policy-changed")
		wrongOffer := input
		wrongOffer.OfferDigest = encodedDigest("wrong-failure-offer")
		if _, err := service.AcceptFailure(ctx, binding, wrongOffer); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("wrong failure offer correlation = %v, want unauthorized", err)
		}
		wrongAttempt := input
		wrongAttempt.DeliveryAttemptID = uuid.NewString()
		if _, err := service.AcceptFailure(ctx, binding, wrongAttempt); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("wrong failure attempt correlation = %v, want unauthorized", err)
		}
		receipt, err := service.AcceptFailure(ctx, binding, input)
		if err != nil || receipt.TargetState != "failed" {
			t.Fatalf("AcceptFailure() = (%#v, %v)", receipt, err)
		}
		replayed, err := service.AcceptFailure(ctx, binding, input)
		if err != nil || replayed != receipt {
			t.Fatalf("AcceptFailure() replay = (%#v, %v)", replayed, err)
		}
		if _, err := service.AcceptFailure(ctx, binding, wrongOffer); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("wrong failure offer against stored replay = %v, want unauthorized", err)
		}
		var storedReceipt []byte
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT receipt_json FROM operation_failure_receipts WHERE operation_id=$1 AND endpoint_id=$2`, offer.OperationID, binding.EndpointID).Scan(&storedReceipt); err != nil {
			t.Fatal(err)
		}
		encodedReceipt, err := json.Marshal(replayed)
		if err != nil || !bytes.Equal(storedReceipt, encodedReceipt) {
			t.Fatalf("failure replay receipt bytes differ stored=%q replay=%q error=%v", storedReceipt, encodedReceipt, err)
		}
		changed := input
		changed.FailedAt++
		if _, err := service.AcceptFailure(ctx, binding, changed); !errors.Is(err, ErrConflict) {
			t.Fatalf("changed failure replay = %v", err)
		}
		var targetState, targetDisposition, attemptState, attemptDisposition string
		var failures, acknowledgements, starts, results, audits, deliveries, outbox int
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT target.state,target.terminal_disposition,attempt.state,attempt.terminal_disposition,
			(SELECT count(*) FROM operation_failure_receipts),
			(SELECT count(*) FROM operation_acknowledgements),
			(SELECT count(*) FROM operation_starts),
			(SELECT count(*) FROM operation_result_receipts),
			(SELECT count(*) FROM audit_events WHERE event_type='operation.target.terminal'),
			(SELECT count(*) FROM audit_events a JOIN outbox_events o ON (o.payload->>'auditEventId')::uuid=a.id
			 WHERE a.event_type='access.delivery.decision' AND a.subject_id=target.operation_id
			 AND a.data->>'target'=target.endpoint_id::text AND a.data->>'reason'='allowed'),
			(SELECT count(*) FROM outbox_events)
			FROM operation_targets target JOIN operation_delivery_attempts attempt ON attempt.id=target.current_delivery_attempt_id
			WHERE target.operation_id=$1 AND target.endpoint_id=$2`, created.Request.OperationID, binding.EndpointID).Scan(
			&targetState, &targetDisposition, &attemptState, &attemptDisposition, &failures, &acknowledgements, &starts, &results, &audits, &deliveries, &outbox); err != nil {
			t.Fatal(err)
		}
		if targetState != "failed" || targetDisposition != "policy-changed" || attemptState != "completed" || attemptDisposition != "policy-changed" || failures != 1 || acknowledgements != 0 || starts != 0 || results != 0 || audits != 1 || deliveries != 1 || outbox != 3 {
			t.Fatalf("failure effects target=%s/%s attempt=%s/%s evidence=%d/%d/%d/%d terminal/delivery/outbox=%d/%d/%d", targetState, targetDisposition, attemptState, attemptDisposition, failures, acknowledgements, starts, results, audits, deliveries, outbox)
		}
		wrong := binding
		wrong.KeyID = uuid.NewString()
		if _, err := service.AcceptFailure(ctx, wrong, input); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("wrong authority failure = %v", err)
		}
	})

	t.Run("late lease-lost failure preserves the attempt and rejects a newer offer", func(t *testing.T) {
		harness := startOperationSchema(t)
		ctx := context.Background()
		service, binding, _ := prepareQueuedOperation(ctx, t, harness, "failure-late-lease")
		offer, err := service.NextOffer(ctx, binding)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := harness.AdminPool().Exec(ctx, `UPDATE operation_delivery_attempts SET offered_at=clock_timestamp()-interval '3 minutes',lease_expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, offer.DeliveryAttemptID); err != nil {
			t.Fatal(err)
		}
		if err := service.ReclaimLease(ctx, binding.EndpointID, offer.OperationID, offer.DeliveryAttemptID); err != nil {
			t.Fatal(err)
		}
		input := operationFailure(offer, encodedDigest("late-lease-journal"), "prelaunch", "authoritative-state-unavailable")
		if _, err := service.AcceptFailure(ctx, binding, input); err != nil {
			t.Fatalf("late lease-lost failure = %v", err)
		}
		var targetState, attemptState string
		var current *string
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT target.state,attempt.state,target.current_delivery_attempt_id::text
			FROM operation_targets target JOIN operation_delivery_attempts attempt ON attempt.id=$3
			WHERE target.operation_id=$1 AND target.endpoint_id=$2`, offer.OperationID, binding.EndpointID, offer.DeliveryAttemptID).Scan(&targetState, &attemptState, &current); err != nil {
			t.Fatal(err)
		}
		if targetState != "failed" || attemptState != "lease-lost" || current != nil {
			t.Fatalf("late lease state target=%q attempt=%q current=%v", targetState, attemptState, current)
		}

		harness = startOperationSchema(t)
		service, binding, _ = prepareQueuedOperation(ctx, t, harness, "failure-newer-offer")
		offer, err = service.NextOffer(ctx, binding)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := harness.AdminPool().Exec(ctx, `UPDATE operation_delivery_attempts SET offered_at=clock_timestamp()-interval '3 minutes',lease_expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, offer.DeliveryAttemptID); err != nil {
			t.Fatal(err)
		}
		if err := service.ReclaimLease(ctx, binding.EndpointID, offer.OperationID, offer.DeliveryAttemptID); err != nil {
			t.Fatal(err)
		}
		if _, err := harness.AdminPool().Exec(ctx, `UPDATE operation_targets SET next_eligible_at=clock_timestamp()-interval '1 second' WHERE operation_id=$1 AND endpoint_id=$2`, offer.OperationID, binding.EndpointID); err != nil {
			t.Fatal(err)
		}
		newer, err := service.NextOffer(ctx, binding)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := service.AcceptFailure(ctx, binding, operationFailure(offer, encodedDigest("newer-offer-journal"), "prelaunch", "policy-changed")); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("late failure after newer offer = %v", err)
		}
		ack := protocol.OperationAcknowledgementRequestV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationAcknowledgementRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: newer.OperationID, DeliveryAttemptID: newer.DeliveryAttemptID, OfferDigest: newer.OfferDigest, JournalDigest: encodedDigest("newer-lease-lost-journal"), AcknowledgedAt: testUnixNow()}
		if _, err := service.Acknowledge(ctx, binding, ack); err != nil {
			t.Fatal(err)
		}
		if _, err := harness.AdminPool().Exec(ctx, `UPDATE operation_delivery_attempts SET offered_at=clock_timestamp()-interval '3 minutes',lease_expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, newer.DeliveryAttemptID); err != nil {
			t.Fatal(err)
		}
		if err := service.ReclaimLease(ctx, binding.EndpointID, newer.OperationID, newer.DeliveryAttemptID); err != nil {
			t.Fatal(err)
		}
		if _, err := service.AcceptFailure(ctx, binding, operationFailure(offer, encodedDigest("newer-offer-journal"), "prelaunch", "policy-changed")); !errors.Is(err, ErrConflict) {
			t.Fatalf("late failure after progressed lease-lost successor = %v", err)
		}
	})

	t.Run("failure ingress serializes concurrent first delivery and accepts post-start only", func(t *testing.T) {
		harness := startOperationSchema(t)
		ctx := context.Background()
		service, binding, _ := prepareQueuedOperation(ctx, t, harness, "failure-concurrent")
		offer, err := service.NextOffer(ctx, binding)
		if err != nil {
			t.Fatal(err)
		}
		input := operationFailure(offer, encodedDigest("failure-concurrent-journal"), "prelaunch", "target-authority-changed")
		type outcome struct {
			receipt protocol.OperationFailureReceiptV1
			err     error
		}
		gate := make(chan struct{})
		outcomes := make(chan outcome, 2)
		for range 2 {
			go func() {
				<-gate
				receipt, err := service.AcceptFailure(ctx, binding, input)
				outcomes <- outcome{receipt, err}
			}()
		}
		close(gate)
		first, second := <-outcomes, <-outcomes
		if first.err != nil || second.err != nil || first.receipt != second.receipt {
			t.Fatalf("concurrent failures = (%#v, %v) (%#v, %v)", first.receipt, first.err, second.receipt, second.err)
		}
		var count int
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM operation_failure_receipts WHERE operation_id=$1 AND endpoint_id=$2`, offer.OperationID, binding.EndpointID).Scan(&count); err != nil || count != 1 {
			t.Fatalf("concurrent stored failure count=%d error=%v", count, err)
		}

		harness = startOperationSchema(t)
		service, binding, offer, _ = prepareRunningOperation(ctx, t, harness, "failure-post-start")
		journal := encodedDigest("received-journal-failure-post-start")
		if _, err := service.AcceptFailure(ctx, binding, operationFailure(offer, journal, "prelaunch", "policy-changed")); !errors.Is(err, ErrConflict) {
			t.Fatalf("prelaunch failure after start = %v", err)
		}
		if receipt, err := service.AcceptFailure(ctx, binding, operationFailure(offer, journal, "post-start", "report-construction-or-reservation-unavailable")); err != nil || receipt.TargetState != "failed" {
			t.Fatalf("post-start failure = (%#v, %v)", receipt, err)
		}
	})

	t.Run("result accepts only a stored prelaunch no-launch report", func(t *testing.T) {
		harness := startOperationSchema(t)
		ctx := context.Background()
		service, binding, _ := prepareQueuedOperation(ctx, t, harness, "prelaunch-result")
		offer, err := service.NextOffer(ctx, binding)
		if err != nil {
			t.Fatal(err)
		}
		reportDigest := seedContainmentReport(ctx, t, harness, binding.EndpointID, offer, offer.PolicyIdentity, encodedDigest("prelaunch-result-pre"), nil, protocol.HomebrewContainmentOutcomeV1TargetDenied)
		manifest := protocol.OperationOutputManifestV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationOutputManifestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, Disposition: "not-captured", ChunkDigests: []string{}, AggregateDigest: encodedBytesDigest(nil)}
		result := protocol.OperationResultV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationResultV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest, JournalDigest: encodedDigest("prelaunch-result-journal"), ContainmentReportDigest: reportDigest, OutputManifest: manifest, CompletedAt: testUnixNow()}
		receipt, err := service.AcceptResult(ctx, binding, result)
		if err != nil || receipt.TargetState != "failed" {
			t.Fatalf("prelaunch AcceptResult() = (%#v, %v)", receipt, err)
		}

		ownerID, sessionID := seedOperationOwner(ctx, t, harness)
		checkCause := func(unchanged bool) {
			t.Helper()
			view, readErr := service.Read(ctx, ReadInput{OwnerUserID: ownerID, SessionID: sessionID, OperationID: offer.OperationID, PageItems: 1})
			if readErr != nil {
				t.Fatal(readErr)
			}
			data, marshalErr := json.Marshal(view)
			if marshalErr != nil {
				t.Fatal(marshalErr)
			}
			var result struct {
				FailureGroups []struct {
					Outcome         string
					Count           int
					PolicyUnchanged bool
				}
			}
			if err := json.Unmarshal(data, &result); err != nil || len(result.FailureGroups) != 1 || result.FailureGroups[0].Outcome != "target-denied" || result.FailureGroups[0].Count != 1 || result.FailureGroups[0].PolicyUnchanged != unchanged {
				t.Fatalf("unexpected failure groups: %+v", result.FailureGroups)
			}
		}
		checkCause(true)
		seedOperationEffectivePolicy(ctx, t, harness, binding.EndpointID, 2)
		checkCause(false)

		harness = startOperationSchema(t)
		service, binding, offer, journal := prepareAcknowledgedOperation(ctx, t, harness, "prelaunch-result-acknowledged")
		reportDigest = seedContainmentReport(ctx, t, harness, binding.EndpointID, offer, offer.PolicyIdentity, encodedDigest("prelaunch-result-acknowledged-pre"), nil, protocol.HomebrewContainmentOutcomeV1TargetDenied)
		result.OperationID, result.DeliveryAttemptID, result.OfferDigest, result.JournalDigest, result.ContainmentReportDigest = offer.OperationID, offer.DeliveryAttemptID, offer.OfferDigest, journal, reportDigest
		if receipt, err := service.AcceptResult(ctx, binding, result); err != nil || receipt.TargetState != "failed" {
			t.Fatalf("acknowledged prelaunch AcceptResult() = (%#v, %v)", receipt, err)
		}

		harness = startOperationSchema(t)
		service, binding, _ = prepareQueuedOperation(ctx, t, harness, "prelaunch-result-executed")
		offer, err = service.NextOffer(ctx, binding)
		if err != nil {
			t.Fatal(err)
		}
		reportDigest = seedContainmentReport(ctx, t, harness, binding.EndpointID, offer, offer.PolicyIdentity, encodedDigest("prelaunch-executed-pre"), nil, protocol.HomebrewContainmentOutcomeV1ExecutedContained)
		result.OperationID, result.DeliveryAttemptID, result.OfferDigest, result.ContainmentReportDigest = offer.OperationID, offer.DeliveryAttemptID, offer.OfferDigest, reportDigest
		if _, err := service.AcceptResult(ctx, binding, result); !errors.Is(err, ErrConflict) {
			t.Fatalf("executed report before start = %v", err)
		}
	})
}

// TestActiveTargetQueriesUseActiveStateIndex proves the offer admission count
// reads the partial index over non-terminal targets instead of every retained
// target. Terminal targets stay until operations retention removes them, so
// the table is mostly terminal rows and the count must not walk them.
func TestActiveTargetQueriesUseActiveStateIndex(t *testing.T) {
	t.Parallel()
	harness := startOperationSchema(t)
	ctx := context.Background()
	for _, key := range []string{"active-index-a", "active-index-b"} {
		prepareAcknowledgedOperation(ctx, t, harness, key)
	}
	var source string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT operation_id::text FROM operation_targets LIMIT 1`).Scan(&source); err != nil {
		t.Fatalf("read seeded operation: %v", err)
	}
	// A few hundred retained terminal targets on the same endpoint, each with its own operation.
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH source AS (
			SELECT * FROM operations WHERE id = $1::uuid
		), fresh AS (
			SELECT gen_random_uuid() AS id FROM generate_series(1, 400)
		), copied AS (
			INSERT INTO operations (id, creator_kind, creator_user_id, creator_device_id, requester_local_uid,
				requester_audit_session_id, command_kind, package_kind, package_identity, target_snapshot_digest,
				target_snapshot_json, request_digest, request_json, protocol_version, created_at, expires_at)
			SELECT fresh.id, source.creator_kind, source.creator_user_id, source.creator_device_id, source.requester_local_uid,
				source.requester_audit_session_id, source.command_kind, source.package_kind, source.package_identity,
				source.target_snapshot_digest, source.target_snapshot_json, sha256(convert_to(fresh.id::text, 'UTF8')),
				source.request_json, source.protocol_version, source.created_at, source.expires_at
			FROM source CROSS JOIN fresh
			RETURNING id
		)
		INSERT INTO operation_targets (operation_id, endpoint_id, active_key_id, active_key_fingerprint, authority_version,
			policy_effective_revision, policy_envelope_digest, state, next_eligible_at, created_at, terminal_at, terminal_disposition)
		SELECT copied.id, target.endpoint_id, target.active_key_id, target.active_key_fingerprint, target.authority_version,
			target.policy_effective_revision, target.policy_envelope_digest, 'succeeded', target.next_eligible_at,
			target.created_at, clock_timestamp(), 'succeeded'
		FROM copied CROSS JOIN operation_targets AS target WHERE target.operation_id = $1::uuid`, source); err != nil {
		t.Fatalf("seed terminal targets: %v", err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `ANALYZE operation_targets`); err != nil {
		t.Fatalf("analyze operation targets: %v", err)
	}

	tx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin plan transaction: %v", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(ctx, `SET LOCAL enable_seqscan = off`); err != nil {
		t.Fatalf("disable sequential scans: %v", err)
	}
	// The statement text is the one offer admission runs in delivery.go.
	rows, err := tx.Query(ctx, `EXPLAIN SELECT count(*) FROM operation_targets
		WHERE state IN ('offered','acknowledged','running')`)
	if err != nil {
		t.Fatalf("explain admission count: %v", err)
	}
	var plan []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatalf("scan plan line: %v", err)
		}
		plan = append(plan, line)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read plan: %v", err)
	}
	rows.Close()
	joined := strings.Join(plan, "\n")
	if !strings.Contains(joined, "operation_targets_active_state_idx") {
		t.Fatalf("admission count plan does not use operation_targets_active_state_idx:\n%s", joined)
	}
}

func TestCreateScheduledReadOnlyCommandInTxUsesScheduleCreatorAndContainmentTargets(t *testing.T) {
	t.Parallel()
	harness := startOperationSchema(t)
	ctx := context.Background()
	ownerID, _ := seedOperationOwner(ctx, t, harness)
	endpoint := seedOperationEndpoint(ctx, t, harness, ownerID)
	seedOperationEffectivePolicy(ctx, t, harness, endpoint.endpointID, 1)
	service := NewStore(harness.ApplicationPool())
	tx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin scheduled command: %v", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		t.Fatalf("database time: %v", err)
	}
	created, err := service.CreateScheduledReadOnlyCommandInTx(ctx, tx, now, ownerID, CommandDoctor, nil, []string{endpoint.endpointID})
	if err != nil {
		t.Fatalf("CreateScheduledReadOnlyCommandInTx: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit scheduled command: %v", err)
	}
	var actor, subcommand, state string
	var requestRaw []byte
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT invocation.actor_user_id::text,invocation.subcommand,target.state,invocation.request_json FROM command_invocations invocation JOIN command_targets target ON target.invocation_id=invocation.id WHERE invocation.id=$1`, created.ID).Scan(&actor, &subcommand, &state, &requestRaw); err != nil {
		t.Fatalf("read scheduled command: %v", err)
	}
	request, err := protocol.DecodeCommandRequestV1(requestRaw)
	if err != nil {
		t.Fatalf("decode scheduled command request: %v", err)
	}
	if actor != ownerID || subcommand != string(CommandDoctor) || state != "queued" || request.Mutating || request.Creator.Kind != "console-user" || request.Creator.UserID == nil || *request.Creator.UserID != ownerID {
		t.Fatalf("scheduled command receipt actor=%s subcommand=%s state=%s request=%#v", actor, subcommand, state, request)
	}
}

type failingOperationAppender struct{}

func (failingOperationAppender) Append(context.Context, audit.Transaction, audit.Entry) error {
	return errors.New("audit unavailable")
}

type operationEndpointFixture struct{ endpointID, keyID string }

func prepareQueuedOperation(ctx context.Context, t *testing.T, harness *testdb.Harness, key string) (*Store, DeviceBinding, CreateResult) {
	t.Helper()
	ownerID, ownerSessionID := seedOperationOwner(ctx, t, harness)
	endpoint := seedOperationEndpoint(ctx, t, harness, ownerID)
	seedOperationEffectivePolicy(ctx, t, harness, endpoint.endpointID, 1)
	deviceSessionID := seedOperationDeviceSession(ctx, t, harness, endpoint)
	service := NewStore(harness.ApplicationPool())
	created, err := service.Create(ctx, operationCreateInput(ownerID, ownerSessionID, []string{endpoint.endpointID}, key))
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	return service, DeviceBinding{EndpointID: endpoint.endpointID, KeyID: endpoint.keyID, SessionID: deviceSessionID}, created
}

func prepareAcknowledgedOperation(ctx context.Context, t *testing.T, harness *testdb.Harness, key string) (*Store, DeviceBinding, protocol.OperationOfferV1, string) {
	t.Helper()
	service, binding, _ := prepareQueuedOperation(ctx, t, harness, key)
	offer, err := service.NextOffer(ctx, binding)
	if err != nil {
		t.Fatalf("NextOffer() error = %v", err)
	}
	journal := encodedDigest("received-journal-" + key)
	request := protocol.OperationAcknowledgementRequestV1{
		OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationAcknowledgementRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
		OperationID:     offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest,
		JournalDigest: journal, AcknowledgedAt: testUnixNow(),
	}
	receipt, err := service.Acknowledge(ctx, binding, request)
	if err != nil {
		t.Fatalf("Acknowledge() error = %v", err)
	}
	replayed, err := service.Acknowledge(ctx, binding, request)
	if err != nil || replayed != receipt {
		t.Fatalf("Acknowledge() replay = (%#v, %v)", replayed, err)
	}
	changed := request
	changed.AcknowledgedAt++
	if _, err := service.Acknowledge(ctx, binding, changed); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed acknowledgement replay error = %v", err)
	}
	return service, binding, offer, journal
}

func prepareRunningOperation(ctx context.Context, t *testing.T, harness *testdb.Harness, key string) (*Store, DeviceBinding, protocol.OperationOfferV1, protocol.OperationStartReceiptV1) {
	t.Helper()
	service, binding, offer, journal := prepareAcknowledgedOperation(ctx, t, harness, key)
	request := operationStart(offer, journal, offer.PolicyIdentity, "pre-state-"+key)
	receipt, err := service.Start(ctx, binding, request)
	if err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	replayed, err := service.Start(ctx, binding, request)
	if err != nil || replayed != receipt {
		t.Fatalf("Start() replay = (%#v, %v)", replayed, err)
	}
	changed := request
	changed.RequestedAt++
	if _, err := service.Start(ctx, binding, changed); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed start replay error = %v", err)
	}
	return service, binding, offer, receipt
}

func operationCreateInput(ownerID, sessionID string, targets []string, key string) CreateInput {
	return CreateInput{
		OwnerUserID: ownerID, SessionID: sessionID,
		IdempotencyDigest: digestBytes("idempotency-" + key), RequestFingerprint: digestBytes("request-" + key),
		Operation:         protocol.HomebrewPolicyOperationV1Install,
		Target:            protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/sl"},
		TargetEndpointIDs: targets,
	}
}

func operationStart(offer protocol.OperationOfferV1, journal string, policy protocol.PolicyIdentityV1, preStateKey string) protocol.OperationStartRequestV1 {
	return protocol.OperationStartRequestV1{
		OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationStartRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
		OperationID:     offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest,
		JournalDigest: journal, PolicyIdentity: policy, PreStateDigest: encodedDigest(preStateKey), RequestedAt: testUnixNow(),
	}
}

func operationFailure(offer protocol.OperationOfferV1, journal, stage, reason string) protocol.OperationFailureRequestV1 {
	return protocol.OperationFailureRequestV1{
		OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationFailureRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
		OperationID:     offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest,
		JournalDigest: journal, Stage: stage, FailureReason: reason, FailedAt: testUnixNow(),
	}
}

func seedOperationOwner(ctx context.Context, t *testing.T, harness *testdb.Harness) (string, string) {
	return seedOperationUser(ctx, t, harness, "owner")
}

func seedOperationUser(ctx context.Context, t *testing.T, harness *testdb.Harness, role string) (string, string) {
	t.Helper()
	var userID, sessionID string
	token, csrf := digestBytes(uuid.NewString()), digestBytes(uuid.NewString())
	err := harness.ApplicationPool().QueryRow(ctx, `WITH person AS (INSERT INTO users(state) VALUES ('active') RETURNING id),
		user_record AS (
			INSERT INTO access_assignments(user_id,role,limited) SELECT id,$1,false FROM person RETURNING user_id AS id
	) INSERT INTO sessions (user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at)
		SELECT id,'general',$2,$3,clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour'
		FROM user_record RETURNING user_id::text,id::text`, role, token, csrf).Scan(&userID, &sessionID)
	if err != nil {
		t.Fatalf("seed %s user: %v", role, err)
	}
	testdb.SignIn(ctx, t, harness.ApplicationPool(), sessionID)
	return userID, sessionID
}

func seedOperationEndpoint(ctx context.Context, t *testing.T, harness *testdb.Harness, ownerID string) operationEndpointFixture {
	t.Helper()
	endpointID, keyID := uuid.New(), uuid.New()
	publicKey := []byte(uuid.NewString())
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES($1,$2,'test','active',$3,clock_timestamp(),'macos','/opt/homebrew')`, endpointID, endpointID.String(), ownerID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at) VALUES($1,$2,1,$3,'active',clock_timestamp())`, keyID, endpointID, publicKey); err != nil {
		t.Fatal(err)
	}
	return operationEndpointFixture{endpointID: endpointID.String(), keyID: keyID.String()}
}

func seedOperationDeviceSession(ctx context.Context, t *testing.T, harness *testdb.Harness, endpoint operationEndpointFixture) string {
	t.Helper()
	sessionID, _ := seedOperationDeviceSessionToken(ctx, t, harness, endpoint)
	return sessionID
}

func seedOperationDeviceSessionToken(ctx context.Context, t *testing.T, harness *testdb.Harness, endpointFixture operationEndpointFixture) (string, endpoint.SessionTokenDigest) {
	t.Helper()
	challengeID, sessionID := uuid.New(), uuid.New()
	token := digestBytes("session" + sessionID.String())
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_authentication_challenges(id,device_id,key_id,challenge_digest,body_digest,purpose,status,issued_at,expires_at)
		VALUES($1,$2,$3,$4,$5,'device-session','consumed',clock_timestamp(),clock_timestamp()+interval '1 hour')`, challengeID, endpointFixture.endpointID, endpointFixture.keyID, digestBytes("challenge"+sessionID.String()), digestBytes("body"+sessionID.String())); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_sessions(id,device_id,key_id,authentication_challenge_id,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at)
		VALUES($1,$2,$3,$4,$5,'active',clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, sessionID, endpointFixture.endpointID, endpointFixture.keyID, challengeID, token); err != nil {
		t.Fatal(err)
	}
	return sessionID.String(), endpoint.SessionTokenDigest(token)
}

func seedLivePolicyEndpoint(ctx context.Context, t *testing.T, harness *testdb.Harness) (*policy.Service, string, string, operationEndpointFixture, string, endpoint.SessionTokenDigest) {
	t.Helper()
	ownerID, ownerSessionID := seedOperationOwner(ctx, t, harness)
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE brewmdm_instance_identity SET public_origin='https://control.example.test' WHERE singleton`); err != nil {
		t.Fatal(err)
	}
	wrappingMaterial := sha256.Sum256([]byte("live policy wrapping material"))
	provider, err := policy.NewStaticWrappingKeyProvider(1, wrappingMaterial[:])
	if err != nil {
		t.Fatal(err)
	}
	service := policy.NewService(harness.ApplicationPool(), provider, audit.NewPostgresAppender())
	activateLivePolicy(ctx, t, service, ownerID, ownerSessionID, 0, "initial", protocol.EffectivePolicyAdmissionV2Allowlist)
	endpointFixture := seedOperationEndpoint(ctx, t, harness, ownerID)
	deviceSessionID, token := seedOperationDeviceSessionToken(ctx, t, harness, endpointFixture)
	if _, err := service.Effective(ctx, token); err != nil {
		t.Fatalf("initial Effective() error = %v", err)
	}
	return service, ownerID, ownerSessionID, endpointFixture, deviceSessionID, token
}

func activateLivePolicy(ctx context.Context, t *testing.T, service *policy.Service, ownerID, sessionID string, expected uint64, key string, formulaAdmission protocol.EffectivePolicyAdmissionV2) {
	t.Helper()
	var allowed []string
	if formulaAdmission == protocol.EffectivePolicyAdmissionV2Allowlist {
		allowed = []string{"homebrew/core/sl"}
	}
	input, err := policy.NewAuthoringInput(
		protocol.EffectivePolicySectionV2{Admission: formulaAdmission, Allowed: allowed},
		protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open},
	)
	if err != nil {
		t.Fatal(err)
	}
	idempotency, fingerprint := digestBytes("policy-idempotency-"+key), digestBytes("policy-request-"+key)
	request, err := policy.NewActivationRequest(ownerID, sessionID, expected, endpoint.IdempotencyDigest(idempotency), endpoint.RequestFingerprint(fingerprint), input)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Activate(ctx, request); err != nil {
		t.Fatalf("Activate(%s) error = %v", key, err)
	}
}

func seedOperationEffectivePolicy(ctx context.Context, t *testing.T, harness *testdb.Harness, endpointID string, revision int64) []byte {
	t.Helper()
	if revision == 1 {
		publicKey := make([]byte, 65)
		publicKey[0] = 4
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO policy_signing_roots(epoch,instance_id,public_key,public_key_fingerprint,wrapping_key_version,nonce,ciphertext,tag,state,created_at)
			SELECT 1,instance_id,$1,$2,1,$3,$4,$5,'active',clock_timestamp() FROM brewmdm_instance_identity WHERE singleton
			ON CONFLICT (epoch) DO NOTHING`, publicKey, digestBytes("root"), make([]byte, 12), make([]byte, 32), make([]byte, 16)); err != nil {
			t.Fatal(err)
		}
	}
	baselineID := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO policy_baselines(id,revision,activated_by_owner_user_id,activated_at,signing_epoch,canonical_payload,canonical_payload_digest)
		SELECT $1,$2,enrollment_approving_owner_user_id,clock_timestamp(),1,$3,$4 FROM managed_endpoints WHERE id=$5
		ON CONFLICT (revision) DO NOTHING`, baselineID, revision, []byte("policy"), digestBytes("baseline-"+strconv.FormatInt(revision, 10)), endpointID); err != nil {
		t.Fatal(err)
	}
	envelope := digestBytes("policy-envelope-" + endpointID + "-" + strconv.FormatInt(revision, 10))
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO policy_effective_bundles(device_id,effective_revision,baseline_revision,signing_epoch,issued_at,canonical_payload_digest,authenticated_envelope_digest,transport,transport_digest)
		VALUES($1,$2,$2,1,clock_timestamp(),$3,$4,$5,$6)`, endpointID, revision, digestBytes("effective"+endpointID), envelope, []byte("transport"), digestBytes("transport"+endpointID)); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE policy_state SET current_baseline_revision=$1,active_signing_epoch=1 WHERE singleton`, revision); err != nil {
		t.Fatal(err)
	}
	return envelope
}

func seedOperationScopedEffectivePolicy(ctx context.Context, t *testing.T, harness *testdb.Harness, endpointID string, revision int64) []byte {
	t.Helper()
	baselineID := uuid.New()
	envelope := digestBytes("scoped-policy-envelope-" + endpointID)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO policy_baselines(id,revision,activated_by_owner_user_id,activated_at,signing_epoch,canonical_payload,canonical_payload_digest)
		SELECT $1,$2,enrollment_approving_owner_user_id,clock_timestamp(),1,$3,$4 FROM managed_endpoints WHERE id=$5;
		INSERT INTO policy_scoped_activations(baseline_revision,selector_kind,endpoint_id,activated_at)
		VALUES($2,'device',$5,clock_timestamp());
		INSERT INTO policy_effective_bundles(device_id,effective_revision,baseline_revision,signing_epoch,issued_at,canonical_payload_digest,authenticated_envelope_digest,transport,transport_digest)
		VALUES($5,$2,$2,1,clock_timestamp(),$6,$7,$8,$9)`, pgx.QueryExecModeSimpleProtocol, baselineID, revision, []byte("scoped-policy"), digestBytes("scoped-baseline-"+strconv.FormatInt(revision, 10)), endpointID, digestBytes("scoped-effective-"+endpointID), envelope, []byte("scoped-transport"), digestBytes("scoped-transport-"+endpointID)); err != nil {
		t.Fatal(err)
	}
	return envelope
}

func seedContainmentReport(ctx context.Context, t *testing.T, harness *testdb.Harness, endpointID string, offer protocol.OperationOfferV1, policy protocol.PolicyIdentityV1, pre string, post *string, outcome protocol.HomebrewContainmentOutcomeV1) string {
	t.Helper()
	report := protocol.HomebrewContainmentReportV1{
		SchemaID: protocol.HomebrewContainmentReportV1SchemaID, ProtocolVersion: protocol.HomebrewContainmentReportV1ProtocolVersion,
		ExecutionID: offer.OperationID, Operation: offer.Operation, Target: offer.Target,
		EffectiveRevision: policy.EffectiveRevision, AuthenticatedEnvelopeDigest: policy.AuthenticatedEnvelopeDigest,
		PlanDigest: encodedDigest("plan-" + offer.OperationID), PreStateDigest: pre, PostStateDigest: post, Outcome: outcome,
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

// startOperationSchema returns a harness holding the complete current schema
// on its own clone of the binary's template.
func startOperationSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	return testdb.StartWithSchema(t, operationSchemaSource(t))
}

var (
	operationSchemaOnce   sync.Once
	operationSchemaCached appschema.Source
	operationSchemaErr    error
)

func operationSchemaSource(t *testing.T) appschema.Source {
	t.Helper()
	operationSchemaOnce.Do(func() {
		entries, err := os.ReadDir("../../db/schema")
		if err != nil {
			operationSchemaErr = err
			return
		}
		files := fstest.MapFS{}
		for _, entry := range entries {
			if entry.IsDir() || len(entry.Name()) < len("00_x.sql") || entry.Name()[len(entry.Name())-len(".sql"):] != ".sql" {
				continue
			}
			content, err := os.ReadFile("../../db/schema/" + entry.Name()) // #nosec G304 -- test-owned schema directory.
			if err != nil {
				operationSchemaErr = err
				return
			}
			files[entry.Name()] = &fstest.MapFile{Data: content}
		}
		if _, err := fs.ReadDir(files, "."); err != nil {
			operationSchemaErr = err
			return
		}
		operationSchemaCached, operationSchemaErr = appschema.Build(files)
	})
	if operationSchemaErr != nil {
		t.Fatal(operationSchemaErr)
	}
	return operationSchemaCached
}

func digestBytes(value string) []byte { digest := sha256.Sum256([]byte(value)); return digest[:] }
func encodedDigest(value string) string {
	return base64.RawURLEncoding.EncodeToString(digestBytes(value))
}
func encodedBytesDigest(value []byte) string {
	digest := sha256.Sum256(value)
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func canonicalOutputSummaryPayload(t *testing.T, termination string) []byte {
	t.Helper()
	summary := protocol.OperationOutputSummaryV1{
		OperationBaseV1:  protocol.OperationBaseV1{SchemaID: protocol.OperationOutputSummaryV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
		StdoutCategories: []string{"progress-install"},
		StderrCategories: []string{},
		Termination:      termination,
	}
	raw, err := json.Marshal(summary)
	if err != nil {
		t.Fatal(err)
	}
	var object any
	if err := json.Unmarshal(raw, &object); err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(object)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := protocol.DecodeOperationOutputSummaryV1(payload); err != nil {
		t.Fatalf("canonical output summary payload: %v", err)
	}
	return payload
}

var _ pgx.Tx

// An operation or command on a Linux device is refused with a reason that names
// the platform, before anything is written.
func TestLinuxDevicesTakeNoOperationOrCommand(t *testing.T) {
	t.Parallel()
	harness := startOperationSchema(t)
	ctx := context.Background()
	ownerID, sessionID := seedOperationOwner(ctx, t, harness)
	endpoint := seedOperationEndpoint(ctx, t, harness, ownerID)
	seedOperationEffectivePolicy(ctx, t, harness, endpoint.endpointID, 1)
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE managed_endpoints SET platform='linux', homebrew_prefix='/home/linuxbrew/.linuxbrew' WHERE id=$1`, endpoint.endpointID); err != nil {
		t.Fatal(err)
	}
	service := NewStore(harness.ApplicationPool())
	_, err := service.Create(ctx, operationCreateInput(ownerID, sessionID, []string{endpoint.endpointID}, "linux-target"))
	if !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "Linux") {
		t.Fatalf("Create() on a Linux device error = %v, want a conflict naming Linux", err)
	}
	tx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		t.Fatal(err)
	}
	_, err = service.CreateScheduledReadOnlyCommandInTx(ctx, tx, now, ownerID, CommandDoctor, nil, []string{endpoint.endpointID})
	if !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "Linux") {
		t.Fatalf("command on a Linux device error = %v, want a conflict naming Linux", err)
	}
	var written int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM operations)+(SELECT count(*) FROM command_invocations)`).Scan(&written); err != nil || written != 0 {
		t.Fatalf("refused targets wrote %d records, %v", written, err)
	}
}

func TestDeviceActivityReadsOnlyItsTarget(t *testing.T) {
	t.Parallel()
	h := startOperationSchema(t)
	ctx := t.Context()
	owner, session := seedOperationOwner(ctx, t, h)
	var ids []string
	for range 8 {
		id := seedOperationEndpoint(ctx, t, h, owner).endpointID
		seedOperationEffectivePolicy(ctx, t, h, id, 1)
		ids = append(ids, id)
	}
	created, err := NewStore(h.ApplicationPool()).Create(ctx, operationCreateInput(owner, session, ids, "activity-read"))
	if err != nil {
		t.Fatal(err)
	}
	pool, trace := testdb.TraceQueries(t, h.ApplicationPool(), func(sql string) bool { return strings.Contains(sql, "ListOperationTargets") })
	input := ReadInput{OwnerUserID: owner, SessionID: session, OperationID: created.Request.OperationID, PageItems: operationReadTestPageItems}
	for _, search := range []string{ids[4], strings.ToUpper(ids[4]), uuid.NewString(), ""} {
		input.Targets.Search = search
		view, err := NewStore(pool).Read(ctx, input)
		if err != nil {
			t.Fatal(err)
		}
		want := 1
		if search == "" {
			want = len(ids)
		} else if !strings.EqualFold(search, ids[4]) {
			want = 0
		}
		calls, rows := trace.Take()
		if len(view.Targets) != want || calls != 1 || rows != int64(want) {
			t.Errorf("returned %d, read %d target rows in %d queries, want %d", len(view.Targets), rows, calls, want)
		}
	}
}
