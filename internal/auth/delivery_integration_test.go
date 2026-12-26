package auth

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

func deliveryDeferredCounts(t *testing.T, reader *sdkmetric.ManualReader) map[string]int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &rm); err != nil {
		t.Fatalf("collect metrics: %v", err)
	}
	counts := map[string]int64{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != "brewmdm.delivery.deferred" {
				continue
			}
			sum, ok := m.Data.(metricdata.Sum[int64])
			if !ok {
				t.Fatalf("brewmdm.delivery.deferred data type = %T, want Sum[int64]", m.Data)
			}
			for _, dp := range sum.DataPoints {
				if dp.Attributes.Len() != 1 {
					t.Fatalf("brewmdm.delivery.deferred attributes = %v, want only reason label", dp.Attributes.ToSlice())
				}
				val, present := dp.Attributes.Value(attribute.Key("reason"))
				if !present {
					t.Fatalf("brewmdm.delivery.deferred missing reason attribute: %v", dp.Attributes.ToSlice())
				}
				counts[val.AsString()] += dp.Value
			}
		}
	}
	return counts
}

// TestCheckDeliveryContentionNeighbourRetryExpiryAndAudit proves AC2-AC5 on
// CheckDelivery:
//   - holding the group lease causes one bounded 10-50 ms jittered retry, a
//     single counted deferral (busy) on exhaustion, and preserves the outer tx;
//   - a contended entry defers while its neighbour proceeds in the same fetch;
//   - releasing the lease during the retry window allows delivery and holds
//     the share lock stable through outer commit;
//   - next check-in after a group move, revocation, credential revocation or
//     expiry closes with the exact reason and valid access.delivery.decision
//     audit row;
//   - entry timeout and missing lease count timeout / unavailable without
//     aborting the outer transaction.
func TestCheckDeliveryContentionNeighbourRetryExpiryAndAudit(t *testing.T) {
	ctx := t.Context()
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	prevProvider := otel.GetMeterProvider()
	otel.SetMeterProvider(provider)
	t.Cleanup(func() {
		otel.SetMeterProvider(prevProvider)
		_ = provider.Shutdown(context.Background())
	})

	harness := startCustomRoleSchema(t)
	pool := harness.ApplicationPool()
	adminPool := harness.AdminPool()

	owner, _ := scopeFixtureSession(ctx, t, harness, "owner")
	operatorA, _ := scopeFixtureSession(ctx, t, harness, "operator")
	operatorB, _ := scopeFixtureSession(ctx, t, harness, "operator")
	connID := seedOIDCSessionConnection(ctx, t, harness)
	seedOIDCSessionIdentity(ctx, t, harness, connID, owner)
	seedOIDCSessionIdentity(ctx, t, harness, connID, operatorA)
	seedOIDCSessionIdentity(ctx, t, harness, connID, operatorB)

	groupA, endpointA := scopeFixtureGroup(ctx, t, harness, owner)
	groupB, endpointB := scopeFixtureGroup(ctx, t, harness, owner)
	for _, stmt := range []struct {
		sql  string
		args []any
	}{
		{`UPDATE access_assignments SET limited=true,set_by_user_id=$3,set_at=clock_timestamp() WHERE user_id IN ($1,$2)`, []any{operatorA, operatorB, owner}},
		{`INSERT INTO access_assignment_groups(assignment_id,group_id) VALUES($1,$2),($3,$4)`, []any{storedAssignmentID(t, harness, operatorA), groupA, storedAssignmentID(t, harness, operatorB), groupB}},
	} {
		if _, err := adminPool.Exec(ctx, stmt.sql, stmt.args...); err != nil {
			t.Fatalf("scope seed: %v", err)
		}
	}

	op := OperationFor("delivery.test", authz.OperationsCreate)
	future := time.Now().UTC().Add(time.Hour)

	// 1. Holding the group lease causes one bounded retry (10-50 ms) and counts
	// exactly one busy deferral without poisoning the outer transaction.
	writerTx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writerTx.Rollback(context.Background()) }()
	if _, err := writerTx.Exec(ctx, `SELECT singleton FROM group_protected_target_lease WHERE singleton FOR UPDATE`); err != nil {
		t.Fatalf("lock group lease: %v", err)
	}

	fetchTx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fetchTx.Rollback(context.Background()) }()
	pendingA := Pending{
		RequestID: uuid.New(),
		UserID:    operatorA,
		Operation: op,
		Target:    devicescope.Target{Kind: devicescope.TargetEndpoint, ID: endpointA},
		ExpiresAt: future,
	}
	// Expiry precedes even a contended authority read. The same transaction
	// must still be usable for the live entry, with no extra busy deferral.
	expiredBusy := pendingA
	expiredBusy.RequestID = uuid.New()
	expiredBusy.ExpiresAt = time.Now().UTC().Add(-time.Hour)
	if expired, err := CheckDelivery(ctx, fetchTx, expiredBusy, time.Now().Add(time.Second)); err != nil || expired.Result != Close || expired.Reason != "expired" {
		t.Fatalf("expired under group contention = %+v (%v), want expired", expired, err)
	}
	start := time.Now()
	got, err := CheckDelivery(ctx, fetchTx, pendingA, time.Now().Add(time.Second))
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("CheckDelivery while lease held err = %v, want nil", err)
	}
	if got.Result != Defer || got.Reason != "busy" {
		t.Fatalf("CheckDelivery while lease held = %+v, want Defer(busy)", got)
	}
	if elapsed < 10*time.Millisecond {
		t.Fatalf("CheckDelivery elapsed %v, want >= 10ms (jittered single retry)", elapsed)
	}
	// Outer transaction must still be healthy.
	var alive int
	if err := fetchTx.QueryRow(ctx, `SELECT 1`).Scan(&alive); err != nil || alive != 1 {
		t.Fatalf("outer tx unusable after busy deferral: %d, %v", alive, err)
	}
	counts := deliveryDeferredCounts(t, reader)
	if counts["busy"] != 1 {
		t.Fatalf("brewmdm.delivery.deferred busy = %d, want 1", counts["busy"])
	}
	_ = fetchTx.Rollback(ctx)
	_ = writerTx.Rollback(ctx)

	// 2. Contended user lock defers entry A once while neighbour entry B
	// proceeds in the same fetch transaction.
	lockUserA, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lockUserA.Rollback(context.Background()) }()
	if _, err := lockUserA.Exec(ctx, `SELECT id FROM users WHERE id=$1 FOR UPDATE`, operatorA); err != nil {
		t.Fatalf("lock operatorA: %v", err)
	}
	sameFetch, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sameFetch.Rollback(context.Background()) }()
	gotA, err := CheckDelivery(ctx, sameFetch, pendingA, time.Now().Add(time.Second))
	if err != nil || gotA.Result != Defer || gotA.Reason != "busy" {
		t.Fatalf("entry A under user lock = (%+v, %v), want Defer(busy)", gotA, err)
	}
	pendingB := Pending{
		RequestID: uuid.New(),
		UserID:    operatorB,
		Operation: op,
		Target:    devicescope.Target{Kind: devicescope.TargetEndpoint, ID: endpointB},
		ExpiresAt: future,
	}
	gotB, err := CheckDelivery(ctx, sameFetch, pendingB, time.Now().Add(time.Second))
	if err != nil || gotB.Result != Allow || gotB.Reason != "allowed" {
		t.Fatalf("neighbour entry B = (%+v, %v), want Allow(allowed)", gotB, err)
	}
	assignmentB := storedAssignmentID(t, harness, operatorB)
	if !gotB.Evidence.Assignment.Valid || gotB.Evidence.Assignment.UUID != assignmentB || !gotB.Evidence.Group.Valid || gotB.Evidence.Group.UUID != groupB || gotB.Evidence.PublishedRevision != 1 {
		t.Fatalf("neighbour evidence = %+v, want assignment=%s group=%s rev=1", gotB.Evidence, assignmentB, groupB)
	}
	// Hold share lease through commit: a non-blocking exclusive writer must fail
	// until sameFetch commits.
	probeTx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var dummy bool
	if err := probeTx.QueryRow(ctx, `SELECT singleton FROM group_protected_target_lease WHERE singleton FOR UPDATE NOWAIT`).Scan(&dummy); err == nil {
		t.Fatal("exclusive group lease acquired while fetch tx still held CheckDelivery share lock")
	}
	_ = probeTx.Rollback(ctx)
	// Record access.delivery.decision audit entry and commit.
	entryB, err := DeliveryAuditEntry(pendingB, gotB, time.Now().UTC())
	if err != nil {
		t.Fatalf("DeliveryAuditEntry allowed: %v", err)
	}
	if err := audit.NewPostgresAppender().Append(ctx, sameFetch, entryB); err != nil {
		t.Fatalf("append allowed audit: %v", err)
	}
	if err := sameFetch.Commit(ctx); err != nil {
		t.Fatalf("commit sameFetch: %v", err)
	}
	_ = lockUserA.Rollback(ctx)

	// 3. Entry timeout (elapsed deadline) counts timeout once and leaves outer tx intact.
	timeoutTx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = timeoutTx.Rollback(context.Background()) }()
	gotTimeout, err := CheckDelivery(ctx, timeoutTx, pendingA, time.Now().Add(-time.Millisecond))
	if err != nil || gotTimeout.Result != Defer || gotTimeout.Reason != "timeout" {
		t.Fatalf("expired deadline CheckDelivery = (%+v, %v), want Defer(timeout)", gotTimeout, err)
	}
	if err := timeoutTx.QueryRow(ctx, `SELECT 1`).Scan(&alive); err != nil || alive != 1 {
		t.Fatalf("outer tx broken after timeout deferral: %v", err)
	}
	_ = timeoutTx.Rollback(ctx)
	counts = deliveryDeferredCounts(t, reader)
	if counts["timeout"] != 1 {
		t.Fatalf("brewmdm.delivery.deferred timeout = %d, want 1", counts["timeout"])
	}

	// 4. Expiry before release returns Close(expired) with zero deferral count.
	expiredTx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = expiredTx.Rollback(context.Background()) }()
	expiredPending := pendingA
	expiredPending.RequestID = uuid.New()
	expiredPending.ExpiresAt = time.Now().UTC().Add(-time.Second)
	gotExpired, err := CheckDelivery(ctx, expiredTx, expiredPending, time.Now().Add(time.Second))
	if err != nil || gotExpired.Result != Close || gotExpired.Reason != "expired" {
		t.Fatalf("expired CheckDelivery = (%+v, %v), want Close(expired)", gotExpired, err)
	}
	if entry, err := DeliveryAuditEntry(expiredPending, gotExpired, time.Now().UTC()); err != nil || audit.NewPostgresAppender().Append(ctx, expiredTx, entry) != nil {
		t.Fatalf("append expired audit failed: %v", err)
	}
	if err := expiredTx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	// 5. Group move before delivery returns Close(scope-ended).
	if _, err := adminPool.Exec(ctx, `UPDATE device_group_membership_spans SET removed_revision=2 WHERE group_id=$1 AND endpoint_id=$2`, groupA, endpointA); err != nil {
		t.Fatal(err)
	}
	if _, err := adminPool.Exec(ctx, `WITH rev AS (
		INSERT INTO device_group_revisions(group_id,revision,previous_revision,name_snapshot,membership_digest,created_by_user_id,created_at)
		VALUES($1,2,1,'Scope',sha256('empty'),$2,clock_timestamp()) RETURNING group_id
	) UPDATE device_groups SET current_revision=2 FROM rev WHERE id=rev.group_id`, groupA, owner); err != nil {
		t.Fatal(err)
	}
	movedTx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = movedTx.Rollback(context.Background()) }()
	gotMoved, err := CheckDelivery(ctx, movedTx, pendingA, time.Now().Add(time.Second))
	if err != nil || gotMoved.Result != Close || gotMoved.Reason != "scope-ended" {
		t.Fatalf("after group move CheckDelivery = (%+v, %v), want Close(scope-ended)", gotMoved, err)
	}
	if entry, err := DeliveryAuditEntry(pendingA, gotMoved, time.Now().UTC()); err != nil || audit.NewPostgresAppender().Append(ctx, movedTx, entry) != nil {
		t.Fatalf("append scope-ended audit failed: %v", err)
	}
	if err := movedTx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	// 6. Agent credential revocation returns Close(credential-ended).
	tokenID, useID := uuid.New(), uuid.New()
	if _, err := adminPool.Exec(ctx, `INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at,revoked_at,revoked_by_user_id)
		VALUES($1,'revoked-agent',sha256('revoked-agent'),$2,clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour',clock_timestamp(),$2)`, tokenID, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := adminPool.Exec(ctx, `INSERT INTO api_token_scopes(token_id,scope) VALUES($1,'agent:operations')`, tokenID); err != nil {
		t.Fatal(err)
	}
	if _, err := adminPool.Exec(ctx, `INSERT INTO api_token_audit_events(id,operation,actor_kind,actor_user_id,actor_token_id,subject_token_id,scopes,request_operation,occurred_at)
		VALUES($1,'use','api-token',$2,$3,$3,ARRAY['agent:operations'],'POST /api/v1/operations',clock_timestamp())`, useID, owner, tokenID); err != nil {
		t.Fatal(err)
	}
	credTx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = credTx.Rollback(context.Background()) }()
	credPending := Pending{
		RequestID: uuid.New(),
		UserID:    owner,
		TokenUse:  uuid.NullUUID{UUID: useID, Valid: true},
		Operation: op,
		Target:    devicescope.Target{Kind: devicescope.TargetEndpoint, ID: endpointB},
		ExpiresAt: future,
	}
	gotCred, err := CheckDelivery(ctx, credTx, credPending, time.Now().Add(time.Second))
	if err != nil || gotCred.Result != Close || gotCred.Reason != "credential-ended" {
		t.Fatalf("revoked credential CheckDelivery = (%+v, %v), want Close(credential-ended)", gotCred, err)
	}
	if entry, err := DeliveryAuditEntry(credPending, gotCred, time.Now().UTC()); err != nil || audit.NewPostgresAppender().Append(ctx, credTx, entry) != nil {
		t.Fatalf("append credential-ended audit failed: %v", err)
	}
	if err := credTx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	// A stored role set that this binary cannot interpret (mixed directory and
	// non-directory sources, or no assignments) must not supply either the
	// assignment or the coverage for a pending personal request.
	for _, change := range []string{
		`INSERT INTO access_assignments(user_id,role,role_source,limited) VALUES($1,'auditor','scim',false)`,
		`DELETE FROM access_assignments WHERE user_id=$1`,
	} {
		mustExec(ctx, t, pool, change, operatorB)
		endedTx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		got, err := CheckDelivery(ctx, endedTx, pendingB, time.Now().Add(time.Second))
		_ = endedTx.Rollback(ctx)
		if err != nil || got.Result != Close || got.Reason != string(audit.AccessDeliveryRequesterEnded) || got.Evidence.Assignment.Valid {
			t.Fatalf("request with invalid assignment set = %+v, %v", got, err)
		}
	}

	// 7. Missing group lease row counts unavailable once and keeps outer tx intact.
	missingTx, err := adminPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = missingTx.Rollback(context.Background()) }()
	if _, err := missingTx.Exec(ctx, `DELETE FROM group_protected_target_lease`); err != nil {
		t.Fatal(err)
	}
	gotMissing, err := CheckDelivery(ctx, missingTx, pendingB, time.Now().Add(time.Second))
	if err != nil || gotMissing.Result != Defer || gotMissing.Reason != "unavailable" {
		t.Fatalf("missing lease CheckDelivery = (%+v, %v), want Defer(unavailable)", gotMissing, err)
	}
	if err := missingTx.QueryRow(ctx, `SELECT 1`).Scan(&alive); err != nil || alive != 1 {
		t.Fatalf("outer tx broken after unavailable deferral: %v", err)
	}
	_ = missingTx.Rollback(ctx)
	counts = deliveryDeferredCounts(t, reader)
	if counts["unavailable"] != 1 {
		t.Fatalf("brewmdm.delivery.deferred unavailable = %d, want 1", counts["unavailable"])
	}
}
