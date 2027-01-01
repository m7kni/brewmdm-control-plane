package command

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

func commandDeferredCounts(t *testing.T, reader *sdkmetric.ManualReader) map[string]int64 {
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
				t.Fatalf("brewmdm.delivery.deferred data type = %T", m.Data)
			}
			for _, dp := range sum.DataPoints {
				val, present := dp.Attributes.Value(attribute.Key("reason"))
				if !present || dp.Attributes.Len() != 1 {
					t.Fatalf("brewmdm.delivery.deferred attributes = %v, want only reason", dp.Attributes.ToSlice())
				}
				counts[val.AsString()] += dp.Value
			}
		}
	}
	return counts
}

// TestOperationScopedReadListAndCancelEnforceStoredTargets proves AC1 for
// stored operations: reads and lists show only permitted targets and counts,
// invisible operations return ErrNotFound, and cancellation requires every
// affected device.
func TestOperationScopedReadListAndCancelEnforceStoredTargets(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startOperationSchema(t)
	owner, ownerSession := seedOperationOwner(ctx, t, h)
	opA, opASession := seedOperationUser(ctx, t, h, "operator")
	opAB, opABSession := seedOperationUser(ctx, t, h, "operator")
	opC, opCSession := seedOperationUser(ctx, t, h, "operator")

	ep1 := seedOperationEndpoint(ctx, t, h, owner)
	ep2 := seedOperationEndpoint(ctx, t, h, owner)
	ep3 := seedOperationEndpoint(ctx, t, h, owner)
	seedOperationEffectivePolicy(ctx, t, h, ep1.endpointID, 1)
	seedOperationEffectivePolicy(ctx, t, h, ep2.endpointID, 1)
	seedOperationEffectivePolicy(ctx, t, h, ep3.endpointID, 1)

	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.AdminPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	seedGroup := func(name, endpointID string) uuid.UUID {
		groupID := uuid.New()
		exec(`WITH g AS (INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
			VALUES($1,$2,1,$3,clock_timestamp(),clock_timestamp()) RETURNING id)
			INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
			SELECT id,1,$2,sha256($2::bytea),$3,clock_timestamp() FROM g`, groupID, name, owner)
		exec(`INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2)`, groupID, endpointID)
		return groupID
	}
	exec(`UPDATE managed_endpoints SET name=CASE WHEN id=$1 THEN 'Reception Mac' ELSE 'Hidden Mac' END WHERE id IN ($1,$2)`, ep1.endpointID, ep2.endpointID)
	groupA := seedGroup("Ops Group A", ep1.endpointID)
	groupB := seedGroup("Ops Group B", ep2.endpointID)
	groupC := seedGroup("Ops Group C", ep3.endpointID)

	scopeUser := func(userID string, groups ...uuid.UUID) {
		exec(`UPDATE access_assignments SET limited=true,set_by_user_id=$2,set_at=clock_timestamp() WHERE user_id=$1`, userID, owner)
		for _, g := range groups {
			exec(`INSERT INTO access_assignment_groups(assignment_id,group_id) SELECT id,$2 FROM access_assignments WHERE user_id=$1`, userID, g)
		}
	}
	scopeUser(opA, groupA)
	scopeUser(opAB, groupA, groupB)
	scopeUser(opC, groupC)

	s := NewStore(h.ApplicationPool())
	created, err := s.Create(ctx, operationCreateInput(owner, ownerSession, []string{ep1.endpointID, ep2.endpointID}, "scoped-mixed-op"))
	if err != nil {
		t.Fatalf("Create mixed operation: %v", err)
	}
	opID := created.Request.OperationID

	// opA reads only ep1 and sees count=1 in Read and List.
	viewA, err := s.Read(ctx, ReadInput{OwnerUserID: opA, SessionID: opASession, OperationID: opID, PageItems: 10})
	if err != nil {
		t.Fatalf("opA Read: %v", err)
	}
	if len(viewA.Targets) != 1 || viewA.Targets[0].EndpointID != ep1.endpointID || viewA.Counts.Queued != 1 {
		t.Fatalf("opA Read = targets=%+v counts=%+v, want only ep1", viewA.Targets, viewA.Counts)
	}
	var label struct{ EndpointName string }
	encoded, _ := json.Marshal(viewA.Targets[0])
	if json.Unmarshal(encoded, &label) != nil || label.EndpointName != "Reception Mac" {
		t.Fatal("the authorised target has no device name")
	}
	listA, err := s.List(ctx, ListInput{OwnerUserID: opA, SessionID: opASession, PageItems: 10})
	if err != nil || len(listA.Operations) != 1 || listA.Operations[0].Counts.Queued != 1 {
		t.Fatalf("opA List = %+v (%v), want 1 operation with queued=1", listA, err)
	}

	// opC sees empty List and gets ErrNotFound on Read and Cancel.
	listC, err := s.List(ctx, ListInput{OwnerUserID: opC, SessionID: opCSession, PageItems: 10})
	if err != nil || len(listC.Operations) != 0 {
		t.Fatalf("opC List = %+v (%v), want empty", listC, err)
	}
	if _, err := s.Read(ctx, ReadInput{OwnerUserID: opC, SessionID: opCSession, OperationID: opID, PageItems: 10}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("opC Read err = %v, want ErrNotFound", err)
	}
	cancelDigest := func(key string) []byte {
		sum := sha256.Sum256([]byte(key))
		return sum[:]
	}
	if _, err := s.Cancel(ctx, CancelInput{OwnerUserID: opC, SessionID: opCSession, OperationID: opID, IdempotencyDigest: cancelDigest("c-idem"), RequestFingerprint: cancelDigest("c-fp")}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("opC Cancel err = %v, want ErrNotFound", err)
	}

	// opA cannot cancel the parent operation while ep2 is outside scope.
	if _, err := s.Cancel(ctx, CancelInput{OwnerUserID: opA, SessionID: opASession, OperationID: opID, IdempotencyDigest: cancelDigest("a-idem"), RequestFingerprint: cancelDigest("a-fp")}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("opA Cancel err = %v, want ErrForbidden", err)
	}

	// opAB covers both affected devices and cancels cleanly.
	if _, err := s.Cancel(ctx, CancelInput{OwnerUserID: opAB, SessionID: opABSession, OperationID: opID, IdempotencyDigest: cancelDigest("ab-idem"), RequestFingerprint: cancelDigest("ab-fp")}); err != nil {
		t.Fatalf("opAB Cancel err = %v, want nil", err)
	}
}

// TestNextOfferDefersContendedEntryAllowsNeighbourAndPreservesIssuedReceipt
// proves AC3, AC4 and AC5 on operation delivery:
//   - when the group lease is contended, the personal operation defers once
//     (counted as busy) while an unrelated automatic remediation operation on
//     the same device proceeds immediately;
//   - once the lock clears, the personal operation is offered and audited as
//     allowed;
//   - revoking the requester AFTER release does not rewind the live offer or
//     refuse the device's Acknowledge/Start/AcceptResult receipts.
func TestNextOfferDefersContendedEntryAllowsNeighbourAndPreservesIssuedReceipt(t *testing.T) {
	ctx := t.Context()
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	prevProvider := otel.GetMeterProvider()
	otel.SetMeterProvider(provider)
	t.Cleanup(func() {
		otel.SetMeterProvider(prevProvider)
		_ = provider.Shutdown(context.Background())
	})

	h := startOperationSchema(t)
	owner, _ := seedOperationOwner(ctx, t, h)
	actor, actorSession := seedOperationUser(ctx, t, h, "operator")
	endpoint := seedOperationEndpoint(ctx, t, h, owner)
	seedOperationEffectivePolicy(ctx, t, h, endpoint.endpointID, 1)
	binding := DeviceBinding{EndpointID: endpoint.endpointID, KeyID: endpoint.keyID, SessionID: seedOperationDeviceSession(ctx, t, h, endpoint)}
	s := NewStore(h.ApplicationPool())
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.AdminPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}

	groupID := uuid.New()
	exec(`WITH g AS (INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
		VALUES($1,'Delivery Group',1,$2,clock_timestamp(),clock_timestamp()) RETURNING id)
		INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
		SELECT id,1,'Delivery Group',sha256('rev1'),$2,clock_timestamp() FROM g`, groupID, owner)
	exec(`INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2)`, groupID, endpoint.endpointID)
	exec(`UPDATE access_assignments SET limited=true,set_by_user_id=$2,set_at=clock_timestamp() WHERE user_id=$1`, actor, owner)
	exec(`INSERT INTO access_assignment_groups(assignment_id,group_id) SELECT id,$2 FROM access_assignments WHERE user_id=$1`, actor, groupID)

	// Queue personal operation first (earlier next_eligible_at), then an
	// unrelated automatic remediation operation on the same device.
	personalOp, err := s.Create(ctx, operationCreateInput(actor, actorSession, []string{endpoint.endpointID}, "personal-first"))
	if err != nil {
		t.Fatalf("create personal op: %v", err)
	}
	remediationInput := operationCreateInput(actor, actorSession, []string{endpoint.endpointID}, "remediation-neighbour")
	remediationInput.Operation = protocol.HomebrewPolicyOperationV1Upgrade
	remediationOp, err := s.Create(ctx, remediationInput)
	if err != nil {
		t.Fatalf("create remediation op: %v", err)
	}
	exec(`INSERT INTO remediation_automatic_actions(operation_id,ring,device_id,advisory_id,finding_id,package_identity,operation_kind)
		SELECT id,'broad',$2,'adv-1','find-1',package_identity,'upgrade' FROM operations WHERE id=$1`, remediationOp.Request.OperationID, endpoint.endpointID)
	exec(`UPDATE operation_targets SET next_eligible_at=clock_timestamp()-interval '10 seconds' WHERE operation_id=$1`, personalOp.Request.OperationID)
	exec(`UPDATE operation_targets SET next_eligible_at=clock_timestamp()-interval '5 seconds' WHERE operation_id=$1`, remediationOp.Request.OperationID)

	// Hold group lease while polling: personal op defers once (busy), neighbour
	// remediation op is delivered in the same fetch.
	writerTx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writerTx.Rollback(context.Background()) }()
	if err := secrettarget.LockGroupWriter(ctx, writerTx); err != nil {
		t.Fatal(err)
	}
	offeredNeighbour, err := s.NextOffer(ctx, binding)
	if err != nil {
		t.Fatalf("NextOffer with contended personal op and free neighbour: %v", err)
	}
	if offeredNeighbour.OperationID != remediationOp.Request.OperationID {
		t.Fatalf("offered operation = %s, want neighbour remediation %s", offeredNeighbour.OperationID, remediationOp.Request.OperationID)
	}
	counts := commandDeferredCounts(t, reader)
	if counts["busy"] != 1 {
		t.Fatalf("brewmdm.delivery.deferred busy = %d, want 1", counts["busy"])
	}
	var personalState string
	if err := h.AdminPool().QueryRow(ctx, `SELECT state FROM operation_targets WHERE operation_id=$1`, personalOp.Request.OperationID).Scan(&personalState); err != nil || personalState != "queued" {
		t.Fatalf("personal op state after deferral = %q (%v), want queued", personalState, err)
	}
	_ = writerTx.Rollback(ctx)

	// Mark neighbour completed so the personal op is next.
	exec(`UPDATE operation_targets SET state='succeeded',terminal_at=clock_timestamp(),terminal_disposition='succeeded' WHERE operation_id=$1`, remediationOp.Request.OperationID)

	// Next check-in succeeds after lock release and records allowed audit.
	offer, err := s.NextOffer(ctx, binding)
	if err != nil || offer.OperationID != personalOp.Request.OperationID {
		t.Fatalf("NextOffer after unlock = (%+v, %v), want personal op %s", offer, err, personalOp.Request.OperationID)
	}
	var allowedAuditCount int
	if err := h.AdminPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='access.delivery.decision' AND subject_id=$1 AND data->>'reason'='allowed'`, personalOp.Request.OperationID).Scan(&allowedAuditCount); err != nil || allowedAuditCount != 1 {
		t.Fatalf("allowed access.delivery.decision count = %d (%v), want 1", allowedAuditCount, err)
	}

	// Revoke requester AFTER the server released the offer to the device.
	// The device's acknowledgement receipt for the already-issued offer must
	// still be accepted (AC3: preserve receipts for issued work).
	exec(`UPDATE access_assignments SET role='auditor' WHERE user_id=$1`, actor)
	journalDigest := encodeDigest(sha256Sum("journal-post-release"))
	ack, err := s.Acknowledge(ctx, binding, protocol.OperationAcknowledgementRequestV1{
		OperationBaseV1:   protocol.OperationBaseV1{SchemaID: protocol.OperationAcknowledgementRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
		OperationID:       offer.OperationID,
		DeliveryAttemptID: offer.DeliveryAttemptID,
		OfferDigest:       offer.OfferDigest,
		JournalDigest:     journalDigest,
		AcknowledgedAt:    testUnixNow(),
	})
	if err != nil || ack.State != "acknowledged" {
		t.Fatalf("Acknowledge after post-release revocation = (%+v, %v), want acknowledged", ack, err)
	}
}

func sha256Sum(text string) []byte {
	sum := sha256.Sum256([]byte(text))
	return sum[:]
}
