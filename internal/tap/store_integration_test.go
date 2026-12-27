package tap

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type tapAttemptTraceFixture struct {
	SuccessfulAttempt struct {
		Offer, AcknowledgementRequest, StartRequest, ResultRequest, ContainmentReport string
		ContainmentReportAcceptedAt                                                   uint64 `json:"containmentReportAcceptedAt"`
	} `json:"successfulAttempt"`
	PrelaunchFailureAttempt struct{ Offer, FailureRequest string }                                       `json:"prelaunchFailureAttempt"`
	PostStartFailureAttempt struct{ Offer, AcknowledgementRequest, StartRequest, FailureRequest string } `json:"postStartFailureAttempt"`
}

// Regression: catches server ingress that accepts its own permissive fake rather
// than the frozen cross-side trace, including custody, plan, pre-state and order.
func TestFixtureAttemptTraceDrivesRealIngressAndRefusesBoundMutations(t *testing.T) {
	ctx := context.Background()
	harness := startTapSchema(t)
	raw, err := os.ReadFile("testdata/tap-attempt-trace.v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture tapAttemptTraceFixture
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	ownerID, _ := seedTapOwner(ctx, t, harness)
	binding := seedTapFixtureEndpoint(ctx, t, harness, ownerID, fixture.SuccessfulAttempt.Offer)
	seedTapFixturePolicy(ctx, t, harness, binding.EndpointID, ownerID, fixture.SuccessfulAttempt.Offer)
	auditRecorder, err := NewPostgresAuditRecorder(audit.NewPostgresAppender())
	if err != nil {
		t.Fatal(err)
	}
	store := NewStore(harness.ApplicationPool(), auditRecorder, 16)

	seedTapFixtureAttempt(ctx, t, harness, ownerID, fixture.SuccessfulAttempt.Offer)
	seedTapFixtureAttempt(ctx, t, harness, ownerID, fixture.PrelaunchFailureAttempt.Offer)
	seedTapFixtureAttempt(ctx, t, harness, ownerID, fixture.PostStartFailureAttempt.Offer)

	var ack protocol.OperationAcknowledgementRequestV1
	var start protocol.OperationStartRequestV1
	var result protocol.OperationResultV1
	if err := json.Unmarshal([]byte(fixture.SuccessfulAttempt.AcknowledgementRequest), &ack); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(fixture.SuccessfulAttempt.StartRequest), &start); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(fixture.SuccessfulAttempt.ResultRequest), &result); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Acknowledge(ctx, binding, ack); err != nil {
		t.Fatalf("fixture acknowledgement: %v", err)
	}
	wrongStart := start
	wrongStart.JournalDigest = encodeDigest(testDigest("fixture-wrong-start-custody"))
	if _, err := store.Start(ctx, binding, wrongStart); !errors.Is(err, ErrConflict) {
		t.Fatalf("fixture wrong start custody=%v, want conflict", err)
	}
	if _, err := store.Start(ctx, binding, start); err != nil {
		t.Fatalf("fixture start: %v", err)
	}

	var report protocol.HomebrewContainmentReportV1
	if err := json.Unmarshal([]byte(fixture.SuccessfulAttempt.ContainmentReport), &report); err != nil {
		t.Fatal(err)
	}
	insertTapFixtureReport(ctx, t, harness, binding.EndpointID, report, fixture.SuccessfulAttempt.ContainmentReportAcceptedAt)
	wrongResult := result
	wrongResult.JournalDigest = encodeDigest(testDigest("fixture-wrong-result-custody"))
	if _, err := store.AcceptResult(ctx, binding, wrongResult); !errors.Is(err, ErrConflict) {
		t.Fatalf("fixture wrong result custody=%v, want conflict", err)
	}
	// Regression: catches trusting a canonically rehashed report plan rather than the server's stored V3 plan.
	wrongPlanReport := report
	wrongPlanReport.PlanDigest = encodeDigest(testDigest("fixture-wrong-plan"))
	wrongPlanDigest, err := protocol.HashHomebrewContainmentReportV1(wrongPlanReport)
	if err != nil {
		t.Fatal(err)
	}
	wrongPlanResult := result
	wrongPlanResult.ContainmentReportDigest = encodeDigest(wrongPlanDigest[:])
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE homebrew_containment_reports SET plan_digest=$3,request_digest=$4 WHERE device_id=$1 AND execution_id=$2`, binding.EndpointID, result.OperationID, wrongPlanReport.PlanDigest, wrongPlanDigest[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AcceptResult(ctx, binding, wrongPlanResult); !errors.Is(err, ErrConflict) {
		t.Fatalf("fixture wrong plan=%v, want conflict", err)
	}
	// Regression: catches trusting a canonically rehashed report pre-state rather than the stored start pre-state.
	wrongPreReport := report
	wrongPreReport.PreStateDigest = encodeDigest(testDigest("fixture-wrong-pre-state"))
	wrongPreDigest, err := protocol.HashHomebrewContainmentReportV1(wrongPreReport)
	if err != nil {
		t.Fatal(err)
	}
	wrongPreResult := result
	wrongPreResult.ContainmentReportDigest = encodeDigest(wrongPreDigest[:])
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE homebrew_containment_reports SET plan_digest=$3,pre_state_digest=$4,request_digest=$5 WHERE device_id=$1 AND execution_id=$2`, binding.EndpointID, result.OperationID, wrongPreReport.PlanDigest, wrongPreReport.PreStateDigest, wrongPreDigest[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AcceptResult(ctx, binding, wrongPreResult); !errors.Is(err, ErrConflict) {
		t.Fatalf("fixture wrong pre-state=%v, want conflict", err)
	}
	reportDigest, err := protocol.HashHomebrewContainmentReportV1(report)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE homebrew_containment_reports SET plan_digest=$3,pre_state_digest=$4,request_digest=$5,accepted_at=(SELECT started_at FROM tap_operation_starts WHERE delivery_attempt_id=$6) WHERE device_id=$1 AND execution_id=$2`, binding.EndpointID, result.OperationID, report.PlanDigest, report.PreStateDigest, reportDigest[:], start.DeliveryAttemptID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AcceptResult(ctx, binding, result); !errors.Is(err, ErrConflict) {
		t.Fatalf("fixture pre-start evidence=%v, want conflict", err)
	}
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE homebrew_containment_reports SET accepted_at=clock_timestamp() WHERE device_id=$1 AND execution_id=$2`, binding.EndpointID, result.OperationID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AcceptResult(ctx, binding, result); err != nil {
		t.Fatalf("fixture result: %v", err)
	}

	var prelaunch, postStart protocol.OperationFailureRequestV1
	if err := json.Unmarshal([]byte(fixture.PrelaunchFailureAttempt.FailureRequest), &prelaunch); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(fixture.PostStartFailureAttempt.AcknowledgementRequest), &ack); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(fixture.PostStartFailureAttempt.StartRequest), &start); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(fixture.PostStartFailureAttempt.FailureRequest), &postStart); err != nil {
		t.Fatal(err)
	}
	wrongPrelaunch := prelaunch
	wrongPrelaunch.JournalDigest = encodeDigest(testDigest("fixture-wrong-prelaunch-custody"))
	if _, err := store.AcceptFailure(ctx, binding, wrongPrelaunch); !errors.Is(err, ErrConflict) {
		t.Fatalf("fixture wrong prelaunch custody=%v, want conflict", err)
	}
	if _, err := store.AcceptFailure(ctx, binding, prelaunch); err != nil {
		t.Fatalf("fixture prelaunch failure: %v", err)
	}
	var acknowledgementRows, startRows int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM tap_operation_acknowledgements WHERE delivery_attempt_id=$1),(SELECT count(*) FROM tap_operation_starts WHERE delivery_attempt_id=$1)`, prelaunch.DeliveryAttemptID).Scan(&acknowledgementRows, &startRows); err != nil {
		t.Fatal(err)
	}
	if acknowledgementRows != 0 || startRows != 0 {
		t.Fatalf("fixture prelaunch side effects acknowledgements=%d starts=%d", acknowledgementRows, startRows)
	}
	if _, err := store.Acknowledge(ctx, binding, ack); err != nil {
		t.Fatalf("fixture post-start acknowledgement: %v", err)
	}
	if _, err := store.Start(ctx, binding, start); err != nil {
		t.Fatalf("fixture post-start start: %v", err)
	}
	// Regression: catches a changed start pre-state that is later ignored when canonical report evidence is bound.
	changedOfferRaw := cloneTapFixtureOffer(t, fixture.PostStartFailureAttempt.Offer)
	seedTapFixtureAttempt(ctx, t, harness, ownerID, changedOfferRaw)
	var changedOffer protocol.TapOperationOfferV1
	if err := json.Unmarshal([]byte(changedOfferRaw), &changedOffer); err != nil {
		t.Fatal(err)
	}
	changedAck := ack
	changedAck.OperationID, changedAck.DeliveryAttemptID, changedAck.OfferDigest = changedOffer.OperationID, changedOffer.DeliveryAttemptID, changedOffer.OfferDigest
	if _, err := store.Acknowledge(ctx, binding, changedAck); err != nil {
		t.Fatalf("changed-pre-state acknowledgement: %v", err)
	}
	changedStart := start
	changedStart.OperationID, changedStart.DeliveryAttemptID, changedStart.OfferDigest = changedOffer.OperationID, changedOffer.DeliveryAttemptID, changedOffer.OfferDigest
	changedStart.PreStateDigest = encodeDigest(testDigest("fixture-changed-start-pre-state"))
	if _, err := store.Start(ctx, binding, changedStart); err != nil {
		t.Fatalf("changed-pre-state start: %v", err)
	}
	changedReport := report
	changedReport.ExecutionID = changedOffer.OperationID
	changedReportDigest, err := protocol.HashHomebrewContainmentReportV1(changedReport)
	if err != nil {
		t.Fatal(err)
	}
	insertTapFixtureReport(ctx, t, harness, binding.EndpointID, changedReport, fixture.SuccessfulAttempt.ContainmentReportAcceptedAt)
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE homebrew_containment_reports SET accepted_at=clock_timestamp() WHERE device_id=$1 AND execution_id=$2`, binding.EndpointID, changedOffer.OperationID); err != nil {
		t.Fatal(err)
	}
	changedResult := result
	changedResult.OperationID, changedResult.DeliveryAttemptID, changedResult.OfferDigest, changedResult.JournalDigest = changedOffer.OperationID, changedOffer.DeliveryAttemptID, changedOffer.OfferDigest, changedAck.JournalDigest
	changedResult.ContainmentReportDigest = encodeDigest(changedReportDigest[:])
	if _, err := store.AcceptResult(ctx, binding, changedResult); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed start pre-state result=%v, want conflict", err)
	}
	wrongPostStart := postStart
	wrongPostStart.JournalDigest = encodeDigest(testDigest("fixture-wrong-post-start-custody"))
	if _, err := store.AcceptFailure(ctx, binding, wrongPostStart); !errors.Is(err, ErrConflict) {
		t.Fatalf("fixture wrong post-start custody=%v, want conflict", err)
	}
	if _, err := store.AcceptFailure(ctx, binding, postStart); err != nil {
		t.Fatalf("fixture post-start failure: %v", err)
	}
}

func TestStoreAuthorsTargetsAndPersistsBoundResultReceipt(t *testing.T) {
	ctx := context.Background()
	harness := startTapSchema(t)
	ownerID, ownerSessionID := seedTapOwner(ctx, t, harness)
	endpointID, keyID, deviceSessionID := seedTapEndpoint(ctx, t, harness, ownerID)
	policyDigest := seedTapPolicy(ctx, t, harness, endpointID, ownerID)
	auditRecorder, err := NewPostgresAuditRecorder(audit.NewPostgresAppender())
	if err != nil {
		t.Fatal(err)
	}
	store := NewStore(harness.ApplicationPool(), auditRecorder, 16)
	idempotency, fingerprint := testDigest("tap-create-idempotency"), testDigest("tap-create-fingerprint")

	created, err := store.Create(ctx, CreateInput{
		OwnerUserID: ownerID, SessionID: ownerSessionID,
		IdempotencyDigest: idempotency, RequestFingerprint: fingerprint,
		TapName: "owner/tools", GitRemoteURL: "https://git.example.com/owner/tools.git",
		TargetEndpointIDs: []string{endpointID},
	})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if created.CredentialHandoff != CredentialHandoff || created.ConnectionTrust != ConnectionTrust || len(created.Targets) != 1 || created.Targets[0].TargetBinding.EndpointID != endpointID {
		t.Fatalf("Create() = %#v", created)
	}
	replayed, err := store.Create(ctx, CreateInput{
		OwnerUserID: ownerID, SessionID: ownerSessionID,
		IdempotencyDigest: idempotency, RequestFingerprint: fingerprint,
		TapName: "owner/tools", GitRemoteURL: "https://git.example.com/owner/tools.git",
		TargetEndpointIDs: []string{endpointID},
	})
	if err != nil || !replayed.Replayed || replayed.ID != created.ID {
		t.Fatalf("Create() replay = %#v, %v", replayed, err)
	}
	binding := DeviceBinding{EndpointID: endpointID, KeyID: keyID, SessionID: deviceSessionID}
	offer, err := store.NextOffer(ctx, binding)
	if err != nil || !protocol.VerifyTapOperationOfferDigestV1(offer) || offer.OperationID != created.ID || offer.TargetBinding.EndpointID != endpointID || offer.Tap.Name != created.TapName || offer.Tap.GitRemoteURL != created.GitRemoteURL || offer.Tap.ConnectionTrust != protocol.TapConnectionTrustV1SystemPKISameOrigin || offer.Tap.CredentialHandoff != protocol.TapCredentialHandoffV1None {
		t.Fatalf("NextOffer() = %#v, %v", offer, err)
	}
	replayedOffer, err := store.NextOffer(ctx, binding)
	if err != nil || replayedOffer != offer {
		t.Fatalf("NextOffer() replay = %#v, %v", replayedOffer, err)
	}
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE tap_operation_delivery_attempts SET offered_at=clock_timestamp()-interval '2 minutes',lease_expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, offer.DeliveryAttemptID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.NextOffer(ctx, binding); !errors.Is(err, ErrNotFound) {
		t.Fatalf("NextOffer() expired lease error = %v, want %v", err, ErrNotFound)
	}
	retriedOffer, err := store.NextOffer(ctx, binding)
	if err != nil || retriedOffer.DeliveryAttemptID == offer.DeliveryAttemptID || !protocol.VerifyTapOperationOfferDigestV1(retriedOffer) {
		t.Fatalf("NextOffer() retry = %#v, %v", retriedOffer, err)
	}
	offer = retriedOffer
	ack := protocol.OperationAcknowledgementRequestV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationAcknowledgementRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest, JournalDigest: encodeDigest(testDigest("tap-journal")), AcknowledgedAt: 1}
	if _, err := store.Acknowledge(ctx, binding, ack); err != nil {
		t.Fatalf("Acknowledge() = %v", err)
	}
	start := protocol.OperationStartRequestV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationStartRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest, JournalDigest: ack.JournalDigest, PolicyIdentity: offer.PolicyIdentity, PreStateDigest: encodeDigest(testDigest("tap-pre-state")), RequestedAt: 2}
	if _, err := store.Start(ctx, binding, start); err != nil {
		t.Fatalf("Start() = %v", err)
	}
	// Regression: catches a post-start failure that carries a journal from a different attempt.
	wrongFailure := protocol.OperationFailureRequestV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationFailureRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest, JournalDigest: encodeDigest(testDigest("wrong-post-start-journal")), Stage: "post-start", FailureReason: "authoritative-state-unavailable", FailedAt: 3}
	if _, err := store.AcceptFailure(ctx, binding, wrongFailure); !errors.Is(err, ErrConflict) {
		t.Fatalf("AcceptFailure() journal mismatch error = %v, want %v", err, ErrConflict)
	}
	groupID, membershipDigest := seedTapGroup(ctx, t, harness, ownerID, endpointID)
	groupService := groups.NewService(harness.ApplicationPool(), groups.Limits{})
	authoring, err := NewAuthoringService(store, groupService)
	if err != nil {
		t.Fatal(err)
	}
	groupCreated, err := authoring.Create(ctx, AuthorInput{
		OwnerUserID: ownerID, SessionID: ownerSessionID,
		IdempotencyDigest: testDigest("tap-group-idempotency"), RequestFingerprint: testDigest("tap-group-fingerprint"),
		TapName: "owner/group-tools", GitRemoteURL: "https://git.example.com/owner/group-tools.git",
		TargetGroup: &GroupTarget{GroupID: groupID, Revision: 1},
	})
	if err != nil || groupCreated.Group == nil || groupCreated.Group.GroupID != groupID || groupCreated.Group.MembershipDigest != encodeDigest(membershipDigest) || len(groupCreated.Targets) != 1 {
		t.Fatalf("CreateResolved() = %#v, %v", groupCreated, err)
	}
	attemptID, offerDigest := offer.DeliveryAttemptID, mustTapDigest(t, offer.OfferDigest)
	reportDigest := testDigest("tap-containment-report")
	postDigest := encodeDigest(testDigest("tap-post-state"))
	planBytes, err := protocol.BuildHomebrewDependencyPlanBytesV3(protocol.HomebrewPolicyOperationV1TapAdd, protocol.HomebrewDependencyPlanTargetV1{Kind: protocol.HomebrewDependencyPlanTargetKindV1Tap, Identity: "owner/tools"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	planDigest := sha256.Sum256(planBytes)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO homebrew_containment_reports(device_id,execution_id,request_digest,operation,target_kind,target_identity,effective_revision,authenticated_envelope_digest,plan_digest,pre_state_digest,post_state_digest,outcome,compliance_status,accepted_at)
		VALUES($1,$2,$3,'tap-add','tap','owner/tools',1,$4,$5,$6,$7,'executed-contained','compliant',clock_timestamp())`, endpointID, created.ID, reportDigest, encodeDigest(policyDigest), encodeDigest(planDigest[:]), encodeDigest(testDigest("tap-pre-state")), postDigest); err != nil {
		t.Fatalf("seed tap containment report: %v", err)
	}
	empty := sha256.Sum256(nil)
	result := protocol.OperationResultV1{
		OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationResultV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
		OperationID:     created.ID, DeliveryAttemptID: attemptID, OfferDigest: encodeDigest(offerDigest),
		JournalDigest: encodeDigest(testDigest("tap-journal")), PostStateDigest: &postDigest,
		ContainmentReportDigest: encodeDigest(reportDigest),
		OutputManifest: protocol.OperationOutputManifestV1{
			OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationOutputManifestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
			Disposition:     "not-captured", ChunkDigests: []string{}, AggregateDigest: encodeDigest(empty[:]),
		},
		CompletedAt: uint64(time.Now().Unix()), // #nosec G115 -- test wall clock is positive.
	}
	// Regression: catches a result that accepts a start-unbound journal or containment pre-state.
	wrongResult := result
	wrongResult.JournalDigest = encodeDigest(testDigest("wrong-result-journal"))
	if _, err := store.AcceptResult(ctx, binding, wrongResult); !errors.Is(err, ErrConflict) {
		t.Fatalf("AcceptResult() journal mismatch error = %v, want %v", err, ErrConflict)
	}
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE homebrew_containment_reports SET pre_state_digest=$3 WHERE device_id=$1 AND execution_id=$2`, endpointID, created.ID, encodeDigest(testDigest("wrong-report-pre-state"))); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AcceptResult(ctx, binding, result); !errors.Is(err, ErrConflict) {
		t.Fatalf("AcceptResult() pre-state mismatch error = %v, want %v", err, ErrConflict)
	}
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE homebrew_containment_reports SET pre_state_digest=$3 WHERE device_id=$1 AND execution_id=$2`, endpointID, created.ID, start.PreStateDigest); err != nil {
		t.Fatal(err)
	}
	// Regression: catches result ingress that trusts a report-supplied plan rather than the server's V3 plan.
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE homebrew_containment_reports SET plan_digest=$3 WHERE device_id=$1 AND execution_id=$2`, endpointID, created.ID, encodeDigest(testDigest("wrong-report-plan"))); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AcceptResult(ctx, binding, result); !errors.Is(err, ErrConflict) {
		t.Fatalf("AcceptResult() plan mismatch error = %v, want %v", err, ErrConflict)
	}
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE homebrew_containment_reports SET plan_digest=$3 WHERE device_id=$1 AND execution_id=$2`, endpointID, created.ID, encodeDigest(planDigest[:])); err != nil {
		t.Fatal(err)
	}
	// Regression: catches containment evidence accepted at or before the committed server start.
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE homebrew_containment_reports SET accepted_at=(SELECT started_at FROM tap_operation_starts WHERE delivery_attempt_id=$3) WHERE device_id=$1 AND execution_id=$2`, endpointID, created.ID, attemptID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AcceptResult(ctx, binding, result); !errors.Is(err, ErrConflict) {
		t.Fatalf("AcceptResult() pre-start evidence error = %v, want %v", err, ErrConflict)
	}
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE homebrew_containment_reports SET accepted_at=clock_timestamp() WHERE device_id=$1 AND execution_id=$2`, endpointID, created.ID); err != nil {
		t.Fatal(err)
	}
	receipt, err := store.AcceptResult(ctx, binding, result)
	if err != nil || receipt.TargetState != "succeeded" {
		t.Fatalf("AcceptResult() = %#v, %v", receipt, err)
	}
	replayedReceipt, err := store.AcceptResult(ctx, binding, result)
	if err != nil || replayedReceipt != receipt {
		t.Fatalf("AcceptResult() replay = %#v, %v", replayedReceipt, err)
	}
	result.JournalDigest = encodeDigest(testDigest("unequal-tap-journal"))
	if _, err := store.AcceptResult(ctx, binding, result); !errors.Is(err, ErrConflict) {
		t.Fatalf("unequal result replay error = %v, want %v", err, ErrConflict)
	}

	var targetState, receiptState string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT target.state,receipt.terminal_state FROM tap_operation_targets target JOIN tap_operation_result_receipts receipt USING(operation_id,endpoint_id) WHERE target.operation_id=$1 AND target.endpoint_id=$2`, created.ID, endpointID).Scan(&targetState, &receiptState); err != nil {
		t.Fatalf("read persisted tap receipt: %v", err)
	}
	if targetState != "succeeded" || receiptState != "succeeded" {
		t.Fatalf("persisted states target=%q receipt=%q", targetState, receiptState)
	}
	var createdAudits, terminalAudits int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT
		count(*) FILTER (WHERE event_type='operation.created' AND actor_user_id=$1 AND subject_id=$2),
		count(*) FILTER (WHERE event_type='operation.target.terminal' AND subject_id=$3 AND data->>'operationId'=$2::text)
		FROM audit_events`, ownerID, created.ID, endpointID).Scan(&createdAudits, &terminalAudits); err != nil {
		t.Fatalf("read production tap audit: %v", err)
	}
	if createdAudits != 1 || terminalAudits != 1 {
		t.Fatalf("tap audits created=%d terminal=%d", createdAudits, terminalAudits)
	}
}

// Regression: catches a start that accepts a different acknowledgement journal, stale authority, or stale selected policy.
func TestStartBindsAcknowledgedJournal(t *testing.T) {
	ctx := context.Background()
	harness := startTapSchema(t)
	ownerID, ownerSessionID := seedTapOwner(ctx, t, harness)
	endpointID, keyID, deviceSessionID := seedTapEndpoint(ctx, t, harness, ownerID)
	_ = seedTapPolicy(ctx, t, harness, endpointID, ownerID)
	auditRecorder, err := NewPostgresAuditRecorder(audit.NewPostgresAppender())
	if err != nil {
		t.Fatal(err)
	}
	store := NewStore(harness.ApplicationPool(), auditRecorder, 16)
	created, err := store.Create(ctx, CreateInput{
		OwnerUserID: ownerID, SessionID: ownerSessionID,
		IdempotencyDigest: testDigest("start-binding-idempotency"), RequestFingerprint: testDigest("start-binding-fingerprint"),
		TapName: "owner/tools", GitRemoteURL: "https://git.example.com/owner/tools.git", TargetEndpointIDs: []string{endpointID},
	})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	binding := DeviceBinding{EndpointID: endpointID, KeyID: keyID, SessionID: deviceSessionID}
	offer, err := store.NextOffer(ctx, binding)
	if err != nil {
		t.Fatalf("NextOffer() error = %v", err)
	}
	ack := protocol.OperationAcknowledgementRequestV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationAcknowledgementRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest, JournalDigest: encodeDigest(testDigest("acknowledged-journal")), AcknowledgedAt: 1}
	if _, err := store.Acknowledge(ctx, binding, ack); err != nil {
		t.Fatalf("Acknowledge() error = %v", err)
	}
	start := protocol.OperationStartRequestV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationStartRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest, JournalDigest: encodeDigest(testDigest("different-start-journal")), PolicyIdentity: offer.PolicyIdentity, PreStateDigest: encodeDigest(testDigest("start-pre-state")), RequestedAt: 2}
	if _, err := store.Start(ctx, binding, start); !errors.Is(err, ErrConflict) {
		t.Fatalf("Start() journal mismatch error = %v, want %v", err, ErrConflict)
	}
	start.JournalDigest = ack.JournalDigest
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE managed_endpoints SET authority_version=authority_version+1 WHERE id=$1`, endpointID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Start(ctx, binding, start); !errors.Is(err, ErrConflict) {
		t.Fatalf("Start() stale authority error = %v, want %v", err, ErrConflict)
	}
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE managed_endpoints SET authority_version=authority_version-1 WHERE id=$1`, endpointID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO policy_effective_bundles(device_id,effective_revision,baseline_revision,signing_epoch,issued_at,canonical_payload_digest,authenticated_envelope_digest,transport,transport_digest)
		SELECT device_id,effective_revision+1,baseline_revision,signing_epoch,clock_timestamp(),canonical_payload_digest,$2,transport,$3 FROM policy_effective_bundles WHERE device_id=$1 AND effective_revision=1`, endpointID, testDigest("newly-selected-policy"), testDigest("newly-selected-transport")); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Start(ctx, binding, start); !errors.Is(err, ErrConflict) {
		t.Fatalf("Start() stale selected policy error = %v, want %v", err, ErrConflict)
	}
	if created.ID == "" {
		t.Fatal("created tap operation has empty ID")
	}
}

// Regression: catches an offered-state prelaunch refusal that incorrectly requires
// acknowledgement, or creates an acknowledgement/start row as a side effect.
func TestOfferedPrelaunchFailureBindsExactOfferCustodyWithoutAcknowledgement(t *testing.T) {
	ctx := context.Background()
	harness := startTapSchema(t)
	ownerID, ownerSessionID := seedTapOwner(ctx, t, harness)
	endpointID, keyID, deviceSessionID := seedTapEndpoint(ctx, t, harness, ownerID)
	_ = seedTapPolicy(ctx, t, harness, endpointID, ownerID)
	auditRecorder, err := NewPostgresAuditRecorder(audit.NewPostgresAppender())
	if err != nil {
		t.Fatal(err)
	}
	store := NewStore(harness.ApplicationPool(), auditRecorder, 16)
	created, err := store.Create(ctx, CreateInput{OwnerUserID: ownerID, SessionID: ownerSessionID, IdempotencyDigest: testDigest("direct-failure-idempotency"), RequestFingerprint: testDigest("direct-failure-fingerprint"), TapName: "owner/tools", GitRemoteURL: "https://git.example.com/owner/tools.git", TargetEndpointIDs: []string{endpointID}})
	if err != nil {
		t.Fatal(err)
	}
	binding := DeviceBinding{EndpointID: endpointID, KeyID: keyID, SessionID: deviceSessionID}
	offer, err := store.NextOffer(ctx, binding)
	if err != nil {
		t.Fatal(err)
	}
	var exactOffer []byte
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT offer_json FROM tap_operation_delivery_attempts WHERE id=$1`, offer.DeliveryAttemptID).Scan(&exactOffer); err != nil {
		t.Fatal(err)
	}
	attemptID, err := uuid.Parse(offer.DeliveryAttemptID)
	if err != nil {
		t.Fatal(err)
	}
	failure := protocol.OperationFailureRequestV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationFailureRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest, JournalDigest: encodeDigest(tapCustodyDigest(attemptID, exactOffer)), Stage: "prelaunch", FailureReason: "policy-changed", FailedAt: 1}
	// Regression: catches offered-state prelaunch failure accepting a custody root not bound to exact offer bytes.
	wrongFailure := failure
	wrongFailure.JournalDigest = encodeDigest(testDigest("wrong-offered-custody"))
	if _, err := store.AcceptFailure(ctx, binding, wrongFailure); !errors.Is(err, ErrConflict) {
		t.Fatalf("wrong offered custody error = %v, want %v", err, ErrConflict)
	}
	if _, err := store.AcceptFailure(ctx, binding, failure); err != nil {
		t.Fatalf("AcceptFailure() = %v", err)
	}
	var targetState string
	var acknowledgements, starts int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT state FROM tap_operation_targets WHERE operation_id=$1 AND endpoint_id=$2`, created.ID, endpointID).Scan(&targetState); err != nil {
		t.Fatal(err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM tap_operation_acknowledgements WHERE delivery_attempt_id=$1), (SELECT count(*) FROM tap_operation_starts WHERE delivery_attempt_id=$1)`, offer.DeliveryAttemptID).Scan(&acknowledgements, &starts); err != nil {
		t.Fatal(err)
	}
	if targetState != "failed" || acknowledgements != 0 || starts != 0 {
		t.Fatalf("direct prelaunch state=%q acknowledgements=%d starts=%d", targetState, acknowledgements, starts)
	}
}

func prepareTapOffer(ctx context.Context, t *testing.T, harness *testdb.Harness) (*Store, DeviceBinding, protocol.TapOperationOfferV1) {
	t.Helper()
	ownerID, ownerSessionID := seedTapOwner(ctx, t, harness)
	endpointID, keyID, deviceSessionID := seedTapEndpoint(ctx, t, harness, ownerID)
	_ = seedTapPolicy(ctx, t, harness, endpointID, ownerID)
	auditRecorder, err := NewPostgresAuditRecorder(audit.NewPostgresAppender())
	if err != nil {
		t.Fatal(err)
	}
	store := NewStore(harness.ApplicationPool(), auditRecorder, 16)
	if _, err := store.Create(ctx, CreateInput{OwnerUserID: ownerID, SessionID: ownerSessionID, IdempotencyDigest: testDigest("prepared-idempotency"), RequestFingerprint: testDigest("prepared-fingerprint"), TapName: "owner/tools", GitRemoteURL: "https://git.example.com/owner/tools.git", TargetEndpointIDs: []string{endpointID}}); err != nil {
		t.Fatal(err)
	}
	binding := DeviceBinding{EndpointID: endpointID, KeyID: keyID, SessionID: deviceSessionID}
	offer, err := store.NextOffer(ctx, binding)
	if err != nil {
		t.Fatal(err)
	}
	return store, binding, offer
}

// A tap whose attempts keep lapsing ends, as a package operation does.
func TestTapOperationEndsAfterTheMaximumDeliveryAttempts(t *testing.T) {
	ctx := t.Context()
	harness := startTapSchema(t)
	store, binding, offer := prepareTapOffer(ctx, t, harness)
	for attempt := 1; ; attempt++ {
		if _, err := harness.AdminPool().Exec(ctx, `UPDATE tap_operation_delivery_attempts SET offered_at=clock_timestamp()-interval '3 minutes',lease_expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, offer.DeliveryAttemptID); err != nil {
			t.Fatal(err)
		}
		if _, err := store.NextOffer(ctx, binding); !errors.Is(err, ErrNotFound) {
			t.Fatalf("attempt %d lapsed poll error = %v", attempt, err)
		}
		if attempt == int(protocol.OperationTransportMaximumDeliveryAttempts) {
			break
		}
		next, err := store.NextOffer(ctx, binding)
		if err != nil {
			t.Fatalf("attempt %d was not retried: %v", attempt, err)
		}
		offer = next
	}
	if _, err := store.NextOffer(ctx, binding); !errors.Is(err, ErrNotFound) {
		t.Fatalf("tap was offered after its last attempt: %v", err)
	}
	var state string
	if err := harness.AdminPool().QueryRow(ctx, `SELECT state FROM tap_operation_targets WHERE operation_id=$1 AND endpoint_id=$2`, offer.OperationID, binding.EndpointID).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != "failed" {
		t.Fatalf("tap target state = %q", state)
	}
}

// A statement the database could not run judged nothing, so the agent keeps
// its report. It is not a refusal.
func TestTapReportsAnswerUnavailableWhenTheDatabaseFails(t *testing.T) {
	ctx := t.Context()
	harness := startTapSchema(t)
	store, binding, offer := prepareTapOffer(ctx, t, harness)
	attemptID, err := uuid.Parse(offer.DeliveryAttemptID)
	if err != nil {
		t.Fatal(err)
	}
	var exactOffer []byte
	if err := harness.AdminPool().QueryRow(ctx, `SELECT offer_json FROM tap_operation_delivery_attempts WHERE id=$1`, attemptID).Scan(&exactOffer); err != nil {
		t.Fatal(err)
	}
	failure := protocol.OperationFailureRequestV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationFailureRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest, JournalDigest: encodeDigest(tapCustodyDigest(attemptID, exactOffer)), Stage: "prelaunch", FailureReason: "policy-changed", FailedAt: 1}
	for _, fault := range []struct{ name, revoke, grant string }{
		{"attempt read", `REVOKE SELECT ON tap_operation_delivery_attempts FROM brewmdm_app`, `GRANT SELECT ON tap_operation_delivery_attempts TO brewmdm_app`},
		{"receipt write", `REVOKE INSERT ON tap_operation_failure_receipts FROM brewmdm_app`, `GRANT INSERT ON tap_operation_failure_receipts TO brewmdm_app`},
	} {
		if _, err := harness.AdminPool().Exec(ctx, fault.revoke); err != nil {
			t.Fatal(err)
		}
		if _, err := store.AcceptFailure(ctx, binding, failure); !errors.Is(err, ErrUnavailable) {
			t.Errorf("%s error = %v, want %v", fault.name, err, ErrUnavailable)
		}
		if _, err := harness.AdminPool().Exec(ctx, fault.grant); err != nil {
			t.Fatal(err)
		}
	}
}

func startTapSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	entries, err := os.ReadDir("../../db/schema")
	if err != nil {
		t.Fatal(err)
	}
	files := fstest.MapFS{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		content, err := os.ReadFile("../../db/schema/" + entry.Name()) // #nosec G304 -- test-owned schema directory.
		if err != nil {
			t.Fatal(err)
		}
		files[entry.Name()] = &fstest.MapFile{Data: content, Mode: fs.FileMode(0o600)}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}

func seedTapFixtureEndpoint(ctx context.Context, t *testing.T, harness *testdb.Harness, ownerID, offerRaw string) DeviceBinding {
	t.Helper()
	offer, err := protocol.DecodeTapOperationOfferV1([]byte(offerRaw))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES($1,$2,'test','active',$3,clock_timestamp(),'macos','/opt/homebrew');
		UPDATE managed_endpoints SET authority_version=$4 WHERE id=$1;
		INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at) VALUES($5,$1,1,$6,'active',clock_timestamp());
		INSERT INTO device_authentication_challenges(id,device_id,key_id,challenge_digest,body_digest,purpose,status,issued_at,expires_at) VALUES($7,$1,$5,$8,$9,'device-session','consumed',clock_timestamp(),clock_timestamp()+interval '1 hour');
		INSERT INTO device_sessions(id,device_id,key_id,authentication_challenge_id,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($10,$1,$5,$7,$11,'active',clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, pgx.QueryExecModeSimpleProtocol, offer.TargetBinding.EndpointID, offer.TargetBinding.EndpointID, ownerID, offer.TargetBinding.AuthorityVersion, offer.TargetBinding.DeviceKeyID, []byte("fixture-device-key"), uuid.New(), testDigest("fixture-challenge"), testDigest("fixture-body"), uuid.New(), testDigest("fixture-session")); err != nil {
		t.Fatal(err)
	}
	var sessionID string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT id::text FROM device_sessions WHERE device_id=$1`, offer.TargetBinding.EndpointID).Scan(&sessionID); err != nil {
		t.Fatal(err)
	}
	return DeviceBinding{EndpointID: offer.TargetBinding.EndpointID, KeyID: offer.TargetBinding.DeviceKeyID, SessionID: sessionID}
}

func seedTapFixturePolicy(ctx context.Context, t *testing.T, harness *testdb.Harness, endpointID, ownerID, offerRaw string) {
	t.Helper()
	offer, err := protocol.DecodeTapOperationOfferV1([]byte(offerRaw))
	if err != nil {
		t.Fatal(err)
	}
	_ = seedTapPolicy(ctx, t, harness, endpointID, ownerID)
	policyDigest, err := decodeDigest(offer.PolicyIdentity.AuthenticatedEnvelopeDigest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO policy_effective_bundles(device_id,effective_revision,baseline_revision,signing_epoch,issued_at,canonical_payload_digest,authenticated_envelope_digest,transport,transport_digest)
		SELECT device_id,$2,baseline_revision,signing_epoch,clock_timestamp(),canonical_payload_digest,$3,transport,transport_digest FROM policy_effective_bundles WHERE device_id=$1 AND effective_revision=1`, endpointID, offer.PolicyIdentity.EffectiveRevision, policyDigest); err != nil {
		t.Fatal(err)
	}
}

func seedTapFixtureAttempt(ctx context.Context, t *testing.T, harness *testdb.Harness, ownerID, offerRaw string) {
	t.Helper()
	offer, err := protocol.DecodeTapOperationOfferV1([]byte(offerRaw))
	if err != nil {
		t.Fatal(err)
	}
	offerDigest, err := decodeDigest(offer.OfferDigest)
	if err != nil {
		t.Fatal(err)
	}
	policyDigest, err := decodeDigest(offer.PolicyIdentity.AuthenticatedEnvelopeDigest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO tap_operations(id,tap_name,git_remote_url,connection_trust,credential_handoff,target_snapshot_digest,target_snapshot_json,created_by_user_id,created_at,request_digest,request_json) VALUES($1,$2,$3,$4,$5,$6,$7,$8,clock_timestamp(),$9,$10);
		INSERT INTO tap_operation_targets(operation_id,endpoint_id,active_key_id,active_key_fingerprint,authority_version,policy_effective_revision,policy_envelope_digest,state,current_delivery_attempt_id,created_at) VALUES($1,$11,$12,$13,$14,$15,$16,'queued',NULL,clock_timestamp());
		INSERT INTO tap_operation_delivery_attempts(id,operation_id,endpoint_id,offer_digest,offer_json,state,offered_at,lease_expires_at) VALUES($17,$1,$11,$18,$19,'offered',clock_timestamp(),clock_timestamp()+interval '1 hour');
		UPDATE tap_operation_targets SET state='offered',current_delivery_attempt_id=$17 WHERE operation_id=$1 AND endpoint_id=$11`, pgx.QueryExecModeSimpleProtocol, offer.OperationID, offer.Tap.Name, offer.Tap.GitRemoteURL, offer.Tap.ConnectionTrust, offer.Tap.CredentialHandoff, testDigest("fixture-target-snapshot"), []byte("fixture-target-snapshot"), ownerID, testDigest("fixture-request-"+offer.OperationID), []byte("fixture-request"), offer.TargetBinding.EndpointID, offer.TargetBinding.DeviceKeyID, []byte("fixture-key-fingerprint"), offer.TargetBinding.AuthorityVersion, offer.PolicyIdentity.EffectiveRevision, policyDigest, offer.DeliveryAttemptID, offerDigest, []byte(offerRaw)); err != nil {
		t.Fatal(err)
	}
}

func insertTapFixtureReport(ctx context.Context, t *testing.T, harness *testdb.Harness, endpointID string, report protocol.HomebrewContainmentReportV1, acceptedAt uint64) {
	t.Helper()
	digest, err := protocol.HashHomebrewContainmentReportV1(report)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO homebrew_containment_reports(device_id,execution_id,request_digest,operation,target_kind,target_identity,effective_revision,authenticated_envelope_digest,plan_digest,pre_state_digest,post_state_digest,outcome,compliance_status,accepted_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,'compliant',to_timestamp($13))`, endpointID, report.ExecutionID, digest[:], report.Operation, report.Target.Kind, report.Target.Identity, report.EffectiveRevision, report.AuthenticatedEnvelopeDigest, report.PlanDigest, report.PreStateDigest, report.PostStateDigest, report.Outcome, int64(acceptedAt)); err != nil { //nolint:gosec // fixture timestamps are protocol-validated unsigned seconds within the signed database range
		t.Fatal(err)
	}
}

func cloneTapFixtureOffer(t *testing.T, raw string) string {
	t.Helper()
	offer, err := protocol.DecodeTapOperationOfferV1([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	clone, err := protocol.BuildTapOperationOfferV1(protocol.TapOperationOfferDraftV1{OperationID: uuid.NewString(), DeliveryAttemptID: uuid.NewString(), RequestDigest: offer.RequestDigest, TargetBinding: offer.TargetBinding, Tap: offer.Tap, PolicyIdentity: offer.PolicyIdentity, OfferedAt: offer.OfferedAt, LeaseExpiresAt: offer.LeaseExpiresAt})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(clone)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

func seedTapOwner(ctx context.Context, t *testing.T, harness *testdb.Harness) (string, string) {
	t.Helper()
	var userID, sessionID string
	if err := harness.ApplicationPool().QueryRow(ctx, `WITH person AS (INSERT INTO users(state) VALUES ('active') RETURNING id),
		user_record AS (
			INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person RETURNING user_id AS id
	) INSERT INTO sessions(user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at)
		SELECT id,'general',$1,$2,clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour' FROM user_record
		RETURNING user_id::text,id::text`, testDigest("tap-owner-token"), testDigest("tap-owner-csrf")).Scan(&userID, &sessionID); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(ctx, t, harness.ApplicationPool(), sessionID)
	return userID, sessionID
}

func seedTapEndpoint(ctx context.Context, t *testing.T, harness *testdb.Harness, ownerID string) (string, string, string) {
	t.Helper()
	endpointID, keyID, challengeID, sessionID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES($1,$2,'test','active',$3,clock_timestamp(),'macos','/opt/homebrew');
		INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at) VALUES($4,$1,1,$5,'active',clock_timestamp());
		INSERT INTO device_authentication_challenges(id,device_id,key_id,challenge_digest,body_digest,purpose,status,issued_at,expires_at) VALUES($6,$1,$4,$7,$8,'device-session','consumed',clock_timestamp(),clock_timestamp()+interval '1 hour');
		INSERT INTO device_sessions(id,device_id,key_id,authentication_challenge_id,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($9,$1,$4,$6,$10,'active',clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, pgx.QueryExecModeSimpleProtocol, endpointID, endpointID.String(), ownerID, keyID, []byte("tap-device-public-key"), challengeID, testDigest("tap-challenge"), testDigest("tap-body"), sessionID, testDigest("tap-device-session")); err != nil {
		t.Fatal(err)
	}
	return endpointID.String(), keyID.String(), sessionID.String()
}

func seedTapPolicy(ctx context.Context, t *testing.T, harness *testdb.Harness, endpointID, ownerID string) []byte {
	t.Helper()
	publicKey := make([]byte, 65)
	publicKey[0] = 4
	baselineID := uuid.New()
	envelope := testDigest("tap-policy-envelope")
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO policy_signing_roots(epoch,instance_id,public_key,public_key_fingerprint,wrapping_key_version,nonce,ciphertext,tag,state,created_at)
		SELECT 1,instance_id,$1,$2,1,$3,$4,$5,'active',clock_timestamp() FROM brewmdm_instance_identity WHERE singleton;
		INSERT INTO policy_baselines(id,revision,activated_by_owner_user_id,activated_at,signing_epoch,canonical_payload,canonical_payload_digest) VALUES($6,1,$7,clock_timestamp(),1,$8,$9);
		INSERT INTO policy_effective_bundles(device_id,effective_revision,baseline_revision,signing_epoch,issued_at,canonical_payload_digest,authenticated_envelope_digest,transport,transport_digest) VALUES($10,1,1,1,clock_timestamp(),$11,$12,$13,$14);
		UPDATE policy_state SET current_baseline_revision=1,active_signing_epoch=1 WHERE singleton`, pgx.QueryExecModeSimpleProtocol, publicKey, testDigest("tap-root"), make([]byte, 12), make([]byte, 32), make([]byte, 16), baselineID, ownerID, []byte("policy"), testDigest("tap-baseline"), endpointID, testDigest("tap-effective"), envelope, []byte("transport"), testDigest("tap-transport")); err != nil {
		t.Fatal(err)
	}
	return envelope
}

func seedTapGroup(ctx context.Context, t *testing.T, harness *testdb.Harness, ownerID, endpointID string) (string, []byte) {
	t.Helper()
	groupID := uuid.New()
	digest := testDigest("tap-group-membership")
	tx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Tap targets',1,$2,clock_timestamp(),clock_timestamp());
		INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,'Tap targets',$3,$2,clock_timestamp());
		INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$4)`, pgx.QueryExecModeSimpleProtocol, groupID, ownerID, digest, endpointID); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return groupID.String(), digest
}

func testDigest(value string) []byte {
	digest := sha256.Sum256([]byte(value + strconv.Itoa(len(value))))
	return digest[:]
}

func mustTapDigest(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := decodeDigest(value)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

func TestCreateRefusesALinuxTarget(t *testing.T) {
	ctx := context.Background()
	harness := startTapSchema(t)
	ownerID, ownerSessionID := seedTapOwner(ctx, t, harness)
	endpointID, _, _ := seedTapEndpoint(ctx, t, harness, ownerID)
	seedTapPolicy(ctx, t, harness, endpointID, ownerID)
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE managed_endpoints SET platform='linux', homebrew_prefix='/home/linuxbrew/.linuxbrew' WHERE id=$1`, endpointID); err != nil {
		t.Fatal(err)
	}
	auditRecorder, err := NewPostgresAuditRecorder(audit.NewPostgresAppender())
	if err != nil {
		t.Fatal(err)
	}
	_, err = NewStore(harness.ApplicationPool(), auditRecorder, 16).Create(ctx, CreateInput{
		OwnerUserID: ownerID, SessionID: ownerSessionID,
		IdempotencyDigest: testDigest("tap-linux-idempotency"), RequestFingerprint: testDigest("tap-linux-fingerprint"),
		TapName: "owner/tools", GitRemoteURL: "https://git.example.com/owner/tools.git",
		TargetEndpointIDs: []string{endpointID},
	})
	if !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "Linux") {
		t.Fatalf("Create() on a Linux device error = %v, want a conflict naming Linux", err)
	}
}

func TestTapRetryFollowsRequesterAccess(t *testing.T) {
	ctx := t.Context()
	h := startTapSchema(t)
	s, binding, offer := prepareTapOffer(ctx, t, h)
	if _, err := h.AdminPool().Exec(ctx, `WITH ended AS (UPDATE access_assignments SET role='auditor' WHERE user_id=(SELECT created_by_user_id FROM tap_operations WHERE id=$1))
 UPDATE tap_operation_delivery_attempts SET offered_at=now()-interval '3 minutes',lease_expires_at=now()-interval '1 second' WHERE id=$2`, offer.OperationID, offer.DeliveryAttemptID); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := s.NextOffer(ctx, binding); !errors.Is(err, ErrNotFound) {
			t.Fatalf("retry: %v", err)
		}
	}
	if _, err := h.AdminPool().Exec(ctx, `UPDATE access_assignments SET role='owner' WHERE user_id=(SELECT created_by_user_id FROM tap_operations WHERE id=$1)`, offer.OperationID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.NextOffer(ctx, binding); !errors.Is(err, ErrNotFound) {
		t.Fatalf("closed request came back: %v", err)
	}
}

func TestTapDeliveryAccessAtLeaseExpiry(t *testing.T) {
	for _, change := range []string{"software", "scope", "legacyKnown", "legacyNew", "legacyUnsent", "legacyClosed"} {
		t.Run(change, func(t *testing.T) {
			ctx := t.Context()
			h := startTapSchema(t)
			s, binding, offer := prepareTapOffer(ctx, t, h)
			exec := func(sql string, args ...any) {
				t.Helper()
				if _, err := h.AdminPool().Exec(ctx, sql, args...); err != nil {
					t.Fatal(err)
				}
			}
			exec(`UPDATE access_assignments SET role='operator' WHERE user_id=(SELECT created_by_user_id FROM tap_operations WHERE id=$1)`, offer.OperationID)
			switch change {
			case "scope":
				var user string
				if err := h.ApplicationPool().QueryRow(ctx, `SELECT created_by_user_id::text FROM tap_operations WHERE id=$1`, offer.OperationID).Scan(&user); err != nil {
					t.Fatal(err)
				}
				limitTapUser(t, h, user)
			case "legacyKnown", "legacyNew", "legacyUnsent", "legacyClosed":
				exec(`UPDATE tap_operations SET requires_software_manage=NULL WHERE id=$1`, offer.OperationID)
				if change != "legacyNew" {
					// The queue orders equal states by UUID. Keep the synthetic
					// approval behind the real request when its lease lapses.
					prior := uuid.Max
					exec(`INSERT INTO tap_operations(id,tap_name,git_remote_url,connection_trust,credential_handoff,target_snapshot_digest,target_snapshot_json,request_digest,request_json,created_by_user_id,created_at)
 SELECT $2,tap_name,git_remote_url,connection_trust,credential_handoff,target_snapshot_digest,target_snapshot_json,sha256(request_digest),request_json,created_by_user_id,created_at-interval '1 minute' FROM tap_operations WHERE id=$1`, offer.OperationID, prior)
					exec(`INSERT INTO tap_operation_targets(operation_id,endpoint_id,active_key_id,active_key_fingerprint,authority_version,policy_effective_revision,policy_envelope_digest,state,created_at)
 SELECT $2,endpoint_id,active_key_id,active_key_fingerprint,authority_version,policy_effective_revision,policy_envelope_digest,'queued',created_at-interval '1 minute' FROM tap_operation_targets WHERE operation_id=$1`, offer.OperationID, prior)
					if change == "legacyClosed" {
						exec(`UPDATE tap_operation_targets SET state='failed',terminal_at=now(),terminal_disposition='failed',closed_reason='requester-ended' WHERE operation_id=$1`, prior)
					}
					if change == "legacyKnown" {
						exec(`INSERT INTO tap_operation_delivery_attempts(id,operation_id,endpoint_id,offer_digest,offer_json,state,offered_at,lease_expires_at,completed_at)
 SELECT gen_random_uuid(),$2,endpoint_id,offer_digest,offer_json,'completed',offered_at-interval '6 minutes',offered_at-interval '4 minutes',offered_at-interval '5 minutes' FROM tap_operation_delivery_attempts WHERE operation_id=$1`, offer.OperationID, prior)
						exec(`UPDATE tap_operation_targets SET state='succeeded',terminal_at=clock_timestamp(),terminal_disposition='succeeded',current_delivery_attempt_id=(SELECT id FROM tap_operation_delivery_attempts WHERE operation_id=$1) WHERE operation_id=$1`, prior)
					}

				}
			}
			exec(`UPDATE tap_operation_delivery_attempts SET offered_at=now()-interval '3 minutes',lease_expires_at=now()-interval '1 second' WHERE id=$1`, offer.DeliveryAttemptID)
			if _, err := s.NextOffer(ctx, binding); !errors.Is(err, ErrNotFound) {
				t.Fatalf("expired: %v", err)
			}
			// A prior approval applies even if the first Mac has yet to collect it.
			// The retry cannot supply its own approval or borrow one that closed.
			if change == "legacyKnown" || change == "legacyUnsent" {
				if next, err := s.NextOffer(ctx, binding); err != nil || next.OperationID != offer.OperationID {
					t.Fatalf("retry known source: same operation=%t, %v", next.OperationID == offer.OperationID, err)
				}
				return
			}
			var closed bool
			if err := h.AdminPool().QueryRow(ctx, `SELECT state='failed' AND terminal_at IS NOT NULL AND closed_reason IS NOT DISTINCT FROM 'requester-ended' FROM tap_operation_targets WHERE operation_id=$1`, offer.OperationID).Scan(&closed); err != nil || !closed {
				t.Fatalf("closure at expiry: %t %v", closed, err)
			}
			// The previous version selects only queued or offered work.
			var selectable bool
			if err := h.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT FROM tap_operation_targets WHERE operation_id=$1 AND state IN ('queued','offered'))`, offer.OperationID).Scan(&selectable); err != nil || selectable {
				t.Fatalf("older writer can select a closed tap: %v", err)
			}
		})
	}
}

func limitTapUser(t *testing.T, h *testdb.Harness, user string) {
	t.Helper()
	var owner string
	if err := h.ApplicationPool().QueryRow(t.Context(), `WITH person AS (INSERT INTO users DEFAULT VALUES RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person RETURNING user_id::text`).Scan(&owner); err != nil {
		t.Fatal(err)
	}
	testdb.AssignCustomRole(t, h, owner, user, "fleet.read", "operations.read", "operations.create", "software.manage")
	if _, err := h.ApplicationPool().Exec(t.Context(), `UPDATE access_assignments SET limited=true,set_by_user_id=$2,set_at=now() WHERE user_id=$1`, user, owner); err != nil {
		t.Fatal(err)
	}
}

func TestTapDeliveryCredentialAndOperationsList(t *testing.T) {
	ctx := t.Context()
	h := startTapSchema(t)
	user, sid := seedTapOwner(ctx, t, h)
	endpoint, key, device := seedTapEndpoint(ctx, t, h, user)
	seedTapPolicy(ctx, t, h, endpoint, user)
	token, use := uuid.New(), uuid.New()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.AdminPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at)
 VALUES($1,'taps',sha256('fixture'),$2,now(),now()+interval '1 hour')`, token, user)
	exec(`INSERT INTO api_token_scopes(token_id,scope) VALUES($1,'agent:operations')`, token)
	exec(`INSERT INTO api_token_audit_events(id,operation,actor_kind,actor_user_id,actor_token_id,subject_token_id,scopes,request_operation,occurred_at)
 VALUES($1,'use','api-token',$2,$3,$3,ARRAY['agent:operations'],'POST /api/v1/tap-operations',now())`, use, user, token)
	actor := auth.Session{UserID: user, AgentGrant: &auth.AgentGrant{TokenID: token, UseID: use, Capability: authz.SoftwareManage}}
	recorder, err := NewPostgresAuditRecorder(audit.NewPostgresAppender())
	if err != nil {
		t.Fatal(err)
	}
	s := NewStore(h.ApplicationPool(), recorder, 16)
	if _, err := s.Create(auth.WithAdmittedAgent(ctx, actor), CreateInput{OwnerUserID: user, Agent: &actor, IdempotencyDigest: testDigest("tap-create"), RequestFingerprint: testDigest("tap-request"), TapName: "owner/tools", GitRemoteURL: "https://git.example.com/owner/tools.git", TargetEndpointIDs: []string{endpoint}}); err != nil {
		t.Fatal(err)
	}
	exec(`DELETE FROM api_token_scopes WHERE token_id=$1`, token)
	if _, err := s.NextOffer(ctx, DeviceBinding{EndpointID: endpoint, KeyID: key, SessionID: device}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing scope: %v", err)
	}
	var terminal bool
	if err := h.AdminPool().QueryRow(ctx, `SELECT state='failed' AND current_delivery_attempt_id IS NULL AND terminal_at IS NOT NULL FROM tap_operation_targets WHERE endpoint_id=$1`, endpoint).Scan(&terminal); err != nil || !terminal {
		t.Fatalf("unsent closure terminal: %t %v", terminal, err)
	}
	list := command.NewStore(h.ApplicationPool())
	query := command.ListInput{OwnerUserID: user, SessionID: sid, PageItems: 10}
	page, err := list.List(ctx, query)
	if err != nil || len(page.ClosedTaps) != 1 || page.ClosedTaps[0].Reason != "requester-ended" || page.ClosedTaps[0].EndpointID != endpoint || page.ClosedTaps[0].TapName != "owner/tools" {
		t.Fatalf("tap closures=%v err=%v", page.ClosedTaps, err)
	}
	limitTapUser(t, h, user)
	if page, err := list.List(ctx, query); err != nil || len(page.ClosedTaps) != 0 {
		t.Fatalf("scope changed: closures=%v err=%v", page.ClosedTaps, err)
	}
}
