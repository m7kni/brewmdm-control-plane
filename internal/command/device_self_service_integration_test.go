package command

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/policy/policykeytest"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestDeviceSelfServiceCreatePostgres(t *testing.T) {
	t.Parallel()
	t.Run("creates one normal device-attributed operation and replays it", func(t *testing.T) {
		harness := startOperationSchema(t)
		ctx := context.Background()
		_, _, _, endpointFixture, _, token := seedLivePolicyEndpoint(ctx, t, harness)
		service := NewStore(harness.ApplicationPool())
		// The Mac's policy was issued under the key before this one.
		policykeytest.Replace(ctx, t, harness.ApplicationPool())
		input := deviceSelfServiceCreateInput(token, "create")

		created, err := service.CreateDeviceSelfService(ctx, input)
		if err != nil {
			t.Fatalf("CreateDeviceSelfService() error = %v", err)
		}
		if created.OperationID == "" || created.Replayed {
			t.Fatalf("CreateDeviceSelfService() = %#v", created)
		}

		var creatorKind, commandKind, packageKind, packageIdentity string
		var creatorUserID, creatorDeviceID pgtype.UUID
		var localUID, auditSessionID pgtype.Int8
		var requestJSON []byte
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT creator_kind, creator_user_id,
			creator_device_id, requester_local_uid, requester_audit_session_id,
			command_kind, package_kind, package_identity, request_json
			FROM operations WHERE id=$1`, created.OperationID).Scan(
			&creatorKind, &creatorUserID, &creatorDeviceID, &localUID, &auditSessionID,
			&commandKind, &packageKind, &packageIdentity, &requestJSON,
		); err != nil {
			t.Fatal(err)
		}
		if creatorKind != "device-self-service" || creatorUserID.Valid || !creatorDeviceID.Valid || uuid.UUID(creatorDeviceID.Bytes).String() != endpointFixture.endpointID ||
			!localUID.Valid || localUID.Int64 != 501 || !auditSessionID.Valid || auditSessionID.Int64 != 7 ||
			commandKind != "homebrew-install" || packageKind != "formula" || packageIdentity != "homebrew/core/sl" {
			t.Fatalf("persisted device self-service coordinates kind=%q user=%#v device=%#v uid=%#v audit=%#v command=%q package=%q/%q",
				creatorKind, creatorUserID, creatorDeviceID, localUID, auditSessionID, commandKind, packageKind, packageIdentity)
		}
		request, err := protocol.DecodeOperationRequestV1(requestJSON)
		if err != nil || request.OperationID != created.OperationID || request.Operation != protocol.HomebrewPolicyOperationV1Install ||
			request.Target != (protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/sl"}) ||
			request.Creator.Kind != "device-self-service" || request.Creator.UserID != nil || request.Creator.DeviceID == nil || *request.Creator.DeviceID != endpointFixture.endpointID ||
			request.Creator.LocalUser == nil || request.Creator.LocalUser.Kind != "local-macos-user" || request.Creator.LocalUser.UID != 501 || request.Creator.LocalUser.AuditSessionID != 7 {
			t.Fatalf("stored operation request = (%#v, %v)", request, err)
		}

		var targetCount, receiptCount, auditCount, outboxCount int
		var actorUserID, actorDeviceID pgtype.UUID
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT
			(SELECT count(*) FROM operation_targets WHERE operation_id=$1 AND endpoint_id=$2),
			(SELECT count(*) FROM operation_create_receipts WHERE operation_id=$1),
			(SELECT count(*) FROM audit_events WHERE event_type='operation.created' AND subject_id=$1),
			(SELECT count(*) FROM outbox_events WHERE topic='audit.event-recorded')`, created.OperationID, endpointFixture.endpointID).Scan(
			&targetCount, &receiptCount, &auditCount, &outboxCount,
		); err != nil {
			t.Fatal(err)
		}
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT actor_user_id, actor_device_id
			FROM audit_events WHERE event_type='operation.created' AND subject_id=$1`, created.OperationID).Scan(&actorUserID, &actorDeviceID); err != nil {
			t.Fatal(err)
		}
		if targetCount != 1 || receiptCount != 1 || auditCount != 1 || outboxCount == 0 || actorUserID.Valid || !actorDeviceID.Valid || uuid.UUID(actorDeviceID.Bytes).String() != endpointFixture.endpointID {
			t.Fatalf("effects target=%d receipt=%d audit=%d outbox=%d actorUser=%#v actorDevice=%#v", targetCount, receiptCount, auditCount, outboxCount, actorUserID, actorDeviceID)
		}

		replayed, err := service.CreateDeviceSelfService(ctx, input)
		if err != nil || !replayed.Replayed || replayed.OperationID != created.OperationID {
			t.Fatalf("CreateDeviceSelfService() replay = (%#v, %v)", replayed, err)
		}
		changed := input
		changed.RequestFingerprint = endpoint.RequestFingerprint(digestBytes("changed-device-self-service"))
		if _, err := service.CreateDeviceSelfService(ctx, changed); !errors.Is(err, ErrConflict) {
			t.Fatalf("changed replay error = %v, want conflict", err)
		}
	})

	t.Run("reauthorizes device policy and generated per-device quota atomically", func(t *testing.T) {
		harness := startOperationSchema(t)
		ctx := context.Background()
		policyService, ownerID, ownerSessionID, _, _, token := seedLivePolicyEndpoint(ctx, t, harness)
		service := NewStore(harness.ApplicationPool())

		if _, err := service.CreateDeviceSelfService(ctx, deviceSelfServiceCreateInput(token, "quota-first")); err != nil {
			t.Fatal(err)
		}
		if _, err := service.CreateDeviceSelfService(ctx, deviceSelfServiceCreateInput(token, "quota-second")); !errors.Is(err, ErrQuotaExceeded) {
			t.Fatalf("second device self-install error = %v, want quota exhausted", err)
		}
		var operations int
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM operations WHERE creator_kind='device-self-service'`).Scan(&operations); err != nil || operations != 1 {
			t.Fatalf("device self-service operations = %d, error = %v", operations, err)
		}

		if _, err := harness.AdminPool().Exec(ctx, `UPDATE operation_targets SET state='succeeded',terminal_at=clock_timestamp(),terminal_disposition='succeeded' WHERE operation_id IN (SELECT id FROM operations WHERE creator_kind='device-self-service')`); err != nil {
			t.Fatal(err)
		}
		activateDeviceSelfServiceDeniedPolicy(ctx, t, policyService, ownerID, ownerSessionID)
		if _, err := service.CreateDeviceSelfService(ctx, deviceSelfServiceCreateInput(token, "policy-denied")); !errors.Is(err, ErrPolicyDenied) {
			t.Fatalf("policy-denied device self-install error = %v, want policy denial", err)
		}
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM operations WHERE creator_kind='device-self-service'`).Scan(&operations); err != nil || operations != 1 {
			t.Fatalf("post-denial device self-service operations = %d, error = %v", operations, err)
		}
	})

	t.Run("rolls back on device authority input and audit failures", func(t *testing.T) {
		harness := startOperationSchema(t)
		ctx := context.Background()
		_, _, _, _, _, token := seedLivePolicyEndpoint(ctx, t, harness)
		invalidToken := endpoint.SessionTokenDigest(bytes.Repeat([]byte{0x91}, len(token)))
		if _, err := NewStore(harness.ApplicationPool()).CreateDeviceSelfService(ctx, deviceSelfServiceCreateInput(invalidToken, "unauthorized")); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("unauthorized device self-install error = %v", err)
		}
		if _, err := NewStore(harness.ApplicationPool(), failingOperationAppender{}).CreateDeviceSelfService(ctx, deviceSelfServiceCreateInput(token, "audit-failure")); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("audit-failed device self-install error = %v", err)
		}
		invalidPackage := deviceSelfServiceCreateInput(token, "cask")
		invalidPackage.Target.Kind = protocol.HomebrewPackageKindV1Cask
		invalidPackage.Target.Identity = "homebrew/cask/example"
		if _, err := NewStore(harness.ApplicationPool()).CreateDeviceSelfService(ctx, invalidPackage); !errors.Is(err, ErrInvalid) {
			t.Fatalf("cask device self-install error = %v, want invalid", err)
		}
		var operations, receipts, audits int
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT
			(SELECT count(*) FROM operations WHERE creator_kind='device-self-service'),
			(SELECT count(*) FROM operation_create_receipts),
			(SELECT count(*) FROM audit_events WHERE event_type='operation.created')`).Scan(&operations, &receipts, &audits); err != nil {
			t.Fatal(err)
		}
		if operations != 0 || receipts != 0 || audits != 0 {
			t.Fatalf("rolled-back effects operations=%d receipts=%d audits=%d", operations, receipts, audits)
		}
	})
}

func deviceSelfServiceCreateInput(token endpoint.SessionTokenDigest, key string) DeviceSelfServiceCreateInput {
	return DeviceSelfServiceCreateInput{
		SessionTokenDigest:      append(endpoint.SessionTokenDigest(nil), token...),
		Target:                  protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/sl"},
		RequesterLocalUID:       501,
		RequesterAuditSessionID: 7,
		IdempotencyDigest:       endpoint.IdempotencyDigest(digestBytes("device-self-service-idempotency-" + key)),
		RequestFingerprint:      endpoint.RequestFingerprint(digestBytes("device-self-service-request-" + key)),
	}
}

func activateDeviceSelfServiceDeniedPolicy(ctx context.Context, t *testing.T, service *policy.Service, ownerID, ownerSessionID string) {
	t.Helper()
	input, err := policy.NewAuthoringInput(
		protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Allowlist},
		protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open},
	)
	if err != nil {
		t.Fatal(err)
	}
	request, err := policy.NewActivationRequest(
		ownerID, ownerSessionID, 1,
		endpoint.IdempotencyDigest(digestBytes("device-self-service-policy-denied-idempotency")),
		endpoint.RequestFingerprint(digestBytes("device-self-service-policy-denied-request")),
		input,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Activate(ctx, request); err != nil {
		t.Fatalf("activate denied policy: %v", err)
	}
}
