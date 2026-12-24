package command

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/google/uuid"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// Revocation does not close a command attempt, and the route authorizes the
// device before it reads the report, so each writer checks the device again.
func TestCommandReportsRefuseADeviceRevokedAfterAuthorization(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	harness := startOperationSchema(t)
	pool := harness.ApplicationPool()
	ownerID, _ := seedOperationOwner(ctx, t, harness)
	endpoint := seedOperationEndpoint(ctx, t, harness, ownerID).endpointID
	operationID, attemptID := uuid.NewString(), uuid.NewString()
	offerDigest := sha256.Sum256([]byte("offer"))
	seeds := []struct {
		query     string
		arguments []any
	}{
		{`INSERT INTO command_invocations(id,actor_user_id,subcommand,target_snapshot_json,request_digest,request_json) VALUES($1,$2,'list','{}',$3,'{}')`, []any{operationID, ownerID, offerDigest[:]}},
		{`INSERT INTO command_targets(invocation_id,endpoint_id,state,current_delivery_attempt_id) VALUES($1,$2,'offered',$3)`, []any{operationID, endpoint, attemptID}},
		{`INSERT INTO command_delivery_attempts(id,invocation_id,endpoint_id,offer_digest,offer_json,state,lease_expires_at,offered_at) VALUES($1,$2,$3,$4,'{}','offered',clock_timestamp()+interval '1 hour',clock_timestamp())`, []any{attemptID, operationID, endpoint, offerDigest[:]}},
	}
	for _, seed := range seeds {
		if _, err := pool.Exec(ctx, seed.query, seed.arguments...); err != nil {
			t.Fatalf("seed revoked command attempt: %v", err)
		}
	}
	offer := protocol.EncodeOperationDigestV1(offerDigest)
	journal := protocol.EncodeOperationDigestV1(sha256.Sum256([]byte("journal")))
	payload := []byte(`{"protocolVersion":1,"schemaId":"` + protocol.OperationOutputSummaryV1SchemaID + `","stderrCategories":[],"stdoutCategories":[],"termination":"succeeded"}`)
	base := func(schema string) protocol.OperationBaseV1 {
		return protocol.OperationBaseV1{SchemaID: schema, ProtocolVersion: protocol.OperationCommandProtocolVersion}
	}
	service := NewStore(pool)

	chunk := protocol.OperationOutputChunkV1{
		OperationBaseV1: base(protocol.OperationOutputChunkV1SchemaID), OperationID: operationID, DeliveryAttemptID: attemptID, OfferDigest: offer,
		PayloadDigest: protocol.EncodeOperationDigestV1(sha256.Sum256(payload)), Payload: base64.RawURLEncoding.EncodeToString(payload),
	}
	if _, err := service.StoreCommandOutputChunk(ctx, endpoint, chunk); err != nil {
		t.Fatalf("output chunk from an active device: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE managed_endpoints SET status='revoked',revoked_at=clock_timestamp() WHERE id=$1`, endpoint); err != nil {
		t.Fatal(err)
	}
	_, chunkErr := service.StoreCommandOutputChunk(ctx, endpoint, chunk)
	_, resultErr := service.ReportCommandResult(ctx, endpoint, protocol.CommandResultV1{
		OperationBaseV1: base(protocol.CommandResultV1SchemaID), OperationID: operationID, DeliveryAttemptID: attemptID, OfferDigest: offer, JournalDigest: journal,
		OutputManifest: protocol.OperationOutputManifestV1{OperationBaseV1: base(protocol.OperationOutputManifestV1SchemaID), Disposition: "not-captured", ChunkDigests: []string{}, AggregateDigest: protocol.EncodeOperationDigestV1(sha256.Sum256(nil))},
		CompletedAt:    1700000000,
	})
	_, failureErr := service.ReportCommandFailure(ctx, endpoint, protocol.OperationFailureRequestV1{
		OperationBaseV1: base(protocol.OperationFailureRequestV1SchemaID), OperationID: operationID, DeliveryAttemptID: attemptID, OfferDigest: offer, JournalDigest: journal,
		Stage: "prelaunch", FailureReason: "policy-changed", FailedAt: 1700000000,
	})
	for name, err := range map[string]error{"output chunk": chunkErr, "result": resultErr, "failure": failureErr} {
		if !errors.Is(err, ErrUnauthorized) {
			t.Errorf("%s from a revoked device: %v, want ErrUnauthorized", name, err)
		}
	}
	var written int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM command_results)+(SELECT count(*) FROM command_failure_receipts)+(SELECT count(*) FROM command_targets WHERE state<>'offered')`).Scan(&written); err != nil || written != 0 {
		t.Fatalf("a revoked device wrote %d command rows (%v)", written, err)
	}
}
