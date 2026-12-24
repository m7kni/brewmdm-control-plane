package command

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// Another transaction holds the attempt row past the deadline, so neither report can be judged.
func TestCommandReportsAnswerUnavailableWhenTheAttemptCannotBeRead(t *testing.T) {
	ctx := t.Context()
	harness := startOperationSchema(t)
	pool := harness.ApplicationPool()
	ownerID, _ := seedOperationOwner(ctx, t, harness)
	endpoint := seedOperationEndpoint(ctx, t, harness, ownerID).endpointID
	operationID, attemptID := uuid.NewString(), uuid.NewString()
	offerDigest := sha256.Sum256([]byte("offer"))
	for _, seed := range []struct {
		q string
		a []any
	}{
		{`INSERT INTO command_invocations(id,actor_user_id,subcommand,target_snapshot_json,request_digest,request_json) VALUES($1,$2,'list','{}',$3,'{}')`, []any{operationID, ownerID, offerDigest[:]}},
		{`INSERT INTO command_targets(invocation_id,endpoint_id,state,current_delivery_attempt_id) VALUES($1,$2,'offered',$3)`, []any{operationID, endpoint, attemptID}},
		{`INSERT INTO command_delivery_attempts(id,invocation_id,endpoint_id,offer_digest,offer_json,state,lease_expires_at,offered_at) VALUES($1,$2,$3,$4,'{}','offered',clock_timestamp()+interval '1 hour',clock_timestamp())`, []any{attemptID, operationID, endpoint, offerDigest[:]}},
	} {
		if _, err := pool.Exec(ctx, seed.q, seed.a...); err != nil {
			t.Fatal(err)
		}
	}
	holder, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(context.Background()) }()
	if _, err := holder.Exec(ctx, `SELECT 1 FROM command_delivery_attempts WHERE id=$1 FOR UPDATE`, attemptID); err != nil {
		t.Fatal(err)
	}
	offer := protocol.EncodeOperationDigestV1(offerDigest)
	journal := protocol.EncodeOperationDigestV1(sha256.Sum256([]byte("journal")))
	base := func(s string) protocol.OperationBaseV1 {
		return protocol.OperationBaseV1{SchemaID: s, ProtocolVersion: protocol.OperationCommandProtocolVersion}
	}
	service := NewStore(pool)
	short, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	_, resultErr := service.ReportCommandResult(short, endpoint, protocol.CommandResultV1{
		OperationBaseV1: base(protocol.CommandResultV1SchemaID), OperationID: operationID, DeliveryAttemptID: attemptID, OfferDigest: offer, JournalDigest: journal,
		OutputManifest: protocol.OperationOutputManifestV1{OperationBaseV1: base(protocol.OperationOutputManifestV1SchemaID), Disposition: "not-captured", ChunkDigests: []string{}, AggregateDigest: protocol.EncodeOperationDigestV1(sha256.Sum256(nil))},
		CompletedAt:    1700000000,
	})
	if !errors.Is(resultErr, ErrUnavailable) {
		t.Errorf("result while the attempt cannot be read: %v, want unavailable", resultErr)
	}
	short2, cancel2 := context.WithTimeout(ctx, 3*time.Second)
	defer cancel2()
	_, failureErr := service.ReportCommandFailure(short2, endpoint, protocol.OperationFailureRequestV1{
		OperationBaseV1: base(protocol.OperationFailureRequestV1SchemaID), OperationID: operationID, DeliveryAttemptID: attemptID, OfferDigest: offer, JournalDigest: journal,
		Stage: "prelaunch", FailureReason: "policy-changed", FailedAt: 1700000000,
	})
	if !errors.Is(failureErr, ErrUnavailable) {
		t.Errorf("failure while the attempt cannot be read: %v, want unavailable", failureErr)
	}
}
