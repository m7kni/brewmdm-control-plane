package command

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// pauseBefore holds the first statement that starts with its prefix.
type pauseBefore struct {
	prefix          string
	reached, resume chan struct{}
}

func (p *pauseBefore) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.HasPrefix(data.SQL, p.prefix) {
		close(p.reached)
		select {
		case <-p.resume:
		case <-ctx.Done():
		}
	}
	return ctx
}

func (*pauseBefore) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// A poll that requeues an expired offer updates its target twice, and the
// second update takes a foreign key lock on the device. A late report for that
// offer holds the device and waits for the target, so its device lock must let
// the foreign key check through.
func TestCommandPollRequeueDoesNotDeadlockALateReport(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	harness := startOperationSchema(t)
	pool := harness.ApplicationPool()
	ownerID, _ := seedOperationOwner(ctx, t, harness)
	device := seedOperationEndpoint(ctx, t, harness, ownerID)
	endpoint := device.endpointID

	operationID, attemptID := uuid.NewString(), uuid.NewString()
	binding := protocol.TargetBindingV1{EndpointID: endpoint, DeviceKeyID: device.keyID, DeviceKeyFingerprint: protocol.EncodeOperationDigestV1(sha256.Sum256([]byte("key"))), AuthorityVersion: 1}
	snapshot := protocol.OperationTargetSnapshotV1{
		OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationTargetSnapshotV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
		Targets:         []protocol.OperationTargetSnapshotEntryV1{{TargetBinding: binding, PolicyIdentity: protocol.PolicyIdentityV1{EffectiveRevision: 1, AuthenticatedEnvelopeDigest: protocol.EncodeOperationDigestV1(sha256.Sum256([]byte("policy")))}}},
	}
	snapshotDigest, err := protocol.HashOperationV1(snapshot)
	if err != nil {
		t.Fatalf("hash snapshot: %v", err)
	}
	request := protocol.CommandRequestV1{
		OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.CommandRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
		OperationID:     operationID, Subcommand: "list", Flags: []string{}, TargetSnapshotDigest: protocol.EncodeOperationDigestV1(snapshotDigest),
		Creator: protocol.OperationRequestCreatorV1{Kind: "console-user", UserID: &ownerID}, CreatedAt: 1700000000,
	}
	requestDigest, err := protocol.HashOperationV1(request)
	if err != nil {
		t.Fatalf("hash request: %v", err)
	}
	// Offered long ago, so the lease has run out.
	offer, err := protocol.BuildCommandOfferV1(protocol.CommandOfferDraftV1{OperationID: operationID, DeliveryAttemptID: attemptID, RequestDigest: protocol.EncodeOperationDigestV1(requestDigest), TargetBinding: binding, Subcommand: "list", Flags: []string{}, PolicyIdentity: snapshot.Targets[0].PolicyIdentity, OfferedAt: 1700000000, LeaseExpiresAt: 1700000000 + uint64(protocol.OperationTransportOfferLeaseSeconds)})
	if err != nil {
		t.Fatalf("build offer: %v", err)
	}
	offerDigest, err := decodeDigest(offer.OfferDigest)
	if err != nil {
		t.Fatal(err)
	}
	encode := func(value any) []byte {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	for _, seed := range []struct {
		query     string
		arguments []any
	}{
		{`INSERT INTO command_invocations(id,actor_user_id,subcommand,target_snapshot_json,request_digest,request_json) VALUES($1,$2,'list',$3,$4,$5)`, []any{operationID, ownerID, encode(snapshot), requestDigest[:], encode(request)}},
		{`INSERT INTO command_targets(invocation_id,endpoint_id,state,current_delivery_attempt_id) VALUES($1,$2,'offered',$3)`, []any{operationID, endpoint, attemptID}},
		{`INSERT INTO command_delivery_attempts(id,invocation_id,endpoint_id,offer_digest,offer_json,state,offered_at,lease_expires_at) VALUES($1,$2,$3,$4,$5,'offered',to_timestamp(1700000000),to_timestamp(1700000060))`, []any{attemptID, operationID, endpoint, offerDigest, encode(offer)}},
	} {
		if _, err := pool.Exec(ctx, seed.query, seed.arguments...); err != nil {
			t.Fatalf("seed expired command offer: %v", err)
		}
	}

	pause := &pauseBefore{prefix: "INSERT INTO command_delivery_attempts", reached: make(chan struct{}), resume: make(chan struct{})}
	config := pool.Config()
	config.ConnConfig.Tracer = pause
	paused, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(paused.Close)

	polled := make(chan error, 1)
	go func() {
		_, err := NewStore(paused).NextCommandOffer(ctx, endpoint)
		polled <- err
	}()
	select {
	case <-pause.reached:
	case err := <-polled:
		t.Fatalf("poll ended before its insert: %v", err)
	}
	reported := make(chan error, 1)
	go func() {
		_, err := NewStore(pool).ReportCommandFailure(ctx, endpoint, protocol.OperationFailureRequestV1{
			OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationFailureRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
			OperationID:     operationID, DeliveryAttemptID: attemptID, OfferDigest: offer.OfferDigest, JournalDigest: protocol.EncodeOperationDigestV1(sha256.Sum256([]byte("journal"))),
			Stage: "prelaunch", FailureReason: "policy-changed", FailedAt: 1700000000,
		})
		reported <- err
	}()
	for waiting := 0; waiting == 0; time.Sleep(10 * time.Millisecond) {
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock'`).Scan(&waiting); err != nil {
			t.Fatalf("wait for the report to block: %v", err)
		}
	}
	// Let the report's own deadlock check run first, so that a deadlock would
	// always be found by, and fail, the poll.
	time.Sleep(1500 * time.Millisecond)
	close(pause.resume)
	if err := <-polled; err != nil {
		t.Fatalf("poll: %v", err)
	}
	if err := <-reported; !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("late report: %v, want ErrUnauthorized", err)
	}
}
