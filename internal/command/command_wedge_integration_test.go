package command

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type wedgeFixture struct {
	harness          *testdb.Harness
	service          *Store
	owner, session   string
	endpoint         string
	binding          protocol.TargetBindingV1
	snapshot         protocol.OperationTargetSnapshotV1
	queuedSinceEpoch uint64
}

func wedgeBase(schema string) protocol.OperationBaseV1 {
	return protocol.OperationBaseV1{SchemaID: schema, ProtocolVersion: protocol.OperationCommandProtocolVersion}
}

func wedgeDigest(value string) string {
	return protocol.EncodeOperationDigestV1(sha256.Sum256([]byte(value)))
}

func wedgeJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func startWedge(ctx context.Context, t *testing.T) *wedgeFixture {
	t.Helper()
	harness := startOperationSchema(t)
	owner, session := seedOperationOwner(ctx, t, harness)
	device := seedOperationEndpoint(ctx, t, harness, owner)
	binding := protocol.TargetBindingV1{EndpointID: device.endpointID, DeviceKeyID: device.keyID, DeviceKeyFingerprint: wedgeDigest("key"), AuthorityVersion: 1}
	return &wedgeFixture{harness: harness, service: NewStore(harness.ApplicationPool()), owner: owner, session: session, endpoint: device.endpointID, binding: binding,
		snapshot: protocol.OperationTargetSnapshotV1{OperationBaseV1: wedgeBase(protocol.OperationTargetSnapshotV1SchemaID), Targets: []protocol.OperationTargetSnapshotEntryV1{{TargetBinding: binding, PolicyIdentity: protocol.PolicyIdentityV1{EffectiveRevision: 1, AuthenticatedEnvelopeDigest: wedgeDigest("policy")}}}}}
}

func (f *wedgeFixture) exec(ctx context.Context, t *testing.T, query string, arguments ...any) {
	t.Helper()
	if _, err := f.harness.AdminPool().Exec(ctx, query, arguments...); err != nil {
		t.Fatal(err)
	}
}

// queue adds a command for the Mac, newer than every command queued before it.
func (f *wedgeFixture) queue(ctx context.Context, t *testing.T) string {
	t.Helper()
	operationID := uuid.NewString()
	snapshotDigest, err := protocol.HashOperationV1(f.snapshot)
	if err != nil {
		t.Fatal(err)
	}
	f.queuedSinceEpoch++
	request := protocol.CommandRequestV1{OperationBaseV1: wedgeBase(protocol.CommandRequestV1SchemaID), OperationID: operationID, Subcommand: "list", Flags: []string{}, TargetSnapshotDigest: protocol.EncodeOperationDigestV1(snapshotDigest), Creator: protocol.OperationRequestCreatorV1{Kind: "console-user", UserID: &f.owner}, CreatedAt: 1700000000}
	requestDigest, err := protocol.HashOperationV1(request)
	if err != nil {
		t.Fatal(err)
	}
	f.exec(ctx, t, `INSERT INTO command_invocations(id,actor_user_id,subcommand,target_snapshot_json,request_digest,request_json,created_at) VALUES($1,$2,'list',$3,$4,$5,to_timestamp($6))`, operationID, f.owner, wedgeJSON(t, f.snapshot), requestDigest[:], wedgeJSON(t, request), int64(1700000000+f.queuedSinceEpoch)) // #nosec G115 -- a small test counter.
	f.exec(ctx, t, `INSERT INTO command_targets(invocation_id,endpoint_id,state) VALUES($1,$2,'queued')`, operationID, f.endpoint)
	return operationID
}

func (f *wedgeFixture) poll(ctx context.Context, t *testing.T) protocol.CommandOfferV1 {
	t.Helper()
	offer, err := f.service.NextCommandOffer(ctx, f.endpoint)
	if err != nil {
		t.Fatalf("NextCommandOffer() error = %v", err)
	}
	return offer
}

// lapse moves an offered attempt's lease into the past and returns the offer
// the Mac would then hold.
func (f *wedgeFixture) lapse(ctx context.Context, t *testing.T, offer protocol.CommandOfferV1) protocol.CommandOfferV1 {
	t.Helper()
	old, err := protocol.BuildCommandOfferV1(protocol.CommandOfferDraftV1{OperationID: offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, RequestDigest: offer.RequestDigest, TargetBinding: offer.TargetBinding, Subcommand: offer.Subcommand, Flags: offer.Flags, PolicyIdentity: offer.PolicyIdentity, OfferedAt: 1700000000, LeaseExpiresAt: 1700000000 + uint64(protocol.OperationTransportOfferLeaseSeconds)})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := decodeDigest(old.OfferDigest)
	if err != nil {
		t.Fatal(err)
	}
	f.exec(ctx, t, `UPDATE command_delivery_attempts SET offer_json=$2,offer_digest=$3,offered_at=to_timestamp(1700000000),lease_expires_at=to_timestamp(1700000060) WHERE id=$1`, offer.DeliveryAttemptID, wedgeJSON(t, old), digest)
	return old
}

func (f *wedgeFixture) targetState(ctx context.Context, t *testing.T, operationID string) string {
	t.Helper()
	var state string
	if err := f.harness.AdminPool().QueryRow(ctx, `SELECT state FROM command_targets WHERE invocation_id=$1 AND endpoint_id=$2`, operationID, f.endpoint).Scan(&state); err != nil {
		t.Fatal(err)
	}
	return state
}

func wedgeChunk(offer protocol.CommandOfferV1, termination string) protocol.OperationOutputChunkV1 {
	payload := []byte(`{"protocolVersion":1,"schemaId":"` + protocol.OperationOutputSummaryV1SchemaID + `","stderrCategories":[],"stdoutCategories":[],"termination":"` + termination + `"}`)
	return protocol.OperationOutputChunkV1{OperationBaseV1: wedgeBase(protocol.OperationOutputChunkV1SchemaID), OperationID: offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest, PayloadDigest: protocol.EncodeOperationDigestV1(sha256.Sum256(payload)), Payload: base64.RawURLEncoding.EncodeToString(payload)}
}

// wedgeResult is the result of a run that sent chunk, or captured nothing.
func wedgeResult(t *testing.T, offer protocol.CommandOfferV1, chunk *protocol.OperationOutputChunkV1) protocol.CommandResultV1 {
	t.Helper()
	manifest := protocol.OperationOutputManifestV1{OperationBaseV1: wedgeBase(protocol.OperationOutputManifestV1SchemaID), Disposition: "not-captured", ChunkDigests: []string{}, AggregateDigest: protocol.EncodeOperationDigestV1(sha256.Sum256(nil))}
	if chunk != nil {
		payload, err := base64.RawURLEncoding.DecodeString(chunk.Payload)
		if err != nil {
			t.Fatal(err)
		}
		manifest.Disposition, manifest.ChunkDigests, manifest.RedactedBytes = "captured", []string{chunk.PayloadDigest}, uint64(len(payload))
		manifest.AggregateDigest = protocol.EncodeOperationDigestV1(sha256.Sum256(payload))
	}
	return protocol.CommandResultV1{OperationBaseV1: wedgeBase(protocol.CommandResultV1SchemaID), OperationID: offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest, JournalDigest: wedgeDigest("journal"), OutputManifest: manifest, CompletedAt: 1700000000}
}

func wedgeFailure(offer protocol.CommandOfferV1) protocol.OperationFailureRequestV1 {
	return protocol.OperationFailureRequestV1{OperationBaseV1: wedgeBase(protocol.OperationFailureRequestV1SchemaID), OperationID: offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest, JournalDigest: wedgeDigest("journal"), Stage: "prelaunch", FailureReason: "policy-changed", FailedAt: 1700000000}
}

// The answer to a failure report can be lost. The same report sent again must
// get the stored receipt, or the Mac resends it for good.
func TestCommandFailureReportSentAgainGetsTheStoredReceipt(t *testing.T) {
	ctx := t.Context()
	f := startWedge(ctx, t)
	f.queue(ctx, t)
	offer := f.poll(ctx, t)
	first, err := f.service.ReportCommandFailure(ctx, f.endpoint, wedgeFailure(offer))
	if err != nil {
		t.Fatalf("first report: %v", err)
	}
	again, err := f.service.ReportCommandFailure(ctx, f.endpoint, wedgeFailure(offer))
	if err != nil || again != first {
		t.Fatalf("same report again = %#v, %v; want %#v", again, err, first)
	}
	different := wedgeFailure(offer)
	different.FailedAt++
	if _, err := f.service.ReportCommandFailure(ctx, f.endpoint, different); !errors.Is(err, ErrConflict) {
		t.Fatalf("different report error = %v, want %v", err, ErrConflict)
	}
	otherAttempt := wedgeFailure(offer)
	otherAttempt.DeliveryAttemptID = uuid.NewString()
	if _, err := f.service.ReportCommandFailure(ctx, f.endpoint, otherAttempt); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("another attempt's receipt error = %v, want %v", err, ErrUnauthorized)
	}
	otherOffer := wedgeFailure(offer)
	otherOffer.OfferDigest = wedgeDigest("another offer")
	if _, err := f.service.ReportCommandFailure(ctx, f.endpoint, otherOffer); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("another offer's receipt error = %v, want %v", err, ErrUnauthorized)
	}
}

// An agent that stops after storing output leaves a chunk behind. The next
// attempt must be able to store its own.
func TestCommandNewAttemptStoresItsOwnOutput(t *testing.T) {
	ctx := t.Context()
	f := startWedge(ctx, t)
	operationID := f.queue(ctx, t)
	first := f.poll(ctx, t)
	if _, err := f.service.StoreCommandOutputChunk(ctx, f.endpoint, wedgeChunk(first, "succeeded")); err != nil {
		t.Fatalf("attempt 1 chunk: %v", err)
	}
	first = f.lapse(ctx, t, first)
	second := f.poll(ctx, t)
	if second.OperationID != operationID || second.DeliveryAttemptID == first.DeliveryAttemptID {
		t.Fatalf("second offer = %s/%s", second.OperationID, second.DeliveryAttemptID)
	}
	chunk := wedgeChunk(second, "exited-nonzero")
	if _, err := f.service.StoreCommandOutputChunk(ctx, f.endpoint, chunk); err != nil {
		t.Fatalf("attempt 2 chunk: %v", err)
	}
	if _, err := f.service.StoreCommandOutputChunk(ctx, f.endpoint, wedgeChunk(first, "succeeded")); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("late chunk of attempt 1 error = %v, want %v", err, ErrUnauthorized)
	}
	if _, err := f.service.ReportCommandResult(ctx, f.endpoint, wedgeResult(t, second, &chunk)); err != nil {
		t.Fatalf("attempt 2 result: %v", err)
	}
}

// A second run of one attempt can end differently. Its output replaces the
// first run's until a result is accepted, and not after.
func TestCommandRepeatedRunOfOneAttemptReplacesItsOutput(t *testing.T) {
	ctx := t.Context()
	f := startWedge(ctx, t)
	f.queue(ctx, t)
	offer := f.poll(ctx, t)
	if _, err := f.service.StoreCommandOutputChunk(ctx, f.endpoint, wedgeChunk(offer, "succeeded")); err != nil {
		t.Fatalf("first run: %v", err)
	}
	chunk := wedgeChunk(offer, "exited-nonzero")
	if _, err := f.service.StoreCommandOutputChunk(ctx, f.endpoint, chunk); err != nil {
		t.Fatalf("second run: %v", err)
	}
	if _, err := f.service.ReportCommandResult(ctx, f.endpoint, wedgeResult(t, offer, &chunk)); err != nil {
		t.Fatalf("second run result: %v", err)
	}
	if _, err := f.service.StoreCommandOutputChunk(ctx, f.endpoint, wedgeChunk(offer, "succeeded")); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("chunk after the result error = %v, want %v", err, ErrUnauthorized)
	}
}

func TestCommandEndsAfterTheMaximumDeliveryAttempts(t *testing.T) {
	ctx := t.Context()
	f := startWedge(ctx, t)
	stuck := f.queue(ctx, t)
	next := f.queue(ctx, t)
	var last protocol.CommandOfferV1
	for attempt := range protocol.OperationTransportMaximumDeliveryAttempts {
		offer := f.poll(ctx, t)
		if offer.OperationID != stuck {
			t.Fatalf("poll %d offered another command after %d attempts", attempt+1, attempt)
		}
		if _, err := f.service.StoreCommandOutputChunk(ctx, f.endpoint, wedgeChunk(offer, "succeeded")); err != nil {
			t.Fatalf("attempt %d chunk: %v", attempt+1, err)
		}
		last = f.lapse(ctx, t, offer)
	}
	offer := f.poll(ctx, t)
	if offer.OperationID != next {
		t.Fatalf("poll after the last attempt offered %s, want the next command", offer.OperationID)
	}
	if state := f.targetState(ctx, t, stuck); state != "failed" {
		t.Fatalf("unfinished command state = %q", state)
	}
	var audited, chunks int
	if err := f.harness.AdminPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM audit_events WHERE event_type='operation.target.terminal'),(SELECT count(*) FROM command_output_chunks WHERE invocation_id=$1)`, stuck).Scan(&audited, &chunks); err != nil {
		t.Fatal(err)
	}
	if audited != 1 || chunks != 0 {
		t.Fatalf("ended command audits=%d chunks=%d", audited, chunks)
	}
	if _, err := f.service.ReportCommandResult(ctx, f.endpoint, wedgeResult(t, last, nil)); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("result for an ended command error = %v, want %v", err, ErrUnauthorized)
	}
}

// With nothing else queued, the poll that ends a command still commits.
func TestCommandEndsWhenNothingElseIsQueued(t *testing.T) {
	ctx := t.Context()
	f := startWedge(ctx, t)
	stuck := f.queue(ctx, t)
	for range protocol.OperationTransportMaximumDeliveryAttempts {
		f.lapse(ctx, t, f.poll(ctx, t))
	}
	if _, err := f.service.NextCommandOffer(ctx, f.endpoint); !errors.Is(err, ErrNotFound) {
		t.Fatalf("poll after the last attempt error = %v, want %v", err, ErrNotFound)
	}
	if state := f.targetState(ctx, t, stuck); state != "failed" {
		t.Fatalf("unfinished command state = %q", state)
	}
}

// The console's reason for a command that ended without a result is the
// agent's own, or that every delivery attempt ran out.
func TestCommandListSaysWhyACommandEndedWithoutAResult(t *testing.T) {
	ctx := t.Context()
	f := startWedge(ctx, t)
	refused := f.queue(ctx, t)
	if _, err := f.service.ReportCommandFailure(ctx, f.endpoint, wedgeFailure(f.poll(ctx, t))); err != nil {
		t.Fatal(err)
	}
	exhausted := f.queue(ctx, t)
	for range protocol.OperationTransportMaximumDeliveryAttempts {
		f.lapse(ctx, t, f.poll(ctx, t))
	}
	finished := f.queue(ctx, t)
	if _, err := f.service.ReportCommandResult(ctx, f.endpoint, wedgeResult(t, f.poll(ctx, t), nil)); err != nil {
		t.Fatal(err)
	}

	failures := func() map[string][]CommandFailureProjection {
		t.Helper()
		value, err := f.service.ListCommands(ctx, auth.Session{UserID: f.owner, ID: f.session, Scope: auth.GeneralSession}, "", 10)
		if err != nil {
			t.Fatal(err)
		}
		var page commandListResponse
		if err := json.Unmarshal(wedgeJSON(t, value), &page); err != nil {
			t.Fatal(err)
		}
		found := map[string][]CommandFailureProjection{}
		for _, item := range page.Items {
			found[item.ID] = item.Failures
		}
		return found
	}
	want := map[string][]CommandFailureProjection{
		refused:   {{EndpointID: f.endpoint, Reason: "policy-changed"}},
		exhausted: {{EndpointID: f.endpoint, Reason: "attempts-exhausted"}},
		finished:  nil,
	}
	if got := failures(); !reflect.DeepEqual(got, want) {
		t.Fatalf("failures = %v, want %v", got, want)
	}
	// Once retention removes the agent's report its reason is unknown, which
	// must not read as attempts running out.
	f.exec(ctx, t, `DELETE FROM command_failure_receipts WHERE invocation_id=$1`, refused)
	want[refused] = nil
	if got := failures(); !reflect.DeepEqual(got, want) {
		t.Fatalf("failures after retention = %v, want %v", got, want)
	}
}

// A write that fails for any reason but a broken constraint judged nothing, so
// it must not read as a refusal: the agent drops a refused report.
func TestCommandReportsAnswerUnavailableWhenAWriteFails(t *testing.T) {
	ctx := t.Context()
	f := startWedge(ctx, t)
	f.queue(ctx, t)

	f.exec(ctx, t, `REVOKE INSERT ON command_delivery_attempts FROM brewmdm_app`)
	if _, err := f.service.NextCommandOffer(ctx, f.endpoint); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("poll error = %v, want %v", err, ErrUnavailable)
	}
	f.exec(ctx, t, `GRANT INSERT ON command_delivery_attempts TO brewmdm_app`)
	offer := f.poll(ctx, t)

	f.exec(ctx, t, `REVOKE INSERT ON command_output_chunks,command_results,command_failure_receipts FROM brewmdm_app`)
	for name, report := range map[string]func() error{
		"chunk": func() error {
			_, err := f.service.StoreCommandOutputChunk(ctx, f.endpoint, wedgeChunk(offer, "succeeded"))
			return err
		},
		"result": func() error {
			_, err := f.service.ReportCommandResult(ctx, f.endpoint, wedgeResult(t, offer, nil))
			return err
		},
		"failure": func() error {
			_, err := f.service.ReportCommandFailure(ctx, f.endpoint, wedgeFailure(offer))
			return err
		},
	} {
		if err := report(); !errors.Is(err, ErrUnavailable) {
			t.Errorf("%s error = %v, want %v", name, err, ErrUnavailable)
		}
	}
}

func TestOperationReportAnswersUnavailableWhenAWriteFails(t *testing.T) {
	ctx := t.Context()
	harness := startOperationSchema(t)
	service, binding, _ := prepareQueuedOperation(ctx, t, harness, "write-fault")
	offer, err := service.NextOffer(ctx, binding)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.AdminPool().Exec(ctx, `REVOKE UPDATE ON operation_delivery_attempts FROM brewmdm_app; GRANT UPDATE (lease_expires_at) ON operation_delivery_attempts TO brewmdm_app`); err != nil {
		t.Fatal(err)
	}
	_, err = service.Acknowledge(ctx, binding, protocol.OperationAcknowledgementRequestV1{
		OperationBaseV1: wedgeBase(protocol.OperationAcknowledgementRequestV1SchemaID),
		OperationID:     offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest,
		JournalDigest: wedgeDigest("journal"), AcknowledgedAt: testUnixNow(),
	})
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Acknowledge() error = %v, want %v", err, ErrUnavailable)
	}
}
