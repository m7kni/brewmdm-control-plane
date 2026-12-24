package fleetsim

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// Behaviour selects how a synthetic endpoint reacts to an offer it collects.
type Behaviour string

const (
	// BehaviourFail collects an offer, acknowledges it and reports a terminal
	// failure. This is the fully-driven path that needs no policy or
	// containment seeding.
	BehaviourFail Behaviour = "fail"
	// BehaviourSuccess follows the full acknowledged, started and terminal
	// result path. It persists the matching containment evidence before the
	// result, because command.Store correctly refuses a terminal success whose
	// containment coordinates do not match the running target.
	BehaviourSuccess Behaviour = "success"
	// BehaviourAbandon collects an offer and acknowledges it, then reports
	// nothing — the endpoint that dies mid-operation. Its lease expires and
	// the target becomes eligible for redelivery.
	BehaviourAbandon Behaviour = "abandon"
	// BehaviourSilent collects an offer and never acknowledges it, modelling
	// an endpoint that loses the network the instant after polling.
	BehaviourSilent Behaviour = "silent"
	// BehaviourOffline never polls at all. Its target stays queued.
	BehaviourOffline Behaviour = "offline"
)

// The failure stage and reason are drawn from the protocol's closed failure
// vocabulary: stage is "prelaunch" or "post-start" only, and each stage admits
// a fixed reason set. A synthetic endpoint never launches anything, so it
// reports the prelaunch form.
const (
	failureStage  = "prelaunch"
	failureReason = "authoritative-state-unavailable"
)

// Outcome records what one synthetic endpoint actually did, so a test asserts
// against observed behaviour rather than intent.
type Outcome struct {
	EndpointID   string
	Behaviour    Behaviour
	Offered      bool
	Acknowledged bool
	Terminal     bool
	// Stage names the call that failed, so a failing run reports where it
	// broke rather than leaving a bare store error to be bisected.
	Stage string
	Err   error
}

// Drive runs every endpoint in the fleet concurrently against store, choosing
// each endpoint's behaviour by its index in Fleet.Bindings. Every endpoint runs
// in its own goroutine so the store sees genuine concurrent contention rather
// than a serialised loop; that contention is the point of the harness.
//
// Drive never fails the run itself. Per-endpoint errors are returned in the
// corresponding Outcome so a caller can assert on the distribution of
// successes and failures.
func (fleet *Fleet) Drive(ctx context.Context, store *command.Store, behaviour func(index int) Behaviour) []Outcome {
	if fleet == nil || store == nil || ctx == nil || behaviour == nil {
		return nil
	}
	outcomes := make([]Outcome, len(fleet.Bindings))
	var group sync.WaitGroup
	for index, binding := range fleet.Bindings {
		group.Add(1)
		go func() {
			defer group.Done()
			outcomes[index] = driveEndpoint(ctx, fleet.pool, store, binding, behaviour(index))
		}()
	}
	group.Wait()
	return outcomes
}

func driveEndpoint(ctx context.Context, pool *pgxpool.Pool, store *command.Store, binding command.DeviceBinding, behaviour Behaviour) Outcome {
	outcome := Outcome{EndpointID: binding.EndpointID, Behaviour: behaviour}
	if behaviour == BehaviourOffline {
		return outcome
	}

	offer, err := store.NextOffer(ctx, binding)
	if err != nil {
		outcome.Stage, outcome.Err = "next-offer", err
		return outcome
	}
	outcome.Offered = true
	if behaviour == BehaviourSilent {
		return outcome
	}

	acknowledgement := protocol.OperationAcknowledgementRequestV1{
		OperationBaseV1: protocol.OperationBaseV1{
			SchemaID:        protocol.OperationAcknowledgementRequestV1SchemaID,
			ProtocolVersion: protocol.OperationCommandProtocolVersion,
		},
		OperationID:       offer.OperationID,
		DeliveryAttemptID: offer.DeliveryAttemptID,
		OfferDigest:       offer.OfferDigest,
		JournalDigest:     journalDigest(binding.EndpointID, offer.DeliveryAttemptID),
		AcknowledgedAt:    unixNow(),
	}
	if _, err := store.Acknowledge(ctx, binding, acknowledgement); err != nil {
		outcome.Stage, outcome.Err = "acknowledge", err
		return outcome
	}
	outcome.Acknowledged = true
	if behaviour == BehaviourAbandon {
		return outcome
	}
	if behaviour == BehaviourSuccess {
		if err := driveTerminalSuccess(ctx, pool, store, binding, offer, acknowledgement.JournalDigest); err != nil {
			outcome.Stage, outcome.Err = "terminal-success", err
			return outcome
		}
		outcome.Terminal = true
		return outcome
	}

	failure := protocol.OperationFailureRequestV1{
		OperationBaseV1: protocol.OperationBaseV1{
			SchemaID:        protocol.OperationFailureRequestV1SchemaID,
			ProtocolVersion: protocol.OperationCommandProtocolVersion,
		},
		OperationID:       offer.OperationID,
		DeliveryAttemptID: offer.DeliveryAttemptID,
		OfferDigest:       offer.OfferDigest,
		JournalDigest:     journalDigest(binding.EndpointID, offer.DeliveryAttemptID),
		Stage:             failureStage,
		FailureReason:     failureReason,
		FailedAt:          unixNow(),
	}
	if _, err := store.AcceptFailure(ctx, binding, failure); err != nil {
		outcome.Stage, outcome.Err = "accept-failure", err
		return outcome
	}
	outcome.Terminal = true
	return outcome
}

// driveTerminalSuccess keeps the synthetic success path honest: the command
// store owns every target state change, and the sole direct persistence is the
// containment record that a real daemon would have published before its result.
func driveTerminalSuccess(ctx context.Context, pool *pgxpool.Pool, store *command.Store, binding command.DeviceBinding, offer protocol.OperationOfferV1, journal string) error {
	if pool == nil {
		return fmt.Errorf("missing fleet pool")
	}
	pre := encodedDigest("fleetsim-pre-state-" + binding.EndpointID + "-" + offer.DeliveryAttemptID)
	start := protocol.OperationStartRequestV1{
		OperationBaseV1: protocol.OperationBaseV1{
			SchemaID:        protocol.OperationStartRequestV1SchemaID,
			ProtocolVersion: protocol.OperationCommandProtocolVersion,
		},
		OperationID: offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest,
		JournalDigest: journal, PolicyIdentity: offer.PolicyIdentity, PreStateDigest: pre, RequestedAt: unixNow(),
	}
	if _, err := store.Start(ctx, binding, start); err != nil {
		return fmt.Errorf("start: %w", err)
	}
	post := encodedDigest("fleetsim-post-state-" + binding.EndpointID + "-" + offer.DeliveryAttemptID)
	reportDigest, err := seedSuccessContainmentReport(ctx, pool, binding.EndpointID, offer, pre, post)
	if err != nil {
		return fmt.Errorf("containment report: %w", err)
	}
	result := protocol.OperationResultV1{
		OperationBaseV1: protocol.OperationBaseV1{
			SchemaID:        protocol.OperationResultV1SchemaID,
			ProtocolVersion: protocol.OperationCommandProtocolVersion,
		},
		OperationID: offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest,
		JournalDigest: journal, PostStateDigest: &post, ContainmentReportDigest: reportDigest,
		OutputManifest: protocol.OperationOutputManifestV1{
			OperationBaseV1: protocol.OperationBaseV1{
				SchemaID:        protocol.OperationOutputManifestV1SchemaID,
				ProtocolVersion: protocol.OperationCommandProtocolVersion,
			},
			Disposition: "not-captured", ChunkDigests: []string{}, AggregateDigest: encodedBytesDigest(nil),
		},
		CompletedAt: unixNow(),
	}
	receipt, err := store.AcceptResult(ctx, binding, result)
	if err != nil {
		return fmt.Errorf("accept result: %w", err)
	}
	if receipt.TargetState != "succeeded" {
		return fmt.Errorf("result target state = %q, want succeeded", receipt.TargetState)
	}
	return nil
}

func seedSuccessContainmentReport(ctx context.Context, pool *pgxpool.Pool, endpointID string, offer protocol.OperationOfferV1, pre, post string) (string, error) {
	report := protocol.HomebrewContainmentReportV1{
		SchemaID: protocol.HomebrewContainmentReportV1SchemaID, ProtocolVersion: protocol.HomebrewContainmentReportV1ProtocolVersion,
		ExecutionID: offer.OperationID, Operation: offer.Operation, Target: offer.Target,
		EffectiveRevision: offer.PolicyIdentity.EffectiveRevision, AuthenticatedEnvelopeDigest: offer.PolicyIdentity.AuthenticatedEnvelopeDigest,
		PlanDigest:     encodedDigest("fleetsim-plan-" + endpointID + "-" + offer.OperationID),
		PreStateDigest: pre, PostStateDigest: &post, Outcome: protocol.HomebrewContainmentOutcomeV1ExecutedContained,
		UnexpectedChanges: []protocol.HomebrewContainmentChangeV1{},
	}
	digest, err := protocol.HashHomebrewContainmentReportV1(report)
	if err != nil {
		return "", err
	}
	if _, err := pool.Exec(ctx, `INSERT INTO homebrew_containment_reports(device_id,execution_id,request_digest,operation,target_kind,target_identity,effective_revision,authenticated_envelope_digest,plan_digest,pre_state_digest,post_state_digest,outcome,compliance_status,accepted_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,'compliant',clock_timestamp())`,
		endpointID, offer.OperationID, digest[:], offer.Operation, offer.Target.Kind, offer.Target.Identity,
		offer.PolicyIdentity.EffectiveRevision, offer.PolicyIdentity.AuthenticatedEnvelopeDigest, report.PlanDigest,
		pre, post, report.Outcome); err != nil {
		return "", err
	}
	return protocol.EncodeHomebrewContainmentReportDigestV1(digest), nil
}

// OfferedEndpointIDs returns the endpoints that actually collected an offer,
// which is the observation a fan-out assertion should be made against.
func OfferedEndpointIDs(outcomes []Outcome) []string {
	identifiers := make([]string, 0, len(outcomes))
	for _, outcome := range outcomes {
		if outcome.Offered {
			identifiers = append(identifiers, outcome.EndpointID)
		}
	}
	return identifiers
}

// FirstError returns the first per-endpoint error, so a test that expects a
// clean run can fail with the real cause rather than a bare count mismatch.
func FirstError(outcomes []Outcome) error {
	for _, outcome := range outcomes {
		if outcome.Err != nil {
			return fmt.Errorf("endpoint %s (%s) failed at %s: %w",
				outcome.EndpointID, outcome.Behaviour, outcome.Stage, outcome.Err)
		}
	}
	return nil
}

func journalDigest(endpointID, attemptID string) string {
	return base64.RawURLEncoding.EncodeToString(digest("fleetsim-journal-" + endpointID + "-" + attemptID))
}

func encodedDigest(value string) string {
	return base64.RawURLEncoding.EncodeToString(digest(value))
}

func encodedBytesDigest(value []byte) string {
	digest := sha256.Sum256(value)
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func unixNow() uint64 {
	now := time.Now().Unix()
	if now < 0 {
		return 0
	}
	return uint64(now)
}
