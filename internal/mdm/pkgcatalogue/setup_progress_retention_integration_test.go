package pkgcatalogue_test

import (
	"crypto/sha256"
	"encoding/base64"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/setupprogress"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestSetupProgressAcknowledgementRetention(t *testing.T) {
	t.Parallel()
	for _, arm := range []struct {
		name        string
		scopedFirst bool
	}{{"direct", false}, {"scoped", true}} {
		t.Run(arm.name, func(t *testing.T) {
			f := newSetupEvidenceFixture(t)
			f.activatePolicy(t)
			router := setupDeliveryRouter(t, f)
			secret := selfServiceFixtureSecret(f.endpointID)
			bearer := base64.RawURLEncoding.EncodeToString(secret[:])
			priorFetch := fetchSetupDelivery(f.ctx, t, router, bearer)
			prior, err := protocol.DecodeEffectivePolicyTransportV2(priorFetch.Body.Bytes())
			if err != nil {
				t.Fatal(err)
			}
			oldID := uuid.NewString()
			oldBody := setupDeliveryAckBody(prior.EffectiveRevision, oldID, "applied")
			oldTime := requireSetupACK(t, postSetupACK(f.ctx, router, bearer, setupDeliveryID(t, priorFetch), oldBody), "committed")
			f.wantEvidence(t, "previous generation's first receipt", nil, &oldTime)

			// Saturate the store through the receipt route. Compare its size
			// before and after the current setup scope needs a reserved receipt.
			const attempts = 96
			laterOutcomes := func() {
				t.Helper()
				for range attempts {
					body := setupDeliveryAckBody(prior.EffectiveRevision, uuid.NewString(), "failed")
					requireSetupACK(t, postSetupACK(f.ctx, router, bearer, "", body), "committed")
				}
			}
			countReceipts := func() int {
				t.Helper()
				var count int
				if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM policy_application_acknowledgements WHERE endpoint_id=$1`, f.endpointID).Scan(&count); err != nil {
					t.Fatal(err)
				}
				return count
			}
			laterOutcomes()
			capacity := countReceipts()
			if capacity <= 0 || capacity >= attempts {
				t.Fatalf("receipt count = %d after %d later outcomes", capacity, attempts)
			}

			lock := f.lockChannel(t)
			f.rotateGeneration(t, lock)
			if err := lock.Commit(f.ctx); err != nil {
				t.Fatal(err)
			}
			f.wantEvidence(t, "no receipt for the new generation", nil, nil)
			section := protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open}
			input, err := policy.NewAuthoringInput(section, section)
			if err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256([]byte("next setup baseline"))
			request, err := policy.NewActivationRequest(f.owner.UserID, f.owner.ID, prior.BaselineRevision, digest[:], digest[:], input)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.policy.Activate(f.ctx, request); err != nil {
				t.Fatal(err)
			}
			fetched := fetchSetupDelivery(f.ctx, t, router, bearer)
			current, err := protocol.DecodeEffectivePolicyTransportV2(fetched.Body.Bytes())
			if err != nil || current.EffectiveRevision <= prior.EffectiveRevision {
				t.Fatalf("next delivery did not advance the effective revision: %v", err)
			}
			scoped := setupDeliveryID(t, fetched)
			firstLink, secondLink := "", scoped
			if arm.scopedFirst {
				firstLink, secondLink = scoped, ""
			}
			firstBody := setupAppliedReceipt(current.EffectiveRevision)
			first := requireSetupACK(t, postSetupACK(f.ctx, router, bearer, firstLink, firstBody), "committed")
			requireSetupACK(t, postSetupACK(f.ctx, router, bearer, secondLink, setupAppliedReceipt(current.EffectiveRevision)), "committed")
			failureBody := setupDeliveryAckBody(current.EffectiveRevision, uuid.NewString(), "failed")
			failure := requireSetupACK(t, postSetupACK(f.ctx, router, bearer, scoped, failureBody), "committed")
			f.wantEvidence(t, "first receipt before retention", nil, &first)

			laterOutcomes()
			_, tasks := f.read(t, f.enrolment)
			progress := tasks[setupprogress.TaskPolicy]
			if progress.State != setupprogress.StateDone || progress.Source == nil || *progress.Source != setupprogress.SourceAgent || progress.EvidencedAt == nil || !progress.EvidencedAt.Equal(first) {
				t.Fatalf("setup progress lost the first applied receipt after retention: %+v", progress)
			}
			if got := countReceipts(); got != capacity {
				t.Errorf("current scope changed receipt capacity from %d to %d", capacity, got)
			}
			var state string
			var latestIsOriginal, staleWasKept bool
			if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT application_state, received_at=$3,
				EXISTS (SELECT 1 FROM policy_application_acknowledgements WHERE acknowledgement_id=$4)
				FROM policy_application_state_projection WHERE endpoint_id=$1 AND effective_revision=$2`, f.endpointID, current.EffectiveRevision, failure, oldID).
				Scan(&state, &latestIsOriginal, &staleWasKept); err != nil || state != "failed" || !latestIsOriginal || staleWasKept {
				t.Fatalf("projection=%q, latest time retained=%t, stale receipt retained=%t: %v", state, latestIsOriginal, staleWasKept, err)
			}
			if replay := requireSetupACK(t, postSetupACK(f.ctx, router, bearer, firstLink, firstBody), "replayed"); !replay.Equal(first) {
				t.Error("setup receipt replay changed its server time")
			}
			if replay := requireSetupACK(t, postSetupACK(f.ctx, router, bearer, scoped, failureBody), "replayed"); !replay.Equal(failure) {
				t.Error("latest outcome replay changed its server time")
			}
		})
	}
}
