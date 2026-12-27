package httpapi

import (
	"context"
	"crypto/sha256"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/mirrormaterialization"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// Regression for #126 (hazard 3): mirror admission and grant authorisation must
// lock managed_endpoints, device_keys and device_sessions in
// deviceauthority.ResolveActiveSession order rather than taking a joined
// session-first row lock that inverts against policy fetch.
func TestMirrorGrantAndAdmissionLockOrderAgainstPolicyFetch(t *testing.T) {
	t.Parallel()

	prepare := func(t *testing.T) (context.Context, mirrorMaterializationProof, policy.WrappingKeyProvider, []byte, mirrormaterialization.AdmissionRequest) {
		t.Helper()
		proof := newMirrorMaterializationProof(t)
		credential := proof.issueCredential(t)
		if credential.StatusCode != http.StatusCreated {
			t.Fatalf("issue credential: %d %s", credential.StatusCode, readProofBody(t, credential))
		}
		_ = readProofBody(t, credential)
		proof.createAndClaim(t)
		recorded := proof.record(t, false)
		if recorded.StatusCode != http.StatusCreated {
			t.Fatalf("record receipt: %d %s", recorded.StatusCode, readProofBody(t, recorded))
		}
		_ = readProofBody(t, recorded)

		ctx := context.Background()
		admin := proof.harness.AdminPool()
		if _, err := admin.Exec(ctx, `UPDATE brewmdm_instance_identity SET public_origin=$1 WHERE singleton`, mirrorMaterializationProofOrigin); err != nil {
			t.Fatal(err)
		}
		section := protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Allowlist, Allowed: []string{"homebrew/core/wget"}}
		input, err := policy.NewAuthoringInput(section, section)
		if err != nil {
			t.Fatal(err)
		}
		fixtureDigest := sha256.Sum256([]byte("mirror lock order policy activation"))
		activation, err := policy.NewActivationRequest(proof.ownerUserID, proof.ownerSessionID, 0, fixtureDigest[:], fixtureDigest[:], input)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := proof.policy.Activate(ctx, activation); err != nil {
			t.Fatalf("activate fixture policy: %v", err)
		}
		wrap := sha256.Sum256([]byte("synthetic mirror admission policy wrapping fixture"))
		keys, err := policy.NewStaticWrappingKeyProvider(1, wrap[:])
		if err != nil {
			t.Fatal(err)
		}
		agentDigest := sha256.Sum256(proof.agentToken)
		request := mirrormaterialization.AdmissionRequest{
			OperationID:              "77777777-7777-4777-8777-777777777777",
			DeliveryAttemptID:        proof.attemptID,
			OfferDigest:              proof.offerDigest,
			MaterialisationJobID:     proof.jobID,
			MaterialisationJobDigest: proof.jobDigest,
			AssignmentID:             proof.assignmentID,
			AssignmentRevision:       proof.assignmentRev,
			AssignmentDigest:         proof.assignmentHash,
			MaterialisationPlanID:    proof.planID,
			MaterialisationDigest:    proof.planDigest,
			FormulaName:              "homebrew/core/wget",
			BottleTag:                "arm64_sonoma",
			ArtefactSHA256:           proofArtefactSHA,
			MirrorURL:                proofMirrorURL,
		}
		return ctx, proof, keys, agentDigest[:], request
	}

	race := func(ctx context.Context, t *testing.T, proof mirrorMaterializationProof, barrier *applyQueryBarrier, held, waiter func(context.Context) error, whileWaiting func(context.Context)) (error, error) {
		t.Helper()
		var releaseOnce sync.Once
		release := func() { releaseOnce.Do(func() { close(barrier.release) }) }
		defer release()

		heldResult, waiterResult := make(chan error, 1), make(chan error, 1)
		go func() { heldResult <- held(ctx) }()
		select {
		case <-barrier.reached:
		case err := <-heldResult:
			t.Fatalf("held transaction ended before its barrier: %v", err)
		case <-ctx.Done():
			t.Fatal("barrier not reached: ", ctx.Err())
		}
		go func() { waiterResult <- waiter(ctx) }()
		for {
			var waiting int
			if err := proof.harness.AdminPool().QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock'`).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
			if waiting > 0 {
				break
			}
			select {
			case err := <-waiterResult:
				t.Fatalf("waiting transaction ended without meeting the held locks: %v", err)
			case <-ctx.Done():
				t.Fatal("no lock wait: ", ctx.Err())
			case <-time.After(10 * time.Millisecond):
			}
		}
		if whileWaiting != nil {
			whileWaiting(ctx)
		}
		release()
		receive := func(results chan error) error {
			select {
			case err := <-results:
				return err
			case <-ctx.Done():
				t.Fatal("racer did not finish: ", ctx.Err())
				return nil
			}
		}
		return receive(heldResult), receive(waiterResult)
	}

	tracedPool := func(ctx context.Context, t *testing.T, proof mirrorMaterializationProof, barrier *applyQueryBarrier) *pgxpool.Pool {
		t.Helper()
		config := proof.harness.ApplicationPool().Config().Copy()
		config.ConnConfig.Tracer = barrier
		pool, err := pgxpool.NewWithConfig(ctx, config)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		return pool
	}

	t.Run("admission against policy fetch", func(t *testing.T) {
		t.Parallel()
		ctx, proof, keys, agentDigest, request := prepare(t)
		raceCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()

		// Pause policy fetch right after locking managed_endpoints, before
		// device_keys and device_sessions. Under the old joined session-first
		// lock, admission holds device_sessions while blocking on
		// managed_endpoints and deadlocks (40P01) once fetch resumes.
		barrier := newApplyQueryBarrier(func(query string) bool {
			return strings.Contains(query, "FROM managed_endpoints") && strings.Contains(query, "FOR UPDATE")
		}, true)
		pool := tracedPool(raceCtx, t, proof, barrier)
		fetcher := policy.NewService(pool, keys, audit.NewPostgresAppender())
		mirrorSvc := mirrormaterialization.NewService(mirrormaterialization.NewPostgresRepository(pool, fetcher))

		var sessionLockedEarly bool
		heldErr, waiterErr := race(raceCtx, t, proof, barrier,
			func(ctx context.Context) error {
				_, err := fetcher.Effective(ctx, endpoint.SessionTokenDigest(agentDigest))
				return err
			},
			func(ctx context.Context) error {
				return mirrorSvc.AdmitArtifactOperation(ctx, agentDigest, request)
			},
			func(ctx context.Context) {
				if _, err := proof.harness.AdminPool().Exec(ctx, `SELECT 1 FROM device_sessions WHERE token_digest=$1 FOR UPDATE NOWAIT`, agentDigest); err != nil {
					sessionLockedEarly = true
				}
			})
		if deadlocks := barrier.deadlocks.Load(); deadlocks != 0 {
			t.Fatalf("mirror admission and policy fetch deadlocked (40P01 x%d): fetch=%v admission=%v", deadlocks, heldErr, waiterErr)
		}
		if sessionLockedEarly {
			t.Fatal("mirror admission locked device_sessions before waiting on managed_endpoints")
		}
		if heldErr != nil || waiterErr != nil {
			t.Fatalf("fetch=%v admission=%v, want both to succeed", heldErr, waiterErr)
		}
	})

	for _, direction := range []string{"grant held then fetch", "fetch held then grant"} {
		t.Run(direction, func(t *testing.T) {
			t.Parallel()
			ctx, proof, keys, agentDigest, request := prepare(t)
			raceCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()

			barrier := newApplyQueryBarrier(func(query string) bool {
				return strings.Contains(query, "managed_endpoints") && strings.Contains(query, "FOR UPDATE")
			}, true)
			pool := tracedPool(raceCtx, t, proof, barrier)
			fetcher := policy.NewService(pool, keys, audit.NewPostgresAppender())
			mirrorSvc := mirrormaterialization.NewService(mirrormaterialization.NewPostgresRepository(pool, fetcher))

			var rawGrant []byte
			runFetch := func(ctx context.Context) error {
				_, err := fetcher.Effective(ctx, endpoint.SessionTokenDigest(agentDigest))
				return err
			}
			runGrant := func(ctx context.Context) error {
				var err error
				rawGrant, err = mirrorSvc.GrantArtifactOperation(ctx, agentDigest, request)
				return err
			}
			held, waiter := runGrant, runFetch
			if direction == "fetch held then grant" {
				held, waiter = runFetch, runGrant
			}
			heldErr, waiterErr := race(raceCtx, t, proof, barrier, held, waiter, nil)
			if deadlocks := barrier.deadlocks.Load(); deadlocks != 0 {
				t.Fatalf("mirror grant and policy fetch (%s) deadlocked (40P01 x%d): held=%v waiter=%v", direction, deadlocks, heldErr, waiterErr)
			}
			if heldErr != nil || waiterErr != nil {
				t.Fatalf("mirror grant and policy fetch (%s): held=%v waiter=%v, want both to succeed", direction, heldErr, waiterErr)
			}
			if _, err := protocol.DecodeHomebrewMirrorArtefactAdmissionGrantV1(rawGrant); err != nil {
				t.Fatalf("decode signed grant after race: %v", err)
			}
		})
	}
}
