package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

// #232 AC4: post-lock database time decides validity for every expiry check.
// A non-updating locker (SELECT ... FOR UPDATE, no UPDATE) is the witness:
// PostgreSQL re-evaluates a locking scan's predicate after a lock wait only
// when the holder changed the row, so a clock comparison in the locking WHERE
// clause is a pre-wait check.

type mirrorPostLockOutcome struct {
	status int
	body   []byte
	err    error
}

// sendDuringMirrorLockWait starts request, observes it blocked by lockerPID on
// a statement matching queryPattern while expiresAt is still in the future,
// waits for database time to reach expiresAt, then commits the locker without
// having updated anything and returns the request's outcome.
func sendDuringMirrorLockWait(ctx context.Context, t *testing.T, proof mirrorMaterializationProof, pool *pgxpool.Pool, locker pgx.Tx, lockerPID int, queryPattern string, expiresAt time.Time, request *http.Request) mirrorPostLockOutcome {
	t.Helper()
	done := make(chan mirrorPostLockOutcome, 1)
	go func() {
		response, err := proof.server.Client().Do(request)
		if err != nil {
			done <- mirrorPostLockOutcome{err: err}
			return
		}
		body, err := io.ReadAll(response.Body)
		if closeErr := response.Body.Close(); err == nil {
			err = closeErr
		}
		done <- mirrorPostLockOutcome{status: response.StatusCode, body: body, err: err}
	}()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var blocked, live bool
		if err := pool.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)) AND query LIKE $3), clock_timestamp() < $2`, lockerPID, expiresAt, queryPattern).Scan(&blocked, &live); err != nil {
			t.Fatalf("observe production lock wait: %v", err)
		}
		if !live {
			t.Fatal("expiry preceded observed lock contention; no causal witness")
		}
		if blocked {
			break
		}
		select {
		case <-ticker.C:
		case <-ctx.Done():
			t.Fatalf("request did not enter the lock wait on %s", queryPattern)
		}
	}
	for {
		var expired bool
		if err := pool.QueryRow(ctx, `SELECT clock_timestamp() >= $1`, expiresAt).Scan(&expired); err != nil {
			t.Fatal(err)
		}
		if expired {
			break
		}
		select {
		case <-ticker.C:
		case <-ctx.Done():
			t.Fatal("database expiry did not arrive")
		}
	}
	if err := locker.Commit(ctx); err != nil {
		t.Fatalf("release non-updating lock after expiry: %v", err)
	}
	select {
	case result := <-done:
		if result.err != nil {
			t.Fatalf("contended HTTP request: %v", result.err)
		}
		return result
	case <-ctx.Done():
		t.Fatal("contended HTTP request did not finish")
	}
	return mirrorPostLockOutcome{}
}

func beginMirrorLocker(ctx context.Context, t *testing.T, pool *pgxpool.Pool, lockQuery string, args ...any) (pgx.Tx, int) {
	t.Helper()
	locker, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_ = locker.Rollback(cleanup)
	})
	var lockerPID int
	if err := locker.QueryRow(ctx, lockQuery, args...).Scan(&lockerPID); err != nil {
		t.Fatalf("take non-updating lock: %v", err)
	}
	return locker, lockerPID
}

// AC1 of #1408: admission reads the agent session's idle and absolute expiry
// after the lock and refuses at or past either against post-lock database time.
func TestMirrorMaterializationAdmissionRefusesSessionExpiredDuringLockWait(t *testing.T) {
	t.Parallel()
	for _, candidate := range []struct {
		name    string
		expire  string
		lock    string
		pattern string
	}{
		{
			name:    "idle expiry during session lock",
			expire:  `UPDATE device_sessions SET idle_expires_at=clock_timestamp()+interval '3 seconds' WHERE token_digest=$1 RETURNING idle_expires_at`,
			lock:    `SELECT pg_backend_pid() FROM device_sessions WHERE token_digest=$1 FOR UPDATE`,
			pattern: "%FROM device_sessions%FOR UPDATE%",
		},
		{
			name:    "absolute expiry during session lock",
			expire:  `UPDATE device_sessions SET idle_expires_at=clock_timestamp()+interval '3 seconds',absolute_expires_at=clock_timestamp()+interval '3 seconds' WHERE token_digest=$1 RETURNING absolute_expires_at`,
			lock:    `SELECT pg_backend_pid() FROM device_sessions WHERE token_digest=$1 FOR UPDATE`,
			pattern: "%FROM device_sessions%FOR UPDATE%",
		},
		{
			name:    "idle expiry during operation target lock",
			expire:  `UPDATE device_sessions SET idle_expires_at=clock_timestamp()+interval '3 seconds' WHERE token_digest=$1 RETURNING idle_expires_at`,
			lock:    `SELECT pg_backend_pid() FROM operation_targets WHERE operation_id='77777777-7777-4777-8777-777777777777' AND endpoint_id=$1 FOR UPDATE`,
			pattern: "%FROM operations AS operation%",
		},
	} {
		t.Run(candidate.name, func(t *testing.T) {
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

			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			pool := proof.harness.AdminPool()
			agentDigest := sha256.Sum256(proof.agentToken)
			var expiresAt time.Time
			if err := pool.QueryRow(ctx, candidate.expire, agentDigest[:]).Scan(&expiresAt); err != nil {
				t.Fatalf("commit future session expiry: %v", err)
			}
			lockArg := any(agentDigest[:])
			if candidate.pattern == "%FROM operations AS operation%" {
				lockArg = proof.endpointID
			}
			locker, lockerPID := beginMirrorLocker(ctx, t, pool, candidate.lock, lockArg)

			body := fmt.Sprintf(`{"schemaId":"urn:brewmdm:protocol:homebrew-mirror-artefact-admission:v1","protocolVersion":1,"operationId":"77777777-7777-4777-8777-777777777777","deliveryAttemptId":"%s","offerDigest":"%s","materialisationJobId":"%s","materialisationJobDigest":"%s","assignmentId":"%s","assignmentRevision":%d,"assignmentDigest":"%s","materialisationPlanId":"%s","materialisationPlanDigest":"%s","formulaName":"homebrew/core/wget","bottleTag":"arm64_sonoma","artefactSha256":"%s","mirrorUrl":"%s"}`,
				proof.attemptID, proof.offerDigest, proof.jobID, proof.jobDigest, proof.assignmentID, proof.assignmentRev, proof.assignmentHash, proof.planID, proof.planDigest, proofArtefactSHA, proofMirrorURL)
			request, err := http.NewRequestWithContext(ctx, http.MethodPost, proof.server.URL+"/agent/v1/homebrew-mirror-artefact-admissions", bytes.NewBufferString(body))
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(proof.agentToken))

			result := sendDuringMirrorLockWait(ctx, t, proof, pool, locker, lockerPID, candidate.pattern, expiresAt, request)
			var decisions int
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM mirror_artefact_admission_decisions WHERE endpoint_id=$1`, proof.endpointID).Scan(&decisions); err != nil {
				t.Fatal(err)
			}
			if result.status != http.StatusUnauthorized || decisions != 0 {
				t.Fatalf("admission after session expiry during lock wait = HTTP %d %q with %d decisions; want HTTP 401 and no persisted decision", result.status, result.body, decisions)
			}
		})
	}
}

// AC2 of #1408: the materialiser claim re-checks credential and job validity
// against database time sampled after its locks.
func TestMirrorMaterializationClaimRefusesExpiryDuringLockWait(t *testing.T) {
	t.Parallel()
	for _, candidate := range []struct {
		name       string
		existing   bool
		expire     string
		lock       string
		pattern    string
		wantStatus int
	}{
		{
			name:       "credential expiry during credential lock",
			expire:     `UPDATE mirror_materialiser_credentials SET expires_at=clock_timestamp()+interval '3 seconds' WHERE credential_id=$1 RETURNING expires_at`,
			lock:       `SELECT pg_backend_pid() FROM mirror_materialiser_credentials WHERE credential_id=$1 FOR UPDATE`,
			pattern:    "%FOR UPDATE OF credential%",
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "credential expiry during claim lock",
			existing:   true,
			expire:     `UPDATE mirror_materialiser_credentials SET expires_at=clock_timestamp()+interval '3 seconds' WHERE credential_id=$1 RETURNING expires_at`,
			lock:       `SELECT pg_backend_pid() FROM mirror_materialisation_job_claims WHERE materialisation_job_id=$1 FOR UPDATE`,
			pattern:    "%INSERT INTO mirror_materialisation_job_claims%",
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "job expiry during claim lock",
			existing:   true,
			expire:     `UPDATE mirror_materialisation_jobs SET valid_until=clock_timestamp()+interval '3 seconds' WHERE materialisation_job_id=$1 RETURNING valid_until`,
			lock:       `SELECT pg_backend_pid() FROM mirror_materialisation_job_claims WHERE materialisation_job_id=$1 FOR UPDATE`,
			pattern:    "%INSERT INTO mirror_materialisation_job_claims%",
			wantStatus: http.StatusConflict,
		},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			proof := newMirrorMaterializationProof(t)
			credential := proof.issueCredential(t)
			if credential.StatusCode != http.StatusCreated {
				t.Fatalf("issue credential: %d %s", credential.StatusCode, readProofBody(t, credential))
			}
			_ = readProofBody(t, credential)
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			pool := proof.harness.AdminPool()
			if candidate.existing {
				// A live claim whose lease has lapsed is reclaimable, so the
				// reclaim's upsert waits on the existing claim row.
				proof.createAndClaim(t)
				if _, err := pool.Exec(ctx, `UPDATE mirror_materialisation_job_claims SET claimed_at=clock_timestamp()-interval '20 minutes',lease_expires_at=clock_timestamp()-interval '1 second' WHERE materialisation_job_id=$1`, proof.jobID); err != nil {
					t.Fatalf("lapse claim lease: %v", err)
				}
			} else {
				jobBody := fmt.Sprintf(`{"assignmentId":"%s","assignmentRevision":%d,"assignmentDigest":"%s","materialisationPlanId":"%s","materialisationPlanDigest":"%s","formulaName":"homebrew/core/wget","bottleTag":"arm64_sonoma","upstreamUrl":"https://upstream.example.test/homebrew/wget.arm64_sonoma.bottle.tar.gz","artefactSha256":"%s","mirrorUrl":"%s"}`,
					proof.assignmentID, proof.assignmentRev, proof.assignmentHash, proof.planID, proof.planDigest, proofArtefactSHA, proofMirrorURL)
				created := proof.ownerPost(t, "/api/v1/homebrew-mirror-materialisation-jobs", jobBody)
				createdBody := readProofBody(t, created)
				if created.StatusCode != http.StatusCreated {
					t.Fatalf("create job: %d %s", created.StatusCode, createdBody)
				}
				var job struct {
					ID string `json:"materialisationJobId"`
				}
				if err := json.Unmarshal(createdBody, &job); err != nil || !canonicalid.Valid(job.ID) {
					t.Fatalf("decode job %q: %v", createdBody, err)
				}
				proof.jobID = job.ID
			}
			var before string
			if err := pool.QueryRow(ctx, `SELECT coalesce((SELECT row_to_json(claim)::text FROM mirror_materialisation_job_claims claim WHERE materialisation_job_id=$1),'none')`, proof.jobID).Scan(&before); err != nil {
				t.Fatal(err)
			}
			expireID, lockID := proof.materialiserCredentialID, proof.materialiserCredentialID
			if candidate.existing {
				lockID = proof.jobID
			}
			if candidate.name == "job expiry during claim lock" {
				expireID = proof.jobID
			}
			var expiresAt time.Time
			if err := pool.QueryRow(ctx, candidate.expire, expireID).Scan(&expiresAt); err != nil {
				t.Fatalf("commit future expiry: %v", err)
			}
			locker, lockerPID := beginMirrorLocker(ctx, t, pool, candidate.lock, lockID)

			request, err := http.NewRequestWithContext(ctx, http.MethodPost, proof.server.URL+"/api/v1/homebrew-mirror-materialisation-jobs/claim", bytes.NewBufferString(`{}`))
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(proof.materialiserToken))

			result := sendDuringMirrorLockWait(ctx, t, proof, pool, locker, lockerPID, candidate.pattern, expiresAt, request)
			var after string
			if err := pool.QueryRow(ctx, `SELECT coalesce((SELECT row_to_json(claim)::text FROM mirror_materialisation_job_claims claim WHERE materialisation_job_id=$1),'none')`, proof.jobID).Scan(&after); err != nil {
				t.Fatal(err)
			}
			if result.status != candidate.wantStatus || after != before {
				t.Fatalf("claim after expiry during lock wait = HTTP %d %q, claim unchanged=%v (before %s, after %s); want HTTP %d and no new or renewed lease", result.status, result.body, after == before, before, after, candidate.wantStatus)
			}
		})
	}
}

// AC3 of #1408: an identical receipt retried after success (a lost 201) gets
// the recorded result, even once the completed claim's lease has lapsed. A
// receipt that differs in any recorded field, or comes from another
// credential, still conflicts.
func TestMirrorMaterializationIdenticalReceiptReplayReturnsRecordedResult(t *testing.T) {
	t.Parallel()
	proof := newMirrorMaterializationProof(t)
	credential := proof.issueCredential(t)
	if credential.StatusCode != http.StatusCreated {
		t.Fatalf("issue credential: %d %s", credential.StatusCode, readProofBody(t, credential))
	}
	_ = readProofBody(t, credential)
	proof.createAndClaim(t)
	first := proof.record(t, false)
	if body := readProofBody(t, first); first.StatusCode != http.StatusCreated || len(body) != 0 {
		t.Fatalf("first receipt = %d %q, want empty 201", first.StatusCode, body)
	}
	ctx := context.Background()
	pool := proof.harness.AdminPool()
	readState := func() string {
		t.Helper()
		var state string
		if err := pool.QueryRow(ctx, `SELECT json_build_object(
			'records',(SELECT json_agg(row_to_json(record) ORDER BY materialisation_record_id) FROM mirror_materialisation_records record),
			'claim',(SELECT row_to_json(claim) FROM mirror_materialisation_job_claims claim WHERE materialisation_job_id=$1))::text`, proof.jobID).Scan(&state); err != nil {
			t.Fatal(err)
		}
		return state
	}
	recorded := readState()

	replay := proof.record(t, false)
	if body := readProofBody(t, replay); replay.StatusCode != http.StatusCreated || len(body) != 0 {
		t.Fatalf("identical receipt replay = %d %q, want the recorded empty 201", replay.StatusCode, body)
	}
	if state := readState(); state != recorded {
		t.Fatalf("identical replay changed state:\n before %s\n after  %s", recorded, state)
	}

	if _, err := pool.Exec(ctx, `UPDATE mirror_materialisation_job_claims SET claimed_at=clock_timestamp()-interval '20 minutes',lease_expires_at=clock_timestamp()-interval '1 second' WHERE materialisation_job_id=$1`, proof.jobID); err != nil {
		t.Fatalf("lapse completed claim lease: %v", err)
	}
	recorded = readState()
	late := proof.record(t, false)
	if body := readProofBody(t, late); late.StatusCode != http.StatusCreated || len(body) != 0 {
		t.Fatalf("identical receipt replay after lease lapse = %d %q, want the recorded empty 201", late.StatusCode, body)
	}
	if state := readState(); state != recorded {
		t.Fatalf("late identical replay changed state:\n before %s\n after  %s", recorded, state)
	}

	otherReceipt := fmt.Sprintf(`{"materialisationRecordId":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","receiptId":"cccccccc-cccc-4ccc-8ccc-cccccccccccc","materialisationJobId":"%s","materialisationJobDigest":"%s","claimLeaseId":"%s","claimLeaseGeneration":%d,"materialisationPlanId":"%s","materialisationPlanDigest":"%s","formulaName":"homebrew/core/wget","bottleTag":"arm64_sonoma","artefactSha256":"%s","mirrorUrl":"%s","upstreamUrl":"https://upstream.example.test/homebrew/wget.arm64_sonoma.bottle.tar.gz","upstreamArtefactSha256":"%s","servedUrl":"%s","servedArtefactSha256":"%s"}`,
		proof.jobID, proof.jobDigest, proof.claimLeaseID, proof.claimGeneration, proof.planID, proof.planDigest, proofArtefactSHA, proofMirrorURL, proofArtefactSHA, proofMirrorURL, proofArtefactSHA)
	request, err := http.NewRequest(http.MethodPost, proof.server.URL+"/api/v1/homebrew-mirror-materialisations", bytes.NewBufferString(otherReceipt))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(proof.materialiserToken))
	changed, err := proof.server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	if body := readProofBody(t, changed); changed.StatusCode != http.StatusConflict {
		t.Fatalf("same record id with another receipt id = %d %q, want 409", changed.StatusCode, body)
	}

	second := proof
	issued := second.issueCredential(t)
	if issued.StatusCode != http.StatusCreated {
		t.Fatalf("issue second credential: %d %s", issued.StatusCode, readProofBody(t, issued))
	}
	_ = readProofBody(t, issued)
	foreign := second.record(t, false)
	if body := readProofBody(t, foreign); foreign.StatusCode != http.StatusConflict {
		t.Fatalf("identical receipt from another credential = %d %q, want 409", foreign.StatusCode, body)
	}
	if state := readState(); state != recorded {
		t.Fatalf("refused replays changed state:\n before %s\n after  %s", recorded, state)
	}
}
