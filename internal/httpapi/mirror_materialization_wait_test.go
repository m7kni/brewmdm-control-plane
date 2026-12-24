package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"
)

// A receipt that arrived live cannot verify an object after its claim, job or
// credential expires while the production transaction waits for the claim lock.
// This pins the post-claim-read boundary, not completion-live validity across
// INSERT, FK, unique-index, WAL or COMMIT waits.
func TestMirrorMaterializationReceiptRefusesExpiryDuringClaimLockWait(t *testing.T) {
	t.Parallel()
	for _, expiry := range []string{"lease", "job", "credential"} {
		t.Run(expiry, func(t *testing.T) {
			proof := newMirrorMaterializationProof(t)
			credential := proof.issueCredential(t)
			if credential.StatusCode != http.StatusCreated {
				t.Fatalf("issue credential: %d %s", credential.StatusCode, readProofBody(t, credential))
			}
			_ = readProofBody(t, credential)
			proof.createAndClaim(t)

			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			pool := proof.harness.AdminPool()
			query := `UPDATE mirror_materialisation_job_claims SET lease_expires_at=clock_timestamp()+interval '3 seconds' WHERE materialisation_job_id=$1 RETURNING lease_expires_at`
			id := proof.jobID
			wantStatus := http.StatusConflict
			switch expiry {
			case "job":
				query = `UPDATE mirror_materialisation_jobs SET valid_until=clock_timestamp()+interval '3 seconds' WHERE materialisation_job_id=$1 RETURNING valid_until`
			case "credential":
				query = `UPDATE mirror_materialiser_credentials SET expires_at=clock_timestamp()+interval '3 seconds' WHERE credential_id=$1 RETURNING expires_at`
				id = proof.materialiserCredentialID
				wantStatus = http.StatusUnauthorized
			}
			var expiresAt time.Time
			if err := pool.QueryRow(ctx, query, id).Scan(&expiresAt); err != nil {
				t.Fatalf("commit future %s expiry: %v", expiry, err)
			}
			locker, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
				defer stop()
				_ = locker.Rollback(cleanup)
			}()
			var lockerPID int
			if err := locker.QueryRow(ctx, `SELECT pg_backend_pid() FROM mirror_materialisation_job_claims WHERE materialisation_job_id=$1 FOR UPDATE`, proof.jobID).Scan(&lockerPID); err != nil {
				t.Fatalf("lock claim: %v", err)
			}
			var before string
			if err := pool.QueryRow(ctx, `SELECT row_to_json(claim)::text FROM mirror_materialisation_job_claims claim WHERE materialisation_job_id=$1`, proof.jobID).Scan(&before); err != nil {
				t.Fatal(err)
			}

			body := fmt.Sprintf(`{"materialisationRecordId":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","receiptId":"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","materialisationJobId":"%s","materialisationJobDigest":"%s","claimLeaseId":"%s","claimLeaseGeneration":%d,"materialisationPlanId":"%s","materialisationPlanDigest":"%s","formulaName":"homebrew/core/wget","bottleTag":"arm64_sonoma","artefactSha256":"%s","mirrorUrl":"%s","upstreamUrl":"https://upstream.example.test/homebrew/wget.arm64_sonoma.bottle.tar.gz","upstreamArtefactSha256":"%s","servedUrl":"%s","servedArtefactSha256":"%s"}`,
				proof.jobID, proof.jobDigest, proof.claimLeaseID, proof.claimGeneration, proof.planID, proof.planDigest, proofArtefactSHA, proofMirrorURL, proofArtefactSHA, proofMirrorURL, proofArtefactSHA)
			request, err := http.NewRequestWithContext(ctx, http.MethodPost, proof.server.URL+"/api/v1/homebrew-mirror-materialisations", bytes.NewBufferString(body))
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(proof.materialiserToken))
			type outcome struct {
				status int
				body   []byte
				err    error
			}
			done := make(chan outcome, 1)
			go func() {
				response, err := proof.server.Client().Do(request)
				if err != nil {
					done <- outcome{err: err}
					return
				}
				body, err := io.ReadAll(response.Body)
				if closeErr := response.Body.Close(); err == nil {
					err = closeErr
				}
				done <- outcome{status: response.StatusCode, body: body, err: err}
			}()

			ticker := time.NewTicker(10 * time.Millisecond)
			defer ticker.Stop()
			for {
				var blocked, live bool
				if err := pool.QueryRow(ctx, `SELECT EXISTS (
					SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid))
					AND query LIKE '%FOR UPDATE OF claim%'), clock_timestamp() < $2`, lockerPID, expiresAt).Scan(&blocked, &live); err != nil {
					t.Fatalf("observe production claim-lock wait: %v", err)
				}
				if !live {
					t.Fatal("expiry preceded observed claim-lock contention; no causal witness")
				}
				if blocked {
					t.Logf("observed production receipt claim-lock wait before committed %s expiry %s", expiry, expiresAt)
					break
				}
				select {
				case <-ticker.C:
				case <-ctx.Done():
					t.Fatal("receipt did not enter claim-lock wait")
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
				t.Fatalf("release claim lock after expiry: %v", err)
			}
			var result outcome
			select {
			case result = <-done:
			case <-ctx.Done():
				t.Fatal("receipt did not finish")
			}
			if result.err != nil {
				t.Fatalf("receipt HTTP request: %v", result.err)
			}
			var records int
			var after string
			if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM mirror_materialisation_records), row_to_json(claim)::text FROM mirror_materialisation_job_claims claim WHERE materialisation_job_id=$1`, proof.jobID).Scan(&records, &after); err != nil {
				t.Fatal(err)
			}
			if result.status != wantStatus || records != 0 || after != before {
				t.Fatalf("receipt after %s expiry = HTTP %d %q, records=%d, claim unchanged=%v; want HTTP %d, zero records and unchanged active lease/generation", expiry, result.status, result.body, records, after == before, wantStatus)
			}
			// The same real endpoint boundary must refuse, never admit an artefact
			// from the rolled-back receipt, with durable missing-record evidence.
			admission := proof.admit(t, "77777777-7777-4777-8777-777777777777") //nolint:bodyclose // helper drains and closes body.
			assertMirrorAdmissionRefusal(t, admission, "endpoint after expired receipt")
			var decision, reason string
			if err := pool.QueryRow(ctx, `SELECT decision,reason FROM mirror_artefact_admission_decisions WHERE endpoint_id=$1`, proof.endpointID).Scan(&decision, &reason); err != nil {
				t.Fatal(err)
			}
			if decision != "refused" || reason != "no-materialisation-record" {
				t.Fatalf("endpoint decision = %s/%s, want refused/no-materialisation-record", decision, reason)
			}
		})
	}
}
