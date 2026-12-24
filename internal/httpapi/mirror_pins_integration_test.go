package httpapi

import (
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// TestMirrorPinsReadCurrentAssignmentAndOperation drives the pin read through
// each reason: the endpoint's current assignment (newest published and last
// reported), an admitted attempt, an unfinished materialisation job and the
// rollback window, which holds a superseded assignment until the endpoint has
// reported its newer one in effect for the window in the limits manifest.
func TestMirrorPinsReadCurrentAssignmentAndOperation(t *testing.T) {
	t.Parallel()
	proof := newMirrorMaterializationProof(t)
	fetch := func(token []byte) (int, string, []byte) {
		t.Helper()
		const input = `{"mirrorBaseUrl":"https://mirror.example.test/v2/homebrew/core/wget/blobs/"}`
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, proof.server.URL+"/api/v1/homebrew-mirror-pins", strings.NewReader(input))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		if token != nil {
			req.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(token))
		}
		resp, err := proof.server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, resp.Header.Get("Cache-Control"), readProofBody(t, resp)
	}
	issued := proof.issueCredential(t)
	if issued.StatusCode != http.StatusCreated {
		t.Fatalf("issue fixture credential: %d: %s", issued.StatusCode, readProofBody(t, issued))
	}
	proof.createAndClaim(t)
	first := "sha256:" + proofArtefactSHA
	const secondSHA = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	second := "sha256:" + secondSHA
	assertPins := func(step string, want map[string][]string) {
		t.Helper()
		status, cache, body := fetch(proof.materialiserToken)
		if status != http.StatusOK || cache != "no-store" {
			t.Fatalf("%s: authenticated pin report = %d %q: %s", step, status, cache, body)
		}
		var result struct {
			Objects map[string][]string `json:"objects"`
		}
		if err := json.Unmarshal(body, &result); err != nil {
			t.Fatal(err)
		}
		if !maps.EqualFunc(result.Objects, want, slices.Equal[[]string]) {
			t.Fatalf("%s: pin report = %s, want objects %v", step, body, want)
		}
	}
	assertPins("claimed job", map[string][]string{first: {"assigned-snapshot", "materialisation-job"}})
	for _, token := range [][]byte{nil, proof.agentToken} {
		if status, _, _ := fetch(token); status != http.StatusUnauthorized {
			t.Fatalf("pin report accepted a missing or wrong-audience credential: %d", status)
		}
	}
	response := proof.record(t, false)
	if body := readProofBody(t, response); response.StatusCode != http.StatusCreated {
		t.Fatalf("fixture record = %d: %s", response.StatusCode, body)
	}
	assertPins("recorded", map[string][]string{first: {"assigned-snapshot"}})
	const operationID = "77777777-7777-4777-8777-777777777777"
	response = proof.admit(t, operationID)
	if body := readProofBody(t, response); response.StatusCode != http.StatusNoContent {
		t.Fatalf("fixture admission = %d: %s", response.StatusCode, body)
	}
	assertPins("admitted", map[string][]string{first: {"assigned-snapshot", "in-flight-operation"}})

	// Publish a newer assignment to the endpoint as publication does: target
	// rows only, endpoint state untouched until the endpoint reports. Its
	// supersession time is older than the window, so only the endpoint's
	// reports keep the first assignment's object.
	window := mirrorRollbackWindowSeconds(t)
	pool := proof.harness.ApplicationPool()
	replacementID, replacementDigest := uuid.NewString(), proofDigest43("replacement")
	if _, err := pool.Exec(t.Context(), `
		INSERT INTO mirror_assignments (assignment_id,instance_id,assignment_revision,materialisation_plan_id,materialisation_plan_digest,assignment_raw,assignment_digest,created_by_owner_user_id,created_at)
		SELECT $1,instance_id,assignment_revision+1,materialisation_plan_id,materialisation_plan_digest,assignment_raw,$2,created_by_owner_user_id,clock_timestamp()-(($5::bigint+7200)*interval '1 second')
		FROM mirror_assignments WHERE assignment_id=$3;
		INSERT INTO mirror_assignment_targets (assignment_id,endpoint_id) VALUES ($1,$4);
		INSERT INTO mirror_materialisation_jobs (materialisation_job_id,materialisation_job_digest,assignment_id,assignment_revision,assignment_digest,
			materialisation_plan_id,materialisation_plan_digest,formula_name,bottle_tag,upstream_url,artefact_sha256,mirror_url,created_by_owner_user_id,created_at,valid_until)
		SELECT $6,$7,assignment_id,assignment_revision,assignment_digest,materialisation_plan_id,materialisation_plan_digest,'homebrew/core/wget','arm64_sonoma',
			'https://upstream.example.test/homebrew/wget.replacement.bottle.tar.gz',$8,'https://mirror.example.test/v2/homebrew/core/wget/blobs/sha256:'||$8,
			created_by_owner_user_id,clock_timestamp()-interval '2 hours',clock_timestamp()-interval '1 hour'
		FROM mirror_assignments WHERE assignment_id=$1`, pgx.QueryExecModeSimpleProtocol,
		replacementID, replacementDigest, proof.assignmentID, proof.endpointID, window, uuid.NewString(), proofDigest43("replacement-job"), secondSHA); err != nil {
		t.Fatalf("publish synthetic replacement assignment: %v", err)
	}
	assertPins("replacement published", map[string][]string{
		first:  {"assigned-snapshot", "in-flight-operation", "rollback-window"},
		second: {"assigned-snapshot"},
	})
	if _, err := pool.Exec(t.Context(), `
		UPDATE mirror_assignment_endpoint_state SET highest_assignment_id=$1,highest_assignment_revision=highest_assignment_revision+1,highest_assignment_digest=$2,effective_state=NULL,effective_at=NULL
		WHERE endpoint_id=$3`, pgx.QueryExecModeSimpleProtocol, replacementID, replacementDigest, proof.endpointID); err != nil {
		t.Fatalf("report synthetic replacement receipt: %v", err)
	}
	assertPins("replacement received", map[string][]string{
		first:  {"in-flight-operation", "rollback-window"},
		second: {"assigned-snapshot"},
	})
	if _, err := pool.Exec(t.Context(), `
		UPDATE operation_delivery_attempts SET state='cancelled',terminal_at=clock_timestamp(),terminal_disposition='cancelled' WHERE id=$1;
		UPDATE operation_targets SET state='cancelled',terminal_at=clock_timestamp(),terminal_disposition='cancelled' WHERE operation_id=$2`, pgx.QueryExecModeSimpleProtocol, proof.attemptID, operationID); err != nil {
		t.Fatalf("finish synthetic attempt: %v", err)
	}
	assertPins("attempt finished", map[string][]string{first: {"rollback-window"}, second: {"assigned-snapshot"}})
	setEffective := func(agoSeconds int64) {
		t.Helper()
		if _, err := pool.Exec(t.Context(), `
			UPDATE mirror_assignment_endpoint_state SET effective_state='selected',effective_at=clock_timestamp()-($1::bigint*interval '1 second')
			WHERE endpoint_id=$2`, pgx.QueryExecModeSimpleProtocol, agoSeconds, proof.endpointID); err != nil {
			t.Fatalf("report synthetic replacement effective: %v", err)
		}
	}
	setEffective(0)
	assertPins("replacement effective now", map[string][]string{first: {"rollback-window"}, second: {"assigned-snapshot"}})
	setEffective(window - 3600)
	assertPins("replacement effective inside the window", map[string][]string{first: {"rollback-window"}, second: {"assigned-snapshot"}})
	setEffective(window + 3600)
	assertPins("rollback window passed", map[string][]string{first: {}, second: {"assigned-snapshot"}})

	if _, err := pool.Exec(t.Context(), `UPDATE mirror_materialiser_credentials SET revoked_at=clock_timestamp() WHERE credential_id=$1`, proof.materialiserCredentialID); err != nil {
		t.Fatal(err)
	}
	if status, _, _ := fetch(proof.materialiserToken); status != http.StatusUnauthorized {
		t.Fatalf("revoked credential pin report = %d, want 401", status)
	}
}

// mirrorRollbackWindowSeconds reads the window from the limits manifest, its
// only source. It is read after the first pin read so that, before the route
// exists, the test fails on that read rather than on this file.
func mirrorRollbackWindowSeconds(t *testing.T) int64 {
	t.Helper()
	raw, err := os.ReadFile("../../api/mirror-retention-limits.v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var limits struct {
		RollbackWindowSeconds int64 `json:"rollbackWindowSeconds"`
	}
	if err := json.Unmarshal(raw, &limits); err != nil || limits.RollbackWindowSeconds <= 3600 {
		t.Fatalf("read rollback window from the limits manifest: %v", err)
	}
	return limits.RollbackWindowSeconds
}
