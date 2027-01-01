package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"sort"
	"strconv"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// TestOwnerOperationListSearchTreatsLikeMetacharactersLiterally drives the
// mounted owner operations route and the production command service over a
// real database. A search term is a substring, so a literal percent sign,
// underscore or backslash must match only operations whose package identity
// contains that character, never every operation.
func TestOwnerOperationListSearchTreatsLikeMetacharactersLiterally(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	t.Cleanup(cancel)
	harness := startLedgerSchemaHarness(t)
	pool := harness.ApplicationPool()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, execErr := pool.Exec(ctx, sql, args...); execErr != nil {
			t.Fatal(execErr)
		}
	}

	sessionToken := bytes.Repeat([]byte{0x51}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	csrfToken := bytes.Repeat([]byte{0x52}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	tokenDigest := sha256.Sum256(append([]byte("brewmdm.session-token/v1\x00"), sessionToken...))
	csrfDigest := sha256.Sum256(append([]byte("brewmdm.session-csrf/v1\x00"), csrfToken...))
	ownerID, sessionID := uuid.New(), uuid.New()
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, ownerID)
	exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, sessionID, ownerID, tokenDigest[:], csrfDigest[:])
	testdb.SignIn(ctx, t, pool, sessionID)

	// The effective-policy rows are the minimum Create needs to accept a target.
	publicKey := make([]byte, 65)
	publicKey[0] = 4
	exec(`INSERT INTO policy_signing_roots(epoch,instance_id,public_key,public_key_fingerprint,wrapping_key_version,nonce,ciphertext,tag,state,created_at)
		SELECT 1,instance_id,$1,$2,1,$3,$4,$5,'active',clock_timestamp() FROM brewmdm_instance_identity WHERE singleton`, publicKey, operationSearchDigest("root"), make([]byte, 12), make([]byte, 32), make([]byte, 16))
	exec(`INSERT INTO policy_baselines(id,revision,activated_by_owner_user_id,activated_at,signing_epoch,canonical_payload,canonical_payload_digest) VALUES($1,1,$2,clock_timestamp(),1,$3,$4)`, uuid.New(), ownerID, []byte("policy"), operationSearchDigest("baseline"))
	exec(`UPDATE policy_state SET current_baseline_revision=1,active_signing_epoch=1 WHERE singleton`)

	store := command.NewStore(pool)
	identities := []string{
		"homebrew/core/a_b",
		"homebrew/core/axb",
		"homebrew/core/100%",
		"homebrew/core/100x",
		"homebrew/core/a\\b",
	}
	identityByOperation := map[string]string{}
	var evidenceOperationID, evidenceEndpointID string
	for index, identity := range identities {
		endpointID, keyID := uuid.New(), uuid.New()
		exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES($1,$2,'test','active',$3,clock_timestamp(),'macos','/opt/homebrew')`, endpointID, endpointID.String(), ownerID)
		exec(`INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at) VALUES($1,$2,1,$3,'active',clock_timestamp())`, keyID, endpointID, []byte(uuid.NewString()))
		exec(`INSERT INTO policy_effective_bundles(device_id,effective_revision,baseline_revision,signing_epoch,issued_at,canonical_payload_digest,authenticated_envelope_digest,transport,transport_digest)
			VALUES($1,1,1,1,clock_timestamp(),$2,$3,$4,$5)`, endpointID, operationSearchDigest("effective"+endpointID.String()), operationSearchDigest("envelope"+endpointID.String()), []byte("transport"), operationSearchDigest("transport"+endpointID.String()))
		key := "search-escape-" + strconv.Itoa(index)
		created, createErr := store.Create(ctx, command.CreateInput{
			OwnerUserID: ownerID.String(), SessionID: sessionID.String(),
			IdempotencyDigest: operationSearchDigest("idempotency-" + key), RequestFingerprint: operationSearchDigest("request-" + key),
			Operation:         protocol.HomebrewPolicyOperationV1Install,
			Target:            protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/sl"},
			TargetEndpointIDs: []string{endpointID.String()},
		})
		if createErr != nil {
			t.Fatalf("Create(%s) error = %v", identity, createErr)
		}
		// Homebrew formula names cannot carry these characters through the
		// protocol validator, so the stored identity is set directly. The list
		// search reads only this column.
		if _, execErr := harness.AdminPool().Exec(ctx, `UPDATE operations SET package_identity=$2 WHERE id=$1`, created.Request.OperationID, identity); execErr != nil {
			t.Fatal(execErr)
		}
		identityByOperation[created.Request.OperationID] = identity
		if index == 0 {
			evidenceOperationID, evidenceEndpointID = created.Request.OperationID, endpointID.String()
		}
	}

	router := chi.NewRouter()
	if err := MountOwnerOperationRoutes(router, OwnerOperationRoutesConfig{
		Sessions: auth.NewStore(pool), Service: NewOwnerOperationService(store, 50),
		ExpectedOrigin: ownerOperationTestOrigin, IngressBytes: 4096, CursorUTF8Bytes: 128,
		PackageIdentityUTF8Bytes: 255, MaximumTargets: 16, ResponseBytes: 1 << 20,
	}); err != nil {
		t.Fatal(err)
	}
	t.Run("closed tap target on the first page", func(t *testing.T) {
		tap := uuid.New()
		exec(`WITH source AS (
 INSERT INTO tap_operations(id,tap_name,git_remote_url,connection_trust,credential_handoff,target_snapshot_digest,target_snapshot_json,created_by_user_id,created_at,request_digest,request_json)
 VALUES($1,'owner/tools','https://git.example.com/owner/tools.git','https-system-pki-same-origin/v1','none',sha256('tap snapshot'),'{}',$2,now(),sha256('tap request'),'{}') RETURNING id)
 INSERT INTO tap_operation_targets(operation_id,endpoint_id,active_key_id,active_key_fingerprint,authority_version,policy_effective_revision,policy_envelope_digest,state,created_at,terminal_at,terminal_disposition,closed_reason)
 SELECT source.id,endpoint_id,active_key_id,active_key_fingerprint,authority_version,policy_effective_revision,policy_envelope_digest,'failed',now(),now(),'failed','requester-ended'
 FROM source CROSS JOIN operation_targets t WHERE t.operation_id=$3`, tap, ownerID, evidenceOperationID)
		request := ownerOperationRequest(http.MethodGet, "/api/v1/operations", "", sessionToken, csrfToken)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		var list OwnerOperationList
		if err := json.Unmarshal(response.Body.Bytes(), &list); err != nil || response.Code != http.StatusOK || len(list.ClosedTaps) != 1 || list.ClosedTaps[0] != (command.ClosedTap{OperationID: tap.String(), EndpointID: evidenceEndpointID, TapName: "owner/tools", Reason: "requester-ended"}) {
			t.Fatalf("closed tap status=%d items=%v err=%v", response.Code, list.ClosedTaps, err)
		}
	})
	search := func(term string) []string {
		t.Helper()
		request := ownerOperationRequest(http.MethodGet, "/api/v1/operations?search="+url.QueryEscape(term), "", sessionToken, csrfToken)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("search %q = %d %s", term, response.Code, response.Body.String())
		}
		var list OwnerOperationList
		if err := json.Unmarshal(response.Body.Bytes(), &list); err != nil {
			t.Fatal(err)
		}
		matched := make([]string, 0, len(list.Items))
		for _, item := range list.Items {
			identity, ok := identityByOperation[item.OperationID]
			if !ok {
				t.Fatalf("search %q returned unknown operation %s", term, item.OperationID)
			}
			matched = append(matched, identity)
		}
		sort.Strings(matched)
		return matched
	}
	for _, test := range []struct {
		term string
		want []string
	}{
		{term: "_", want: []string{"homebrew/core/a_b"}},
		{term: "a_b", want: []string{"homebrew/core/a_b"}},
		{term: "%", want: []string{"homebrew/core/100%"}},
		{term: "100%", want: []string{"homebrew/core/100%"}},
		{term: "\\", want: []string{"homebrew/core/a\\b"}},
		{term: "a\\b", want: []string{"homebrew/core/a\\b"}},
		{term: "100x", want: []string{"homebrew/core/100x"}},
		{term: "A_B", want: []string{"homebrew/core/a_b"}},
	} {
		got := search(test.term)
		if len(got) != len(test.want) {
			t.Fatalf("search %q matched %q, want %q", test.term, got, test.want)
		}
		for index := range got {
			if got[index] != test.want[index] {
				t.Fatalf("search %q matched %q, want %q", test.term, got, test.want)
			}
		}
	}

	t.Run("target transition evidence", func(t *testing.T) {
		fixtureExec := func(sql string, args ...any) {
			t.Helper()
			if _, err := harness.AdminPool().Exec(ctx, sql, args...); err != nil {
				t.Fatal(err)
			}
		}
		type evidence struct {
			At     int64  `json:"at"`
			Source string `json:"source"`
		}
		assertEvidence := func(acceptance, terminal *evidence) {
			t.Helper()
			request := ownerOperationRequest(http.MethodGet, "/api/v1/operations/"+evidenceOperationID, "", sessionToken, csrfToken)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != http.StatusOK {
				t.Fatalf("detail = %d %s", response.Code, response.Body.String())
			}
			var detail struct {
				Operation struct {
					Targets []struct {
						EndpointID string    `json:"endpointId"`
						Queue      *evidence `json:"initialQueueEvidence"`
						Acceptance *evidence `json:"acceptanceEvidence"`
						Terminal   *evidence `json:"terminalEvidence"`
					} `json:"targets"`
				} `json:"operation"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &detail); err != nil {
				t.Fatal(err)
			}
			if len(detail.Operation.Targets) != 1 {
				t.Fatalf("expected one target: %s", response.Body.String())
			}
			target := detail.Operation.Targets[0]
			if target.EndpointID != evidenceEndpointID || target.Queue == nil || *target.Queue != (evidence{At: 100, Source: "queue-record"}) ||
				!reflect.DeepEqual(target.Acceptance, acceptance) || !reflect.DeepEqual(target.Terminal, terminal) {
				t.Fatalf("wrong target transition evidence: %s", response.Body.String())
			}
		}

		// Restore a valid package identity before addressing a detail record.
		fixtureExec(`UPDATE operations SET package_identity='homebrew/core/sl' WHERE id=$1`, evidenceOperationID)
		// Fixed, distinct timestamps catch substitutions of request creation or read time.
		fixtureExec(`UPDATE operation_targets SET created_at=to_timestamp(100) WHERE operation_id=$1`, evidenceOperationID)
		assertEvidence(nil, nil)

		attemptID := uuid.New()
		fixtureExec(`INSERT INTO operation_delivery_attempts
			(id,operation_id,endpoint_id,attempt_number,offer_digest,offer_json,state,offered_at,lease_expires_at)
			VALUES ($1,$2,$3,1,'offer','{}','acknowledged',to_timestamp(150),to_timestamp(300))`, attemptID, evidenceOperationID, evidenceEndpointID)
		fixtureExec(`INSERT INTO operation_acknowledgements
			(delivery_attempt_id,operation_id,endpoint_id,offer_digest,request_digest,request_json,receipt_json,journal_digest,acknowledged_at)
			VALUES ($1,$2,$3,'offer','request','{}','{}','journal',to_timestamp(200))`, attemptID, evidenceOperationID, evidenceEndpointID)
		fixtureExec(`UPDATE operation_targets SET state='acknowledged',current_delivery_attempt_id=$2 WHERE operation_id=$1`, evidenceOperationID, attemptID)
		accepted := &evidence{At: 200, Source: "agent-acknowledgement"}
		assertEvidence(accepted, nil)

		fixtureExec(`UPDATE operation_delivery_attempts SET state='lease-lost',terminal_at=to_timestamp(300),terminal_disposition='lease-lost' WHERE id=$1`, attemptID)
		fixtureExec(`UPDATE operation_targets SET state='queued',current_delivery_attempt_id=NULL WHERE operation_id=$1`, evidenceOperationID)
		assertEvidence(nil, nil)

		fixtureExec(`UPDATE operation_targets SET state='cancelled',terminal_at=to_timestamp(400),terminal_disposition='cancelled' WHERE operation_id=$1`, evidenceOperationID)
		assertEvidence(nil, &evidence{At: 400, Source: "terminal-record"})
	})

	t.Run("failure window uses completion and excludes active operations", func(t *testing.T) {
		if _, err := harness.AdminPool().Exec(ctx, `UPDATE operation_targets SET created_at=to_timestamp(100),state='failed',terminal_at=to_timestamp(500),terminal_disposition='attempts-exhausted' WHERE operation_id=$1`, evidenceOperationID); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			end  string
			want int
		}{
			{"1970-01-01T00:08:19Z", 0}, {"1970-01-02T00:08:20Z", 1}, {"1970-01-02T00:08:21Z", 0},
		} {
			request := ownerOperationRequest(http.MethodGet, "/api/v1/operations?state=completed-with-failures&completedBy="+tc.end, "", sessionToken, csrfToken)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			var list OwnerOperationList
			if err := json.Unmarshal(response.Body.Bytes(), &list); err != nil || response.Code != http.StatusOK || len(list.Items) != tc.want || (tc.want == 1 && list.Items[0].OperationID != evidenceOperationID) {
				t.Fatalf("window %s: %d %s", tc.end, response.Code, response.Body.String())
			}
		}
		request := ownerOperationRequest(http.MethodGet, "/api/v1/operations/"+evidenceOperationID, "", sessionToken, csrfToken)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		var detail struct {
			Operation OwnerOperationDetail `json:"operation"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &detail); err != nil || response.Code != http.StatusOK || len(detail.Operation.FailureGroups) != 1 || detail.Operation.FailureGroups[0].Outcome != "attempts-exhausted" || len(detail.Operation.Targets) != 1 || detail.Operation.Targets[0].FailureCause == nil || !detail.Operation.Targets[0].FailureCause.PolicyUnchanged {
			t.Fatalf("failure detail: %d %s", response.Code, response.Body.String())
		}
	})
}

func operationSearchDigest(value string) []byte {
	digest := sha256.Sum256([]byte(value))
	return digest[:]
}
