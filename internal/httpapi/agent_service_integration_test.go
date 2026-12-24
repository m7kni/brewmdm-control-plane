package httpapi

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/device"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	"github.com/m7kni/brewmdm-protocol/go/enrollmentcommitment"
	"github.com/m7kni/brewmdm-protocol/go/enrollmentrecord"
)

type agentEnrollmentPolicyRecorder struct{}

func (agentEnrollmentPolicyRecorder) LockEnrollmentPolicyCommitment(context.Context, pgx.Tx) (*int64, error) {
	epoch := int64(1)
	return &epoch, nil
}

func (agentEnrollmentPolicyRecorder) RecordEnrollmentPolicyBootstrap(_ context.Context, _ pgx.Tx, _, _, _ string, commitment endpoint.EnrollmentPolicyCommitment) (endpoint.EnrollmentPolicyCommitment, error) {
	return commitment, nil
}

type agentBindingVerifier struct {
	got    chan<- endpoint.ProofExpectation
	err    error
	called *bool
	after  func()
}

func (verifier agentBindingVerifier) Verify(_ context.Context, expected endpoint.ProofExpectation) error {
	if verifier.called != nil {
		*verifier.called = true
	}
	if verifier.got != nil {
		verifier.got <- expected
	}
	if verifier.after != nil {
		verifier.after()
	}
	return verifier.err
}

func TestAgentProductionBindingUsesConcreteTransactionServices(t *testing.T) {
	t.Parallel()
	harness := testdb.StartEmpty(t)
	config, err := NewAgentRoutesConfig(harness.ApplicationPool(), audit.NewPostgresAppender(), agentEnrollmentPolicyRecorder{}, "https://control.example.test")
	if err != nil {
		t.Fatalf("NewAgentRoutesConfig() error = %v", err)
	}
	if _, ok := config.Initiator.(*endpoint.ClaimInitiationService); !ok {
		t.Fatalf("Initiator = %T, want production claim initiation service", config.Initiator)
	}
	if _, ok := config.Preapproval.(*PostgresAgentPreapprovalVerifier); !ok {
		t.Fatalf("Preapproval = %T, want transaction-owned production verifier", config.Preapproval)
	}
	if _, ok := config.Challenges.(*endpoint.ClaimConsumptionChallengeService); !ok {
		t.Fatalf("Challenges = %T, want production claim challenge service", config.Challenges)
	}
	if _, ok := config.Completer.(*endpoint.ClaimCompletionService); !ok {
		t.Fatalf("Completer = %T, want production claim completion service", config.Completer)
	}
	if _, ok := config.AuthenticationChallenges.(*device.AuthenticationChallengeService); !ok {
		t.Fatalf("AuthenticationChallenges = %T, want production device challenge service", config.AuthenticationChallenges)
	}
	if _, ok := config.AuthenticationSessions.(*device.AuthenticationSessionService); !ok {
		t.Fatalf("AuthenticationSessions = %T, want production device session service", config.AuthenticationSessions)
	}
	if config.PublicOrigin != "https://control.example.test" {
		t.Fatalf("PublicOrigin = %q", config.PublicOrigin)
	}
}

func TestAuthenticatedHTTPDeviceSessionBindsReaderCapabilitiesToExactCandidate(t *testing.T) {
	t.Parallel()
	for _, tagged := range []bool{false, true} {
		name := "absent-tag-v1"
		if tagged {
			name = "tagged-v2"
		}
		t.Run(name, func(t *testing.T) {
			harness := startAgentPlatformHarness(t)
			ctx := context.Background()
			privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			publicKey, err := privateKey.PublicKey.Bytes()
			if err != nil {
				t.Fatal(err)
			}
			deviceID, keyID := uuid.NewString(), uuid.NewString()
			if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at)
		VALUES ($1, 'Capability endpoint', 'test', 'active', $2, clock_timestamp())`, deviceID, uuid.NewString()); err != nil {
				t.Fatalf("seed endpoint: %v", err)
			}
			if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_keys (id, device_id, generation, public_key, status, created_at)
		VALUES ($1, $2, 1, $3, 'active', clock_timestamp())`, keyID, deviceID, publicKey); err != nil {
				t.Fatalf("seed device key: %v", err)
			}
			config, err := NewAgentRoutesConfig(harness.ApplicationPool(), audit.NewPostgresAppender(), agentEnrollmentPolicyRecorder{}, "https://control.example.test")
			if err != nil {
				t.Fatal(err)
			}
			router := chi.NewRouter()
			if err := MountAgentRoutes(router, config); err != nil {
				t.Fatal(err)
			}

			canonicalCandidate, err := deviceauthv2.EncodeReaderCapabilityCandidateV2(deviceauthv2.ReaderCapabilityCandidateV2{
				SchemaID: deviceauthv2.ReaderCapabilityCandidateSchemaIDV2,
				DeviceID: deviceID, KeyID: keyID,
				ReaderCapabilities: []string{deviceauthv2.UpgradeSafetyReaderCapabilityV1},
			})
			if err != nil {
				t.Fatal(err)
			}
			candidate := []byte("{\n  \"schemaId\": \"" + deviceauthv2.ReaderCapabilityCandidateSchemaIDV2 + "\",\n  \"readerCapabilities\": [\"" + deviceauthv2.UpgradeSafetyReaderCapabilityV1 + "\"],\n  \"keyId\": \"" + keyID + "\",\n  \"deviceId\": \"" + deviceID + "\"\n}")
			if !tagged {
				canonicalCandidate, err = deviceauthv2.EncodeReaderCapabilityCandidateV1(deviceauthv2.ReaderCapabilityCandidateV1{
					DeviceID: deviceID, KeyID: keyID, ReaderCapabilities: []string{deviceauthv2.UpgradeSafetyReaderCapabilityV1},
				})
				if err != nil {
					t.Fatal(err)
				}
				candidate = []byte("{\n  \"readerCapabilities\": [\"" + deviceauthv2.UpgradeSafetyReaderCapabilityV1 + "\"],\n  \"keyId\": \"" + keyID + "\",\n  \"deviceId\": \"" + deviceID + "\"\n}")
			}
			if bytes.Equal(candidate, canonicalCandidate) {
				t.Fatal("non-canonical exact-byte fixture unexpectedly equals protocol encoder output")
			}
			challenge := requestDeviceAuthenticationChallenge(t, router, candidate)
			// Invalid discriminator forms must refuse at HTTP ingress, never retry V1.
			for _, tag := range []string{`null`, `"unknown"`, `42`, `{"nested":true}`} {
				invalid := []byte(`{"schemaId":` + tag + `,"deviceId":"` + deviceID + `","keyId":"` + keyID + `"}`)
				request := httptest.NewRequest(http.MethodPost, "/agent/v1/authentication/challenges", bytes.NewReader(invalid))
				request.Header.Set("Content-Type", "application/json")
				response := httptest.NewRecorder()
				router.ServeHTTP(response, request)
				if response.Code != http.StatusBadRequest {
					t.Fatalf("invalid schema tag %s: status=%d", tag, response.Code)
				}
			}
			wantDigest := sha256.Sum256(candidate)
			if challenge.BodyDigest != base64.RawURLEncoding.EncodeToString(wantDigest[:]) {
				t.Fatalf("challenge body digest = %q, want exact candidate digest", challenge.BodyDigest)
			}
			var storedDigest []byte
			var storedCapabilities []string
			if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT body_digest, reader_capabilities
		FROM device_authentication_challenges WHERE id = $1`, challenge.ChallengeID).Scan(&storedDigest, &storedCapabilities); err != nil {
				t.Fatalf("read pending challenge: %v", err)
			}
			if !bytes.Equal(storedDigest, wantDigest[:]) || len(storedCapabilities) != 1 || storedCapabilities[0] != deviceauthv2.UpgradeSafetyReaderCapabilityV1 {
				t.Fatalf("pending challenge digest/capabilities = %x/%v", storedDigest, storedCapabilities)
			}

			proof := signedDeviceAuthenticationSubmission(t, privateKey, challenge, challenge.BodyDigest)
			response := requestDeviceAuthenticationSession(t, router, proof, "capability-session-01")
			if response.Code != http.StatusOK {
				t.Fatalf("session response=%d body=%q", response.Code, response.Body.String())
			}
			var issued struct {
				Session struct {
					SessionToken string `json:"sessionToken"`
				} `json:"session"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &issued); err != nil || issued.Session.SessionToken == "" {
				t.Fatalf("decode issued session: token=%q err=%v", issued.Session.SessionToken, err)
			}
			replay := requestDeviceAuthenticationSession(t, router, proof, "capability-session-01")
			var replayed struct {
				CredentialState string          `json:"credentialState"`
				Receipt         json.RawMessage `json:"receipt"`
			}
			var original struct {
				Receipt json.RawMessage `json:"receipt"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &original); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(replay.Body.Bytes(), &replayed); err != nil {
				t.Fatal(err)
			}
			if replay.Code != http.StatusOK || replayed.CredentialState != "not-reissued" || !bytes.Equal(replayed.Receipt, original.Receipt) {
				t.Fatalf("exact session replay changed receipt or reissued credentials: %d %q", replay.Code, replay.Body.String())
			}
			var hasReadiness bool
			if err := harness.ApplicationPool().QueryRow(ctx, `SELECT EXISTS (SELECT FROM managed_script_readiness WHERE device_id=$1)`, deviceID).Scan(&hasReadiness); err != nil || hasReadiness {
				t.Fatalf("session mint or replay backfilled a legacy endpoint: %v", err)
			}
			if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_script_readiness (device_id, instance_id) SELECT $1, instance_id FROM brewmdm_instance_identity`, deviceID); err == nil {
				t.Fatal("legacy endpoint without an approved claim became pending")
			}
			var sessionCapabilities []string
			if err := harness.ApplicationPool().QueryRow(ctx, `SELECT reader_capabilities FROM device_sessions`).Scan(&sessionCapabilities); err != nil {
				t.Fatalf("read session capabilities: %v", err)
			}
			if len(sessionCapabilities) != 1 || sessionCapabilities[0] != deviceauthv2.UpgradeSafetyReaderCapabilityV1 {
				t.Fatalf("session capabilities = %v", sessionCapabilities)
			}

			legacyCandidate, err := deviceauthv2.EncodeReaderCapabilityCandidateV1(deviceauthv2.ReaderCapabilityCandidateV1{DeviceID: deviceID, KeyID: keyID})
			if err != nil {
				t.Fatal(err)
			}
			legacyChallenge := requestDeviceAuthenticationChallenge(t, router, legacyCandidate)
			legacyProof := signedDeviceAuthenticationSubmission(t, privateKey, legacyChallenge, legacyChallenge.BodyDigest)
			legacyResponse := requestDeviceAuthenticationSession(t, router, legacyProof, "capability-session-legacy")
			if legacyResponse.Code != http.StatusOK {
				t.Fatalf("legacy session response=%d body=%q", legacyResponse.Code, legacyResponse.Body.String())
			}
			var legacyCapabilities []string
			if err := harness.ApplicationPool().QueryRow(ctx, `SELECT reader_capabilities FROM device_sessions WHERE authentication_challenge_id = $1`, legacyChallenge.ChallengeID).Scan(&legacyCapabilities); err != nil {
				t.Fatalf("read legacy session capabilities: %v", err)
			}
			if len(legacyCapabilities) != 0 {
				t.Fatalf("legacy session capabilities = %v, want empty", legacyCapabilities)
			}

			// A tagged empty set is independently admitted, without promoting the earlier session.
			emptyCandidate := []byte("{ \"keyId\": \"" + keyID + "\", \"schemaId\": \"" + deviceauthv2.ReaderCapabilityCandidateSchemaIDV2 + "\", \"deviceId\": \"" + deviceID + "\" }")
			emptyChallenge := requestDeviceAuthenticationChallenge(t, router, emptyCandidate)
			emptyDigest := sha256.Sum256(emptyCandidate)
			if emptyChallenge.BodyDigest != base64.RawURLEncoding.EncodeToString(emptyDigest[:]) {
				t.Fatal("tagged empty candidate lost exact digest")
			}
			// The enforcement vocabulary is valid wire and storable; SQL stays closed outside it.
			newCandidate, err := deviceauthv2.EncodeReaderCapabilityCandidateV2(deviceauthv2.ReaderCapabilityCandidateV2{
				SchemaID: deviceauthv2.ReaderCapabilityCandidateSchemaIDV2, DeviceID: deviceID, KeyID: keyID,
				ReaderCapabilities: []string{deviceauthv2.VersionCeilingsEnforcementCapabilityV1},
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := device.DecodeAuthenticationCandidate(newCandidate); err != nil {
				t.Fatalf("new capability did not pass shared decoder: %v", err)
			}
			// Pin the storage boundary itself: the app-role insert of the new capability
			// succeeds, and a set outside the protocol's closed vocabulary fails the
			// capability CHECK, not a decoder, permission, uniqueness or identity check.
			// The probe row is 'replaced' so it never meets the one-pending-row index.
			insertChallenge := func(set []string) error {
				t.Helper()
				tx, err := harness.ApplicationPool().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				_, insertErr := tx.Exec(ctx, `INSERT INTO device_authentication_challenges
		(id, device_id, key_id, challenge_digest, body_digest, reader_capabilities, purpose, status, issued_at, expires_at)
		SELECT $1, device_id, key_id, challenge_digest, body_digest, $2::text[], purpose, 'replaced', issued_at, expires_at
		FROM device_authentication_challenges WHERE id = $3`, uuid.NewString(), set, emptyChallenge.ChallengeID)
				if err := tx.Rollback(ctx); err != nil {
					t.Fatal(err)
				}
				return insertErr
			}
			if err := insertChallenge([]string{deviceauthv2.VersionCeilingsEnforcementCapabilityV1}); err != nil {
				t.Fatalf("new capability storage = %v, want stored", err)
			}
			for _, set := range [][]string{
				{deviceauthv2.VersionCeilingsEnforcementCapabilityV1, deviceauthv2.UpgradeSafetyReaderCapabilityV1},
				{deviceauthv2.VersionCeilingsEnforcementCapabilityV1, deviceauthv2.VersionCeilingsEnforcementCapabilityV1},
				{deviceauthv2.VersionCeilingsEnforcementCapabilityV1, "unknown-reader/v1"},
			} {
				var constraintErr *pgconn.PgError
				if insertErr := insertChallenge(set); !errors.As(insertErr, &constraintErr) || constraintErr.Code != "23514" || constraintErr.ConstraintName != "device_authentication_challenges_reader_capabilities_check" {
					t.Fatalf("storage of %v = %v, want capability CHECK violation", set, insertErr)
				}
			}
			// The shipped CHECK no longer refuses any decodable set, so a test-owned
			// constraint supplies the SQL refusal the supersession rollback is proved on.
			const fixtureRefusal = "fixture_refuses_version_ceilings"
			if _, err := harness.MigrationPool().Exec(ctx, `ALTER TABLE device_authentication_challenges
		ADD CONSTRAINT `+fixtureRefusal+` CHECK (NOT reader_capabilities @> ARRAY['version-ceilings-enforcement/v1']::text[])`); err != nil {
				t.Fatalf("add fixture refusal: %v", err)
			}
			randomBytes := make([]byte, 1024)
			if _, err := rand.Read(randomBytes); err != nil {
				t.Fatal(err)
			}
			randomSource := bytes.NewReader(randomBytes)
			observer := &authenticationSQLTrace{}
			poolConfig := harness.ApplicationPool().Config()
			poolConfig.ConnConfig.Tracer = observer
			observedPool, err := pgxpool.NewWithConfig(ctx, poolConfig)
			if err != nil {
				t.Fatal("create observed application pool")
			}
			defer observedPool.Close()
			closedService := device.NewAuthenticationChallengeService(observedPool, randomSource)
			closedConfig := config
			closedConfig.AuthenticationChallenges = closedService
			closedRouter := chi.NewRouter()
			if err := MountAgentRoutes(closedRouter, closedConfig); err != nil {
				t.Fatal(err)
			}
			var beforeChallenges, beforeSessions int
			if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM device_authentication_challenges), (SELECT count(*) FROM device_sessions)`).Scan(&beforeChallenges, &beforeSessions); err != nil {
				t.Fatal(err)
			}
			newRequest := httptest.NewRequest(http.MethodPost, "/agent/v1/authentication/challenges", bytes.NewReader(newCandidate))
			newRequest = newRequest.WithContext(context.WithValue(newRequest.Context(), authenticationTraceRequestKey{}, observer))
			newRequest.Header.Set("Content-Type", "application/json")
			newResponse := httptest.NewRecorder()
			closedRouter.ServeHTTP(newResponse, newRequest)
			if newResponse.Code != http.StatusUnauthorized || randomSource.Len() == len(randomBytes) {
				t.Fatalf("new set must reach issuance then SQL refusal: status=%d randomnessRemaining=%d", newResponse.Code, randomSource.Len())
			}
			observer.mu.Lock()
			observations := append([]authenticationSQLObservation(nil), observer.observations...)
			observer.mu.Unlock()
			if len(observations) != 2 || observations[0].query != "supersede" || observations[0].failed || observations[0].rows != 1 || observations[1].query != "insert" || observations[1].code != "23514" || observations[1].constraint != fixtureRefusal {
				t.Fatalf("actual HTTP Issue SQL causality missing: %+v", observations)
			}
			t.Logf("actual HTTP Issue SQL causality: %+v", observations)
			var afterChallenges, afterSessions int
			var pendingStatus string
			if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM device_authentication_challenges), (SELECT count(*) FROM device_sessions), status FROM device_authentication_challenges WHERE id = $1`, emptyChallenge.ChallengeID).Scan(&afterChallenges, &afterSessions, &pendingStatus); err != nil {
				t.Fatal(err)
			}
			if beforeChallenges != afterChallenges || beforeSessions != afterSessions || pendingStatus != "pending" {
				t.Fatalf("SQL refusal did not roll back supersession: challenges %d/%d sessions %d/%d status %s", beforeChallenges, afterChallenges, beforeSessions, afterSessions, pendingStatus)
			}
			if _, err := harness.MigrationPool().Exec(ctx, `ALTER TABLE device_authentication_challenges DROP CONSTRAINT `+fixtureRefusal); err != nil {
				t.Fatalf("drop fixture refusal: %v", err)
			}
			emptyProof := signedDeviceAuthenticationSubmission(t, privateKey, emptyChallenge, emptyChallenge.BodyDigest)
			// Complete the empty session and replay the old-only session concurrently.
			var emptyResponse, oldReplay *httptest.ResponseRecorder
			var completions sync.WaitGroup
			completions.Add(2)
			go func() {
				defer completions.Done()
				emptyResponse = requestDeviceAuthenticationSession(t, router, emptyProof, "capability-session-empty")
			}()
			go func() {
				defer completions.Done()
				oldReplay = requestDeviceAuthenticationSession(t, router, proof, "capability-session-01")
			}()
			completions.Wait()
			if emptyResponse.Code != http.StatusOK || oldReplay.Code != http.StatusOK {
				t.Fatalf("concurrent sessions: empty=%d old=%d", emptyResponse.Code, oldReplay.Code)
			}
			var emptyCapabilities, retainedCapabilities []string
			if err := harness.ApplicationPool().QueryRow(ctx, `SELECT reader_capabilities FROM device_sessions WHERE authentication_challenge_id = $1`, emptyChallenge.ChallengeID).Scan(&emptyCapabilities); err != nil {
				t.Fatal(err)
			}
			if err := harness.ApplicationPool().QueryRow(ctx, `SELECT reader_capabilities FROM device_sessions WHERE authentication_challenge_id = $1`, challenge.ChallengeID).Scan(&retainedCapabilities); err != nil {
				t.Fatal(err)
			}
			if len(emptyCapabilities) != 0 || len(retainedCapabilities) != 1 || retainedCapabilities[0] != deviceauthv2.UpgradeSafetyReaderCapabilityV1 {
				t.Fatalf("session isolation lost: empty=%v old=%v", emptyCapabilities, retainedCapabilities)
			}
			if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE device_sessions SET reader_capabilities = ARRAY[]::text[] WHERE authentication_challenge_id = $1`, challenge.ChallengeID); err == nil {
				t.Fatal("application role mutated immutable session capabilities")
			}

			second := requestDeviceAuthenticationChallenge(t, router, candidate)
			changedDigest := sha256.Sum256(legacyCandidate)
			changedProof := signedDeviceAuthenticationSubmission(t, privateKey, second, base64.RawURLEncoding.EncodeToString(changedDigest[:]))
			refused := requestDeviceAuthenticationSession(t, router, changedProof, "capability-session-02")
			if refused.Code != http.StatusUnauthorized {
				t.Fatalf("changed-candidate response=%d body=%q, want opaque unauthorized", refused.Code, refused.Body.String())
			}
			var sessionCount int
			var challengeStatus string
			if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT (SELECT count(*) FROM device_sessions), status
		FROM device_authentication_challenges WHERE id = $1`, second.ChallengeID).Scan(&sessionCount, &challengeStatus); err != nil {
				t.Fatalf("read changed-candidate effects: %v", err)
			}
			if sessionCount != 3 || challengeStatus != "failed" {
				t.Fatalf("changed-candidate effects sessions=%d challenge=%q, want 3/failed", sessionCount, challengeStatus)
			}
		})
	}
}

// Every capability set the protocol's V2 candidate accepts must be issued a
// challenge and a session that both carry exactly that set (#1416). A set the
// V2 candidate refuses, and any new capability on an untagged V1 candidate,
// must still be refused at ingress without leaving a challenge.
func TestAuthenticatedHTTPDeviceSessionStoresEveryV2ReaderCapabilitySet(t *testing.T) {
	t.Parallel()
	harness := startAgentPlatformHarness(t)
	ctx := t.Context()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := privateKey.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	deviceID, keyID := uuid.NewString(), uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at)
		VALUES ($1, 'Capability set endpoint', 'test', 'active', $2, clock_timestamp())`, deviceID, uuid.NewString()); err != nil {
		t.Fatalf("seed endpoint: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_keys (id, device_id, generation, public_key, status, created_at)
		VALUES ($1, $2, 1, $3, 'active', clock_timestamp())`, keyID, deviceID, publicKey); err != nil {
		t.Fatalf("seed device key: %v", err)
	}
	config, err := NewAgentRoutesConfig(harness.ApplicationPool(), audit.NewPostgresAppender(), agentEnrollmentPolicyRecorder{}, "https://control.example.test")
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := MountAgentRoutes(router, config); err != nil {
		t.Fatal(err)
	}

	for index, set := range [][]string{
		{},
		{deviceauthv2.UpgradeSafetyReaderCapabilityV1},
		{deviceauthv2.VersionCeilingsEnforcementCapabilityV1},
		{deviceauthv2.UpgradeSafetyReaderCapabilityV1, deviceauthv2.VersionCeilingsEnforcementCapabilityV1},
	} {
		t.Run("accepted/"+strings.Join(set, "+"), func(t *testing.T) {
			candidate, err := deviceauthv2.EncodeReaderCapabilityCandidateV2(deviceauthv2.ReaderCapabilityCandidateV2{
				SchemaID: deviceauthv2.ReaderCapabilityCandidateSchemaIDV2, DeviceID: deviceID, KeyID: keyID, ReaderCapabilities: set,
			})
			if err != nil {
				t.Fatal(err)
			}
			challenge := requestDeviceAuthenticationChallenge(t, router, candidate)
			proof := signedDeviceAuthenticationSubmission(t, privateKey, challenge, challenge.BodyDigest)
			response := requestDeviceAuthenticationSession(t, router, proof, fmt.Sprintf("capability-set-session-%02d", index))
			if response.Code != http.StatusOK {
				t.Fatalf("session response=%d body=%q", response.Code, response.Body.String())
			}
			var challengeSet, sessionSet []string
			if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT challenge.reader_capabilities, session.reader_capabilities
		FROM device_authentication_challenges AS challenge
		JOIN device_sessions AS session ON session.authentication_challenge_id = challenge.id
		WHERE challenge.id = $1`, challenge.ChallengeID).Scan(&challengeSet, &sessionSet); err != nil {
				t.Fatalf("read stored capability sets: %v", err)
			}
			if !slices.Equal(challengeSet, set) || !slices.Equal(sessionSet, set) {
				t.Fatalf("stored challenge=%v session=%v, want %v", challengeSet, sessionSet, set)
			}
		})
	}

	tag := `"schemaId":"` + deviceauthv2.ReaderCapabilityCandidateSchemaIDV2 + `",`
	for _, refused := range []struct{ name, tag, set string }{
		{"unsorted", tag, `["version-ceilings-enforcement/v1","upgrade-safety-reader/v1"]`},
		{"duplicate", tag, `["version-ceilings-enforcement/v1","version-ceilings-enforcement/v1"]`},
		{"unknown", tag, `["unknown-reader/v1"]`},
		{"explicit-empty", tag, `[]`},
		{"untagged-new-capability", "", `["version-ceilings-enforcement/v1"]`},
	} {
		t.Run("refused/"+refused.name, func(t *testing.T) {
			var before, after int
			if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM device_authentication_challenges`).Scan(&before); err != nil {
				t.Fatal(err)
			}
			body := `{` + refused.tag + `"deviceId":"` + deviceID + `","keyId":"` + keyID + `","readerCapabilities":` + refused.set + `}`
			request := httptest.NewRequest(http.MethodPost, "/agent/v1/authentication/challenges", strings.NewReader(body))
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM device_authentication_challenges`).Scan(&after); err != nil {
				t.Fatal(err)
			}
			if response.Code != http.StatusBadRequest || after != before {
				t.Fatalf("refused candidate: status=%d challenges %d/%d, want 400 and no new row", response.Code, before, after)
			}
		})
	}
}

// The observer retains only statement identity and non-secret result metadata.
// A dedicated cloned app pool plus a request-context marker excludes setup and
// supplementary storage probes. It never records SQL arguments or error text.
type authenticationTraceRequestKey struct{}
type authenticationTraceQueryKey struct{}
type authenticationSQLObservation struct {
	query      string
	rows       int64
	failed     bool
	code       string
	constraint string
}
type authenticationSQLTrace struct {
	mu           sync.Mutex
	observations []authenticationSQLObservation
}

func (trace *authenticationSQLTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if ctx.Value(authenticationTraceRequestKey{}) != trace {
		return ctx
	}
	query := ""
	if strings.HasPrefix(data.SQL, "-- name: SupersedePendingDeviceAuthenticationChallenges ") {
		query = "supersede"
	}
	if strings.HasPrefix(data.SQL, "-- name: CreateDeviceSessionAuthenticationChallenge ") {
		query = "insert"
	}
	return context.WithValue(ctx, authenticationTraceQueryKey{}, query)
}
func (trace *authenticationSQLTrace) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	query, _ := ctx.Value(authenticationTraceQueryKey{}).(string)
	if ctx.Value(authenticationTraceRequestKey{}) != trace || query == "" {
		return
	}
	observation := authenticationSQLObservation{query: query, rows: data.CommandTag.RowsAffected(), failed: data.Err != nil}
	var pgErr *pgconn.PgError
	if errors.As(data.Err, &pgErr) {
		observation.code, observation.constraint = pgErr.Code, pgErr.ConstraintName
	}
	trace.mu.Lock()
	defer trace.mu.Unlock()
	trace.observations = append(trace.observations, observation)
}

type deviceAuthenticationHTTPChallenge struct {
	InstanceID  string `json:"instanceId"`
	Challenge   string `json:"challenge"`
	ChallengeID string `json:"challengeId"`
	DeviceID    string `json:"deviceId"`
	KeyID       string `json:"keyId"`
	IssuedAt    uint64 `json:"issuedAt"`
	ExpiresAt   uint64 `json:"expiresAt"`
	BodyDigest  string `json:"bodyDigest"`
}

func requestDeviceAuthenticationChallenge(t *testing.T, router http.Handler, candidate []byte) deviceAuthenticationHTTPChallenge {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, "/agent/v1/authentication/challenges", bytes.NewReader(candidate))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("challenge response=%d body=%q", response.Code, response.Body.String())
	}
	if _, err := deviceauthv2.DecodeDeviceAuthenticationTransportV2(response.Body.Bytes()); err != nil {
		t.Fatalf("decode challenge transport: %v", err)
	}
	var challenge deviceAuthenticationHTTPChallenge
	if err := json.Unmarshal(response.Body.Bytes(), &challenge); err != nil {
		t.Fatalf("decode challenge: %v", err)
	}
	return challenge
}

func signedDeviceAuthenticationSubmission(t *testing.T, privateKey *ecdsa.PrivateKey, challenge deviceAuthenticationHTTPChallenge, bodyDigest string) []byte {
	t.Helper()
	envelope := deviceauthv2.SignedEnvelope{
		ProtocolVersion: uint8(deviceauthv2.DeviceAuthenticationV2ProtocolVersion),
		InstanceID:      challenge.InstanceID, ProofKind: "device-session",
		Challenge: challenge.Challenge, ChallengeID: challenge.ChallengeID,
		DeviceID: challenge.DeviceID, KeyID: challenge.KeyID,
		Method: "POST", RegisteredRoute: "/agent/v1/authentication/session",
		IssuedAt: challenge.IssuedAt, ExpiresAt: challenge.ExpiresAt, BodyDigest: bodyDigest,
	}
	signed, err := deviceauthv2.BuildSignedBytes(envelope)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(signed)
	r, s, err := ecdsa.Sign(rand.Reader, privateKey, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	if s.Cmp(new(big.Int).Rsh(new(big.Int).Set(privateKey.Params().N), 1)) > 0 {
		s.Sub(privateKey.Params().N, s)
	}
	width := int(deviceauthv2.DeviceAuthenticationV2SignatureBytes / 2)
	rawSignature := make([]byte, int(deviceauthv2.DeviceAuthenticationV2SignatureBytes))
	r.FillBytes(rawSignature[:width])
	s.FillBytes(rawSignature[width:])
	proof, err := json.Marshal(map[string]any{
		"messageType": "proof-submission", "protocolVersion": deviceauthv2.DeviceAuthenticationV2ProtocolVersion,
		"challenge": challenge.Challenge, "challengeId": challenge.ChallengeID,
		"deviceId": challenge.DeviceID, "keyId": challenge.KeyID,
		"bodyDigest": bodyDigest, "signature": base64.RawURLEncoding.EncodeToString(rawSignature),
	})
	if err != nil {
		t.Fatal(err)
	}
	return proof
}

func requestDeviceAuthenticationSession(t *testing.T, router http.Handler, proof []byte, idempotencyKey string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, "/agent/v1/authentication/session", bytes.NewReader(proof))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Idempotency-Key", idempotencyKey)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	return response
}

func TestAuthenticatedHTTPEnrollmentKeepsPlatformBindingImmutable(t *testing.T) {
	t.Parallel()
	harness := startAgentPlatformHarness(t)
	ctx := context.Background()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := privateKey.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	claimID, deviceID, keyID := uuid.NewString(), uuid.NewString(), uuid.NewString()
	secret := bytes.Repeat([]byte{0x91}, int(deviceauthv2.DeviceAuthenticationV2CredentialBytes))
	secretDigest, keyFingerprint := sha256.Sum256(secret), sha256.Sum256(publicKey)
	ownerID := uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_enrollment_claims (
			id, reserved_device_id, reserved_key_id, secret_digest, locator_digest, public_key, key_fingerprint,
			proposed_name, endpoint_update_variant, device_identity_custody, status, created_at, expires_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, 'HTTP enrolled Mac', 'test', $8, 'approved', clock_timestamp(), clock_timestamp() + interval '1 hour')`,
		claimID, deviceID, keyID, secretDigest[:], bytes.Repeat([]byte{0x92}, 32), publicKey, keyFingerprint[:], enrollmentrecord.DeviceEnrollmentRecordV1DeviceIdentityCustody); err != nil {
		t.Fatalf("seed approved enrollment claim: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_enrollment_approvals (receipt_id, claim_id, owner_user_id, decision, decided_at, idempotency_digest, request_fingerprint)
		VALUES ($1, $2, $3, 'approved', clock_timestamp(), $4, $5)`,
		uuid.NewString(), claimID, ownerID, []byte("http-enrollment-approval"), []byte("http-enrollment-approval-request")); err != nil {
		t.Fatalf("seed enrollment approval: %v", err)
	}
	config, err := NewAgentRoutesConfig(harness.ApplicationPool(), audit.NewPostgresAppender(), agentEnrollmentPolicyRecorder{}, "https://control.example.test")
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := MountAgentRoutes(router, config); err != nil {
		t.Fatal(err)
	}

	challengeRequest := authenticatedEnrollmentRequest(http.MethodPost, "/agent/v1/enrollment/challenges", claimID, secret, []byte(`{"homebrewPrefix":"/opt/homebrew","platform":"macos"}`))
	challengeResponse := httptest.NewRecorder()
	router.ServeHTTP(challengeResponse, challengeRequest)
	if challengeResponse.Code != http.StatusOK {
		t.Fatalf("challenge response=%d body=%q", challengeResponse.Code, challengeResponse.Body.String())
	}
	challenge, err := enrollmentcommitment.DecodeChallengeTransport(challengeResponse.Body.Bytes())
	if err != nil {
		t.Fatalf("decode authenticated enrollment challenge: %v", err)
	}
	submission, err := signedHTTPEnrollmentSubmission(privateKey, challenge)
	if err != nil {
		t.Fatal(err)
	}
	rawSubmission, err := json.Marshal(submission)
	if err != nil {
		t.Fatal(err)
	}
	completionRequest := authenticatedEnrollmentRequest(http.MethodPost, "/agent/v1/enrollment/complete", claimID, secret, rawSubmission)
	completionRequest.Header.Set("Idempotency-Key", "authenticated-enrollment-01")
	// Force the pending insert to fail after endpoint creation. The same
	// approved claim and challenge must still be usable when storage recovers.
	if _, err := harness.MigrationPool().Exec(ctx, `ALTER TABLE managed_script_readiness ADD CONSTRAINT fixture_refuse_pending CHECK (false)`); err != nil {
		t.Fatal(err)
	}
	repeatCompletion := func() *httptest.ResponseRecorder {
		req := authenticatedEnrollmentRequest(http.MethodPost, "/agent/v1/enrollment/complete", claimID, secret, rawSubmission)
		req.Header.Set("Idempotency-Key", "authenticated-enrollment-01")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		return response
	}
	if failed := repeatCompletion(); failed.Code != http.StatusServiceUnavailable || bytes.Contains(failed.Body.Bytes(), []byte(`"sessionToken"`)) {
		t.Fatalf("readiness failure = %d, want 503 without a session (#4812)", failed.Code)
	}
	var rolledBack bool
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT NOT EXISTS (SELECT FROM managed_endpoints WHERE id=$1)
		AND NOT EXISTS (SELECT FROM managed_script_readiness WHERE device_id=$1)
		AND EXISTS (SELECT FROM device_enrollment_claims WHERE id=$2 AND status='approved')`, deviceID, claimID).Scan(&rolledBack); err != nil || !rolledBack {
		t.Fatalf("failed pending insert escaped claim transaction: %v", err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `ALTER TABLE managed_script_readiness DROP CONSTRAINT fixture_refuse_pending`); err != nil {
		t.Fatal(err)
	}
	completionResponse := httptest.NewRecorder()
	router.ServeHTTP(completionResponse, completionRequest)
	if completionResponse.Code != http.StatusOK {
		t.Fatalf("completion response=%d body=%q", completionResponse.Code, completionResponse.Body.String())
	}

	var pending bool
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT instance_id=(SELECT instance_id FROM brewmdm_instance_identity WHERE singleton)
		AND first_acknowledged_at IS NULL AND publication_id IS NULL AND refused_at IS NULL AND reason IS NULL AND inspection_digest IS NULL
		FROM managed_script_readiness WHERE device_id=$1`, deviceID).Scan(&pending); err != nil || !pending {
		t.Fatalf("new device did not commit pending readiness for this instance: %v", err)
	}
	assertScriptReadinessSurvivesReplay(t, harness, deviceID, repeatCompletion)

	var beforePlatform, beforePrefix string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT platform, homebrew_prefix FROM managed_endpoints WHERE id = $1`, deviceID).Scan(&beforePlatform, &beforePrefix); err != nil {
		t.Fatalf("read enrolled platform binding: %v", err)
	}
	if beforePlatform != "macos" || beforePrefix != "/opt/homebrew" {
		t.Fatalf("enrolled platform binding=%q/%q", beforePlatform, beforePrefix)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE managed_endpoints SET platform = 'linux', homebrew_prefix = '/home/linuxbrew/.linuxbrew' WHERE id = $1`, deviceID); err == nil {
		t.Fatal("application database transport changed immutable endpoint platform binding")
	}
	var afterPlatform, afterPrefix string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT platform, homebrew_prefix FROM managed_endpoints WHERE id = $1`, deviceID).Scan(&afterPlatform, &afterPrefix); err != nil {
		t.Fatalf("read platform binding after refused update: %v", err)
	}
	if afterPlatform != beforePlatform || afterPrefix != beforePrefix {
		t.Fatalf("immutable platform binding changed from %q/%q to %q/%q", beforePlatform, beforePrefix, afterPlatform, afterPrefix)
	}
}

func assertScriptReadinessSurvivesReplay(t *testing.T, harness *testdb.Harness, deviceID string, replay func() *httptest.ResponseRecorder) {
	t.Helper()
	ctx := context.Background()
	for _, statement := range []string{
		`UPDATE managed_script_readiness SET first_acknowledged_at=clock_timestamp(), publication_id=gen_random_uuid() WHERE device_id=$1`,
		`DELETE FROM managed_script_readiness WHERE device_id=$1`,
	} {
		if _, err := harness.ApplicationPool().Exec(ctx, statement, deviceID); err == nil {
			t.Fatal("application could acknowledge without inspection or delete script readiness")
		}
	}
	publication := uuid.New()
	assertScriptInspectionConsumption(t, harness, deviceID, publication)
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE managed_script_readiness SET first_acknowledged_at=NULL, publication_id=NULL WHERE device_id=$1`, deviceID); err == nil {
		t.Fatal("first acknowledgement could be cleared")
	}
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE managed_script_readiness SET refused_at=NULL, reason=NULL WHERE device_id=$1`, deviceID); err == nil {
		t.Fatal("terminal refusal could be cleared")
	}
	response := replay()
	var result struct {
		CredentialState string `json:"credentialState"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &result) != nil || result.CredentialState != "not-reissued" {
		t.Fatalf("completion replay did not return the existing receipt: status=%d", response.Code)
	}
	var retained bool
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT first_acknowledged_at IS NOT NULL AND publication_id=$2
		AND refused_at IS NOT NULL AND reason='history-invalid' AND inspection_digest IS NULL
		FROM managed_script_readiness WHERE device_id=$1`, deviceID, publication).Scan(&retained); err != nil || !retained {
		t.Fatalf("completion replay lost script history: %v", err)
	}
}

// Exercise the database boundary with synthetic digests only. The device
// exchange, including authentication and digest derivation, is separate.
func assertScriptInspectionConsumption(t *testing.T, harness *testdb.Harness, deviceID string, publication uuid.UUID) {
	t.Helper()
	ctx := context.Background()
	pool := harness.ApplicationPool()
	inspect := func(label string) {
		t.Helper()
		result, err := pool.Exec(ctx, `UPDATE managed_script_readiness SET inspection_digest=sha256($2::bytea) WHERE device_id=$1`, deviceID, []byte(label))
		if err != nil || result.RowsAffected() != 1 {
			t.Fatalf("store inspection: %v", err)
		}
	}
	ack := func(label string, candidate uuid.UUID, want int64) {
		t.Helper()
		result, err := pool.Exec(ctx, `UPDATE managed_script_readiness SET inspection_digest=NULL,
			first_acknowledged_at=COALESCE(first_acknowledged_at,clock_timestamp()), publication_id=COALESCE(publication_id,$3),
			reason=NULL, changed_at=clock_timestamp()
			WHERE device_id=$1 AND inspection_digest=sha256($2::bytea) AND (publication_id IS NULL OR publication_id=$3)`, deviceID, []byte(label), candidate)
		if err != nil || result.RowsAffected() != want {
			t.Fatalf("consume inspection: rows=%d want=%d err=%v", result.RowsAffected(), want, err)
		}
	}
	inspect("first")
	inspect("second")
	ack("first", publication, 0)
	if _, err := pool.Exec(ctx, `UPDATE managed_script_readiness SET first_acknowledged_at=clock_timestamp(), inspection_digest=NULL WHERE device_id=$1`, deviceID); err == nil {
		t.Fatal("a fenced acknowledgement without a publication was accepted")
	}
	ack("second", publication, 1)
	ack("second", publication, 0)
	inspect("before-hold")
	if _, err := pool.Exec(ctx, `UPDATE managed_script_readiness SET inspection_digest=NULL, reason='storage-unavailable', changed_at=clock_timestamp() WHERE device_id=$1`, deviceID); err != nil {
		t.Fatal(err)
	}
	ack("before-hold", publication, 0)
	if _, err := pool.Exec(ctx, `UPDATE managed_script_readiness SET reason=NULL WHERE device_id=$1`, deviceID); err == nil {
		t.Fatal("transient hold cleared without a fresh inspection")
	}
	inspect("validated-existing")
	ack("before-hold", publication, 0)
	ack("validated-existing", publication, 1)

	// Even the current inspection cannot replace this identity's publication.
	inspect("mismatch")
	other := uuid.New()
	ack("mismatch", other, 0)
	if _, err := pool.Exec(ctx, `UPDATE managed_script_readiness SET publication_id=$2, inspection_digest=NULL WHERE device_id=$1`, deviceID, other); err == nil {
		t.Fatal("an acknowledged publication could be replaced")
	}
	result, err := pool.Exec(ctx, `UPDATE managed_script_readiness SET refused_at=clock_timestamp(), reason='history-invalid', inspection_digest=NULL
		WHERE device_id=$1 AND publication_id<>$2 AND inspection_digest=sha256('mismatch')`, deviceID, other)
	if err != nil || result.RowsAffected() != 1 {
		t.Fatalf("publication mismatch did not latch refusal: %v", err)
	}
	ack("mismatch", publication, 0)
}

func TestAuthenticatedHTTPEnrollmentExposesActiveNameConflictAfterCredentialValidation(t *testing.T) {
	t.Parallel()
	harness := startAgentPlatformHarness(t)
	ctx := context.Background()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := privateKey.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	claimID, deviceID, keyID := uuid.NewString(), uuid.NewString(), uuid.NewString()
	secret := bytes.Repeat([]byte{0x93}, int(deviceauthv2.DeviceAuthenticationV2CredentialBytes))
	secretDigest, keyFingerprint := sha256.Sum256(secret), sha256.Sum256(publicKey)
	ownerID := uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at)
		VALUES ($1, 'HTTP conflict Mac', 'test', 'active', $2, clock_timestamp())`, uuid.NewString(), ownerID); err != nil {
		t.Fatalf("seed active name: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_enrollment_claims (
			id, reserved_device_id, reserved_key_id, secret_digest, locator_digest, public_key, key_fingerprint,
			proposed_name, endpoint_update_variant, device_identity_custody, status, created_at, expires_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, 'HTTP conflict Mac', 'test', $8, 'approved', clock_timestamp(), clock_timestamp() + interval '1 hour')`,
		claimID, deviceID, keyID, secretDigest[:], bytes.Repeat([]byte{0x94}, 32), publicKey, keyFingerprint[:], enrollmentrecord.DeviceEnrollmentRecordV1DeviceIdentityCustody); err != nil {
		t.Fatalf("seed conflict claim: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_enrollment_approvals (receipt_id, claim_id, owner_user_id, decision, decided_at, idempotency_digest, request_fingerprint)
		VALUES ($1, $2, $3, 'approved', clock_timestamp(), $4, $5)`,
		uuid.NewString(), claimID, ownerID, []byte("http-conflict-approval"), []byte("http-conflict-approval-request")); err != nil {
		t.Fatalf("seed conflict approval: %v", err)
	}
	config, err := NewAgentRoutesConfig(harness.ApplicationPool(), audit.NewPostgresAppender(), agentEnrollmentPolicyRecorder{}, "https://control.example.test")
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := MountAgentRoutes(router, config); err != nil {
		t.Fatal(err)
	}

	challengeRequest := authenticatedEnrollmentRequest(http.MethodPost, "/agent/v1/enrollment/challenges", claimID, secret, []byte(`{"homebrewPrefix":"/opt/homebrew","platform":"macos"}`))
	challengeResponse := httptest.NewRecorder()
	router.ServeHTTP(challengeResponse, challengeRequest)
	if challengeResponse.Code != http.StatusOK {
		t.Fatalf("challenge response=%d body=%q", challengeResponse.Code, challengeResponse.Body.String())
	}
	challenge, err := enrollmentcommitment.DecodeChallengeTransport(challengeResponse.Body.Bytes())
	if err != nil {
		t.Fatalf("decode authenticated enrollment challenge: %v", err)
	}
	submission, err := signedHTTPEnrollmentSubmission(privateKey, challenge)
	if err != nil {
		t.Fatal(err)
	}
	rawSubmission, err := json.Marshal(submission)
	if err != nil {
		t.Fatal(err)
	}

	probe := authenticatedEnrollmentRequest(http.MethodPost, "/agent/v1/enrollment/complete", claimID, bytes.Repeat([]byte{0x95}, len(secret)), rawSubmission)
	probe.Header.Set("Idempotency-Key", "authenticated-conflict-probe")
	probeResponse := httptest.NewRecorder()
	router.ServeHTTP(probeResponse, probe)
	if probeResponse.Code != http.StatusUnauthorized || bytes.Contains(probeResponse.Body.Bytes(), []byte("active-name-conflict")) {
		t.Fatalf("invalid-credential conflict probe=%d body=%q, want opaque unauthorized", probeResponse.Code, probeResponse.Body.String())
	}

	completionRequest := authenticatedEnrollmentRequest(http.MethodPost, "/agent/v1/enrollment/complete", claimID, secret, rawSubmission)
	completionRequest.Header.Set("Idempotency-Key", "authenticated-conflict-completion")
	completionResponse := httptest.NewRecorder()
	router.ServeHTTP(completionResponse, completionRequest)
	var refusal struct {
		Error  string `json:"error"`
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal(completionResponse.Body.Bytes(), &refusal); err != nil || completionResponse.Code != http.StatusConflict || refusal.Error != "enrollment-blocked" || refusal.Reason != "active-name-conflict" {
		t.Fatalf("credentialed conflict response=%d %#v err=%v, want closed active-name refusal", completionResponse.Code, refusal, err)
	}
	var reason string
	var refusedAt time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT completion_refusal_reason, completion_refused_at FROM device_enrollment_claims WHERE id = $1`, claimID).Scan(&reason, &refusedAt); err != nil || reason != "active-name-conflict" || refusedAt.IsZero() {
		t.Fatalf("persisted conflict refusal=%q/%v err=%v, want active-name conflict with timestamp", reason, refusedAt, err)
	}
}

func TestAgentSessionAuthorizerChecksCurrentAuthorityWithoutTouchingSession(t *testing.T) {
	t.Parallel()
	harness := startOwnerEnrollmentHarness(t)
	ctx := context.Background()

	deviceID, keyID, challengeID, sessionID, approverID := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
	tokenDigest := bytes.Repeat([]byte{0x71}, 32)
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at)
		VALUES ($1, 'Agent service endpoint', 'test', 'active', $2, clock_timestamp())`, deviceID, approverID); err != nil {
		t.Fatalf("seed endpoint: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_keys (id, device_id, generation, public_key, status, created_at)
		VALUES ($1, $2, 1, $3, 'active', clock_timestamp())`, keyID, deviceID, []byte("pre-body-authorizer-public-key")); err != nil {
		t.Fatalf("seed key: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_authentication_challenges (id, device_id, key_id, challenge_digest, body_digest, purpose, status, issued_at, expires_at, consumed_at)
		VALUES ($1, $2, $3, $4, $5, 'device-session', 'consumed', clock_timestamp(), clock_timestamp() + interval '1 hour', clock_timestamp())`,
		challengeID, deviceID, keyID, []byte("pre-body-authorizer-challenge"), []byte("pre-body-authorizer-body")); err != nil {
		t.Fatalf("seed challenge: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_sessions (id, device_id, key_id, authentication_challenge_id, token_digest, status, created_at, last_seen_at, idle_expires_at, absolute_expires_at)
		VALUES ($1, $2, $3, $4, $5, 'active', clock_timestamp(), clock_timestamp(), clock_timestamp() + interval '1 hour', clock_timestamp() + interval '2 hours')`,
		sessionID, deviceID, keyID, challengeID, tokenDigest); err != nil {
		t.Fatalf("seed session: %v", err)
	}

	var beforeLastSeen, beforeIdle, beforeAbsolute time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT last_seen_at, idle_expires_at, absolute_expires_at FROM device_sessions WHERE id = $1`, sessionID).Scan(&beforeLastSeen, &beforeIdle, &beforeAbsolute); err != nil {
		t.Fatalf("read seeded session: %v", err)
	}
	authorizer := NewAgentSessionAuthorizer(harness.ApplicationPool())
	authorizedDeviceID, err := authorizer.Authorize(ctx, endpoint.SessionTokenDigest(tokenDigest))
	if err != nil {
		t.Fatalf("Authorize() active session: %v", err)
	}
	if authorizedDeviceID != deviceID {
		t.Fatalf("Authorize() device ID = %q, want %q", authorizedDeviceID, deviceID)
	}
	var afterLastSeen, afterIdle, afterAbsolute time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT last_seen_at, idle_expires_at, absolute_expires_at FROM device_sessions WHERE id = $1`, sessionID).Scan(&afterLastSeen, &afterIdle, &afterAbsolute); err != nil {
		t.Fatalf("read authorized session: %v", err)
	}
	if !afterLastSeen.Equal(beforeLastSeen) || !afterIdle.Equal(beforeIdle) || !afterAbsolute.Equal(beforeAbsolute) {
		t.Fatalf("pre-body authority touched session: before=%v/%v/%v after=%v/%v/%v", beforeLastSeen, beforeIdle, beforeAbsolute, afterLastSeen, afterIdle, afterAbsolute)
	}

	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE device_sessions SET status = 'revoked', revoked_at = clock_timestamp() WHERE id = $1`, sessionID); err != nil {
		t.Fatalf("revoke session: %v", err)
	}
	if _, err := authorizer.Authorize(ctx, endpoint.SessionTokenDigest(tokenDigest)); !errors.Is(err, ErrAgentSessionUnauthorized) {
		t.Fatalf("Authorize() revoked session = %v, want unauthorized", err)
	}
	if _, err := NewAgentSessionAuthorizer(nil).Authorize(ctx, endpoint.SessionTokenDigest(tokenDigest)); !errors.Is(err, ErrAgentSessionUnavailable) {
		t.Fatalf("Authorize() missing pool = %v, want unavailable", err)
	}
}

func TestAgentPreapprovalOwnsTransactionAndCommitsOneWinner(t *testing.T) {
	t.Parallel()
	harness := startOwnerEnrollmentHarness(t)
	ctx := context.Background()
	claimID, secretDigest, want := seedAgentBindingPendingClaim(ctx, t, harness)
	service := NewAgentPreapprovalVerifier(harness.ApplicationPool())

	start := make(chan struct{})
	type outcome struct {
		err error
		got endpoint.ProofExpectation
	}
	outcomes := make(chan outcome, 2)
	var workers sync.WaitGroup
	for range 2 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			<-start
			got := make(chan endpoint.ProofExpectation, 1)
			err := service.VerifyPreapproval(ctx, endpoint.ClaimProofRequest{ClaimID: claimID, SecretDigest: secretDigest}, agentBindingVerifier{got: got})
			result := outcome{err: err}
			select {
			case result.got = <-got:
			default:
			}
			outcomes <- result
		}()
	}
	close(start)
	workers.Wait()
	close(outcomes)

	var committed, rejected int
	for result := range outcomes {
		switch {
		case result.err == nil:
			committed++
			if result.got.InstanceID != want.InstanceID || result.got.DeviceID != want.DeviceID || result.got.KeyID != want.KeyID || result.got.ChallengeID != want.ChallengeID || result.got.Purpose != "claim-possession" || result.got.Route != "/agent/v1/enrollment/complete" || !bytes.Equal(result.got.BodyDigest, want.BodyDigest) {
				t.Fatalf("locked proof expectation = %#v, want %#v", result.got, want)
			}
		case errors.Is(result.err, endpoint.ErrClaimUnavailable):
			rejected++
		default:
			t.Fatalf("concurrent preapproval error = %v", result.err)
		}
	}
	if committed != 1 || rejected != 1 {
		t.Fatalf("preapproval outcomes committed=%d rejected=%d, want 1/1", committed, rejected)
	}
	assertAgentBindingClaimState(ctx, t, harness, claimID, "proof_verified", "consumed")
}

func TestAgentPreapprovalRejectsAuthorityAndProofWithoutMutation(t *testing.T) {
	t.Parallel()
	harness := startOwnerEnrollmentHarness(t)
	ctx := context.Background()
	claimID, secretDigest, _ := seedAgentBindingPendingClaim(ctx, t, harness)
	service := NewAgentPreapprovalVerifier(harness.ApplicationPool())

	called := false
	wrongSecret := append(endpoint.ClaimSecretDigest(nil), secretDigest...)
	wrongSecret[0] ^= 0xff
	if err := service.VerifyPreapproval(ctx, endpoint.ClaimProofRequest{ClaimID: claimID, SecretDigest: wrongSecret}, agentBindingVerifier{called: &called}); !errors.Is(err, endpoint.ErrClaimUnavailable) {
		t.Fatalf("wrong-secret error = %v, want claim unavailable", err)
	}
	if called {
		t.Fatal("wrong claim authority reached proof verification")
	}
	assertAgentBindingClaimState(ctx, t, harness, claimID, "pending", "pending")

	rejected := errors.New("signature rejected")
	if err := service.VerifyPreapproval(ctx, endpoint.ClaimProofRequest{ClaimID: claimID, SecretDigest: secretDigest}, agentBindingVerifier{err: rejected}); !errors.Is(err, endpoint.ErrClaimUnavailable) {
		t.Fatalf("proof-rejection error = %v, want claim unavailable", err)
	}
	assertAgentBindingClaimState(ctx, t, harness, claimID, "pending", "pending")
}

func TestAgentPreapprovalPreservesDependencyClassification(t *testing.T) {
	t.Parallel()
	harness := startOwnerEnrollmentHarness(t)
	ctx := context.Background()
	claimID, secretDigest, _ := seedAgentBindingPendingClaim(ctx, t, harness)
	service := NewAgentPreapprovalVerifier(harness.ApplicationPool())

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	called := false
	err := service.VerifyPreapproval(cancelled, endpoint.ClaimProofRequest{ClaimID: claimID, SecretDigest: secretDigest}, agentBindingVerifier{called: &called})
	if err == nil || errors.Is(err, endpoint.ErrClaimUnavailable) {
		t.Fatalf("cancelled dependency error = %v, want distinct dependency failure", err)
	}
	if called {
		t.Fatal("cancelled transaction reached proof verifier")
	}
	assertAgentBindingClaimState(ctx, t, harness, claimID, "pending", "pending")

	unavailable := NewAgentPreapprovalVerifier(nil)
	if err := unavailable.VerifyPreapproval(ctx, endpoint.ClaimProofRequest{ClaimID: claimID, SecretDigest: secretDigest}, agentBindingVerifier{}); err == nil || errors.Is(err, endpoint.ErrClaimUnavailable) {
		t.Fatalf("missing-pool error = %v, want distinct dependency failure", err)
	}
}

func TestAgentPreapprovalClassifiesPostLockDependencyFailureAndRollsBack(t *testing.T) {
	t.Parallel()
	harness := startOwnerEnrollmentHarness(t)
	ctx, cancel := context.WithCancel(context.Background())
	claimID, secretDigest, _ := seedAgentBindingPendingClaim(ctx, t, harness)
	service := NewAgentPreapprovalVerifier(harness.ApplicationPool())

	err := service.VerifyPreapproval(ctx, endpoint.ClaimProofRequest{
		ClaimID: claimID, SecretDigest: secretDigest,
	}, agentBindingVerifier{after: cancel})
	if err == nil || errors.Is(err, endpoint.ErrClaimUnavailable) {
		t.Fatalf("post-lock dependency error = %v, want distinct dependency failure", err)
	}
	assertAgentBindingClaimState(context.Background(), t, harness, claimID, "pending", "pending")
}

func seedAgentBindingPendingClaim(ctx context.Context, t *testing.T, harness *testdb.Harness) (string, endpoint.ClaimSecretDigest, endpoint.ProofExpectation) {
	t.Helper()
	claimID, deviceID, keyID, challengeID := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
	secretDigest := endpoint.ClaimSecretDigest(bytes.Repeat([]byte{0x11}, 32))
	bodyDigest := bytes.Repeat([]byte{0x22}, 32)
	challengeDigest := bytes.Repeat([]byte{0x33}, 32)
	publicKey := bytes.Repeat([]byte{0x44}, 65)
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_enrollment_claims (id, reserved_device_id, reserved_key_id, secret_digest, locator_digest, public_key, key_fingerprint, proposed_name, endpoint_update_variant, device_identity_custody, status, created_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, 'binding test Mac', 'test', $8, 'pending', clock_timestamp(), clock_timestamp() + interval '1 hour')`, claimID, deviceID, keyID, secretDigest, bytes.Repeat([]byte{0x55}, 32), publicKey, bytes.Repeat([]byte{0x66}, 32), enrollmentrecord.DeviceEnrollmentRecordV1DeviceIdentityCustody); err != nil {
		t.Fatalf("seed pending claim: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_authentication_challenges (id, device_id, key_id, challenge_digest, body_digest, purpose, status, issued_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, 'preapproval', 'pending', clock_timestamp(), clock_timestamp() + interval '1 hour')`, challengeID, deviceID, keyID, challengeDigest, bodyDigest); err != nil {
		t.Fatalf("seed pending challenge: %v", err)
	}
	var instanceID string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instanceID); err != nil {
		t.Fatalf("read instance identity: %v", err)
	}
	return claimID, secretDigest, endpoint.ProofExpectation{
		InstanceID: instanceID, DeviceID: deviceID, KeyID: keyID, ChallengeID: challengeID,
		BodyDigest: bodyDigest,
	}
}

func assertAgentBindingClaimState(ctx context.Context, t *testing.T, harness *testdb.Harness, claimID, wantClaim, wantChallenge string) {
	t.Helper()
	var claimStatus, challengeStatus string
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT claim.status, challenge.status
		FROM device_enrollment_claims AS claim
		JOIN device_authentication_challenges AS challenge
		  ON challenge.device_id = claim.reserved_device_id AND challenge.key_id = claim.reserved_key_id
		WHERE claim.id = $1`, claimID).Scan(&claimStatus, &challengeStatus); err != nil {
		t.Fatalf("read claim/challenge state: %v", err)
	}
	if claimStatus != wantClaim || challengeStatus != wantChallenge {
		t.Fatalf("claim/challenge state = %s/%s, want %s/%s", claimStatus, challengeStatus, wantClaim, wantChallenge)
	}
}

// startAgentPlatformHarness returns a harness holding the agent platform
// fragments, on its own clone of the binary's template.
func startAgentPlatformHarness(t *testing.T) *testdb.Harness {
	t.Helper()
	files := fstest.MapFS{}
	for _, name := range []string{"000000000000_common.sql", "000000000010_crypto.sql", "000000000020_auth.sql", "000000000030_audit_outbox.sql", "000000000040_endpoint_device.sql", "000000000041_device_revocation.sql", "000000000070_oidc.sql", "000000000084_endpoint_liveness.sql", "000000000098_endpoint_first_activity.sql", "000000000142_nonproduction_oidc_seed.sql", "000000000144_endpoint_platform_prefix.sql", "000000000169_enrollment_completion_refusal.sql", "000000000173_device_session_reader_capabilities.sql", "000000000180_mdm_enrolments.sql", "000000001196_device_reader_capability_sets.sql"} {
		content, err := os.ReadFile("../../db/schema/" + name) // #nosec G304 -- static test-owned schema fragments.
		if err != nil {
			t.Fatalf("read schema fragment %s: %v", name, err)
		}
		files[name] = &fstest.MapFile{Data: content}
	}
	// The agent fixture has no MDM cohort registry. Use the complete
	// enrolment storage section of the shared migration.
	const readiness = "000000001687_managed_script_readiness.sql"
	fragment, err := os.ReadFile("../../db/schema/" + readiness)
	if err != nil {
		t.Fatal(err)
	}
	storage, _, ok := bytes.Cut(fragment, []byte("\n-- Scripted attribute cohort source.\n"))
	if !ok {
		t.Fatal("missing readiness storage boundary")
	}
	files[readiness] = &fstest.MapFile{Data: storage}
	// Nor does it have tokens. Use the part of the custody step for claims.
	matches, err := filepath.Glob("../../db/schema/*_enrolment_key_custody.sql")
	if err != nil || len(matches) != 1 {
		t.Fatalf("custody fragments = %v, %v, want one", matches, err)
	}
	fragment, err = os.ReadFile(matches[0])
	if err != nil {
		t.Fatal(err)
	}
	claims, _, ok := bytes.Cut(fragment, []byte("\n-- One platform for each token."))
	if !ok {
		t.Fatal("missing claim custody boundary")
	}
	files[filepath.Base(matches[0])] = &fstest.MapFile{Data: claims}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatalf("build agent platform schema: %v", err)
	}
	return testdb.StartWithSchema(t, source)
}

func authenticatedEnrollmentRequest(method, path, claimID string, secret, body []byte) *http.Request {
	request := httptest.NewRequest(method, path, bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("BrewMDM-Claim-Id", claimID)
	request.Header.Set("Authorization", "BrewMDM-Claim "+base64.RawURLEncoding.EncodeToString(secret))
	return request
}

func signedHTTPEnrollmentSubmission(privateKey *ecdsa.PrivateKey, challenge enrollmentcommitment.Challenge) (enrollmentcommitment.Submission, error) {
	signed, err := enrollmentcommitment.BuildSignedBytes(challenge.SignedEnvelope)
	if err != nil {
		return enrollmentcommitment.Submission{}, err
	}
	digest := sha256.Sum256(signed)
	r, s, err := ecdsa.Sign(rand.Reader, privateKey, digest[:])
	if err != nil {
		return enrollmentcommitment.Submission{}, err
	}
	if s.Cmp(new(big.Int).Rsh(new(big.Int).Set(privateKey.Params().N), 1)) > 0 {
		s.Sub(privateKey.Params().N, s)
	}
	width := int(enrollmentcommitment.DeviceEnrollmentCommitmentV1SignatureBytes / 2)
	rawSignature := make([]byte, int(enrollmentcommitment.DeviceEnrollmentCommitmentV1SignatureBytes))
	r.FillBytes(rawSignature[:width])
	s.FillBytes(rawSignature[width:])
	return enrollmentcommitment.Submission{
		MessageType:            "enrollment-commitment-submission",
		ProtocolVersion:        challenge.ProtocolVersion,
		Challenge:              challenge.Challenge,
		ChallengeID:            challenge.ChallengeID,
		DeviceID:               challenge.DeviceID,
		KeyID:                  challenge.KeyID,
		DeviceAuthorityVersion: challenge.DeviceAuthorityVersion,
		ExpectedPolicyKeyEpoch: challenge.ExpectedPolicyKeyEpoch,
		Platform:               challenge.Platform,
		HomebrewPrefix:         challenge.HomebrewPrefix,
		BodyDigest:             challenge.BodyDigest,
		Signature:              base64.RawURLEncoding.EncodeToString(rawSignature),
	}, nil
}
