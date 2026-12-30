package endpoint_test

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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	"github.com/m7kni/brewmdm-protocol/go/enrollmentcommitment"
)

type readerBrowser struct{ session auth.Session }

func (b readerBrowser) AuthorizeSession(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
	return b.session, nil
}

// Only cookie resolution is stubbed. The mounted route, fresh Owner check,
// savepoint, receipt reservation and side effects use the production service.
func readerDecision(t *testing.T, f *preauthorizedEnrollmentFixture, actor auth.Session, claim, key, body string, want int) string {
	t.Helper()
	const origin = "https://control.example.test"
	router := chi.NewRouter()
	service := httpapi.NewOwnerEnrollmentService(f.harness.ApplicationPool(), audit.NewPostgresAppender())
	if err := httpapi.MountOwnerEnrollmentRoutes(router, httpapi.OwnerEnrollmentRoutesConfig{Sessions: readerBrowser{actor}, Service: service, ExpectedOrigin: origin}); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/api/v1/device-enrollment/claims/"+claim+"/approve", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", origin)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set("Sec-Fetch-Mode", "cors")
	r.Header.Set("Idempotency-Key", key)
	csrf := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{2}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)))
	r.Header.Set("X-CSRF-Token", csrf)
	r.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	r.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	w := httptest.NewRecorder()
	router.ServeHTTP(w, r)
	if w.Code != want {
		t.Fatalf("enrolment decision: got %d, want %d", w.Code, want)
	}
	return w.Body.String()
}

func TestReaderPairSupersedesUnconfirmedReports(t *testing.T) {
	t.Parallel()
	exerciseReaderPair(t, nil, "contested")
}

func TestInteractiveReaderPair(t *testing.T) {
	t.Parallel()
	exerciseReaderPair(t, nil, "")
}

func TestInteractiveReaderWithdrawalAgentReplay(t *testing.T) {
	t.Parallel()
	exerciseReaderPair(t, checkReaderAgentWithdrawal, "")
}

func checkReaderAgentWithdrawal(t *testing.T, f *preauthorizedEnrollmentFixture, claim, occurrence string) {
	t.Helper()
	ctx := t.Context()
	pool := f.harness.ApplicationPool()
	tokens, err := apitoken.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	mint := func(name string) apitoken.Minted {
		t.Helper()
		credential, err := tokens.Mint(ctx, f.session, apitoken.MintInput{Name: name, Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().UTC().Add(2 * time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		return credential
	}
	credential := mint("reader-withdrawal")
	other := mint("reader-other")
	service := httpapi.NewOwnerEnrollmentService(pool, audit.NewPostgresAppender())
	decision := httpapi.OwnerEnrollmentDecision{ClaimID: claim, Decision: "approved", WithdrawOccurrence: occurrence, IdempotencyDigest: fixedDigest(18), RequestFingerprint: fixedDigest(19)}
	decide := func(credential apitoken.Minted) (endpoint.ApprovalReceipt, error) {
		t.Helper()
		use, err := tokens.AdmitAgent(ctx, credential.Secret, "POST /api/v1/device-enrollment/claims/{claimId}/approve")
		if err != nil {
			t.Fatal(err)
		}
		actor := auth.Session{UserID: use.MintedByUserID, AgentGrant: &auth.AgentGrant{TokenID: uuid.MustParse(use.TokenID), UseID: use.UseID, Capability: authz.ApproveDeviceEnrollment}}
		return service.Decide(auth.WithAdmittedAgent(ctx, actor), actor, decision)
	}
	first, err := decide(credential)
	if err != nil {
		t.Fatal(err)
	}
	if replay, err := decide(credential); err != nil || replay != first {
		t.Fatalf("fresh use of same credential did not replay: %v", err)
	}
	if _, err := decide(other); !errors.Is(err, httpapi.ErrOwnerEnrollmentInvalidState) {
		t.Fatalf("other credential: %v", err)
	}
	if _, err := service.Decide(ctx, f.session, decision); !errors.Is(err, httpapi.ErrOwnerEnrollmentInvalidState) {
		t.Fatalf("issuer session: %v", err)
	}
	decision.RequestFingerprint = fixedDigest(20)
	if _, err := decide(credential); !errors.Is(err, httpapi.ErrOwnerEnrollmentInvalidState) {
		t.Fatalf("different fingerprint: %v", err)
	}
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events e JOIN api_agent_domain_events a ON a.event_id=e.id WHERE e.event_type='device.reader-pair.withdrawn' AND e.subject_id=$1`, claim).Scan(&count); err != nil || count != 1 {
		t.Fatalf("withdrawal events: %d, %v", count, err)
	}
}

func exerciseReaderPair(t *testing.T, agentWithdrawal func(*testing.T, *preauthorizedEnrollmentFixture, string, string), probe string) {
	t.Helper()
	ctx := t.Context()
	// Reuse the full schema and active Owner session, not a token or a use.
	f := newPreauthorizedEnrollmentFixture(t)
	pool := f.harness.ApplicationPool()
	one := func(sql string, args ...any) {
		t.Helper()
		tag, err := pool.Exec(ctx, sql, args...)
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("fixture: %s %v %v", sql, tag, err)
		}
	}
	enrol, generation := uuid.New(), uuid.New()
	seedReaderInstallation(t, one, f.session.UserID, enrol, generation)
	if probe == "contested" {
		one(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,status,confidence,evidence,evidence_digest,evaluated_at)
 VALUES(gen_random_uuid(),'pair-test','conflict','none','{}',sha256('{}'),now())`)
	}
	list := func() ([]endpoint.ReaderChoice, []endpoint.ReaderConfirmation) {
		t.Helper()
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		choices, more, err := endpoint.ReadReaderChoices(ctx, tx, f.session.UserID, nil, 50)
		if err != nil || more != nil {
			t.Fatalf("choices: %v, next %v", err, more)
		}
		confirmed, next, err := endpoint.ReadReaderConfirmations(ctx, tx, f.session.UserID, nil, 50)
		if err != nil || next != nil {
			t.Fatalf("confirmations: %v, next %v", err, next)
		}
		return choices, confirmed
	}
	choices, _ := list()
	if len(choices) != 1 || choices[0].Enrolment != enrol.String() || choices[0].Generation != generation.String() {
		t.Fatalf("wrong installation: %v", choices)
	}
	policy := testEnrollmentPolicyRecorder()
	issue := endpoint.NewClaimConsumptionChallengeService(pool, policy, nil)
	complete := endpoint.NewClaimCompletionService(pool, audit.NewPostgresAppender(), policy)
	other := seedFreshSecretOwner(ctx, t, f)
	var previousOccurrence, previousKey string
	var afterWithdrawal func()
	for index := range byte(2) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		public, err := key.PublicKey.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		claim, device, keyID := uuid.New(), uuid.New(), uuid.New()
		credential := make([]byte, deviceauthv2.DeviceAuthenticationV2CredentialBytes)
		if _, err := rand.Read(credential); err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(credential)
		secret := digest[:]
		one(`INSERT INTO device_enrollment_claims(id,reserved_device_id,reserved_key_id,secret_digest,locator_digest,public_key,key_fingerprint,proposed_name,endpoint_update_variant,device_identity_custody,status,key_possession_verified_at,created_at,expires_at)
 VALUES($1,$2,$3,$4,sha256(uuid_send($1)),$5,sha256($5::bytea),'Paired fixture','test','system-keychain-root-helper/v1','proof_verified',now(),now()-interval '1 minute',now()+interval '1 hour')`, claim, device, keyID, secret, public)
		p := enrollmentcommitment.ReaderPairProposal{ClaimID: claim.String(), DeviceID: device.String(), KeyID: keyID.String(), EnrolmentID: enrol.String(), AuthenticationGeneration: generation.String()}
		if err := pool.QueryRow(ctx, `SELECT instance_id::text FROM brewmdm_instance_identity`).Scan(&p.InstanceID); err != nil {
			t.Fatal(err)
		}
		encode := func(p enrollmentcommitment.ReaderPairProposal) []byte {
			t.Helper()
			raw, err := enrollmentcommitment.EncodePairedProposal(p)
			if err != nil {
				t.Fatal(err)
			}
			return raw
		}
		request := endpoint.ClaimConsumptionChallengeRequest{ClaimID: p.ClaimID, SecretDigest: secret, UnsignedBody: encode(p)}
		if _, err := issue.Issue(ctx, request); !errors.Is(err, endpoint.ErrClaimUnavailable) {
			t.Fatal("suggestion granted authority")
		}
		read := func(status int) []byte {
			t.Helper()
			return readInteractiveSelection(t, f, p.ClaimID, credential, "{}", false, status)
		}
		read(403)
		post := func(key, body string, want int) string {
			t.Helper()
			return readerDecision(t, f, f.session, p.ClaimID, key, body, want)
		}
		withdraw := func(occurrence string) string { return `{"withdrawOccurrence":"` + occurrence + `"}` }
		approvalKey, withdrawalKey := uuid.NewString(), uuid.NewString()
		approve := `{"readerSelection":"` + choices[0].Selection + `"}`
		post(withdrawalKey, withdraw(uuid.NewString()), 409)
		if previousKey != "" {
			post(previousKey, approve, 409)
		}
		if probe == "contract" {
			page := readerQueue(t, f, true)
			if len(page.Items) != 1 || len(page.ReaderChoices) != 1 {
				t.Fatal("missing pending claim or choice")
			}
		}
		approved := post(approvalKey, approve, 200)
		if probe == "contract" {
			page := readerQueue(t, f, true)
			if len(page.ReaderConfirmations) != 1 {
				t.Fatal("missing confirmation")
			}
			return
		}
		_, confirmed := list()
		if len(confirmed) != 1 || confirmed[0].Active || confirmed[0].Claim != p.ClaimID {
			t.Fatalf("confirmation: %v", confirmed)
		}
		selection, err := enrollmentcommitment.DecodeReaderSelection(read(200))
		if err != nil || selection.InstanceID != p.InstanceID || selection.ClaimID != p.ClaimID || selection.DeviceID != p.DeviceID || selection.KeyID != p.KeyID || selection.EnrolmentID != p.EnrolmentID || selection.AuthenticationGeneration != p.AuthenticationGeneration || selection.OccurrenceID != confirmed[0].Occurrence || selection.ExpiresAt == 0 {
			t.Fatalf("wrong interactive selection: %v", err)
		}
		if previousOccurrence != "" {
			if selection.OccurrenceID == previousOccurrence {
				t.Fatal("replacement reused a withdrawn occurrence")
			}
			post(withdrawalKey, withdraw(previousOccurrence), 409)
			post(previousKey, withdraw(selection.OccurrenceID), 409)
		}
		previousOccurrence = selection.OccurrenceID
		wrong := p
		wrong.AuthenticationGeneration = uuid.NewString()
		for _, raw := range [][]byte{platformPrefixProposalBody(), encode(wrong)} {
			bad := request
			bad.UnsignedBody = raw
			if _, err := issue.Issue(ctx, bad); !errors.Is(err, endpoint.ErrClaimUnavailable) {
				t.Fatal("mismatched challenge issued")
			}
		}
		challenge := func() enrollmentcommitment.Submission {
			t.Helper()
			ch, err := issue.Issue(ctx, request)
			if err != nil {
				t.Fatal(err)
			}
			return signIssuedEnrollmentChallenge(t, key, ch)
		}
		finish := func(s enrollmentcommitment.Submission, expired bool) error {
			t.Helper()
			raw, err := json.Marshal(s)
			if err != nil {
				t.Fatal(err)
			}
			service := complete
			if expired {
				service = complete.WithTransactionClockForTest(func(_ context.Context, _ pgx.Tx) (time.Time, error) { return time.Now().Add(2 * time.Hour), nil })
			}
			_, err = service.Complete(ctx, endpoint.ClaimCompletionRequest{ClaimID: p.ClaimID, SecretDigest: secret, IdempotencyDigest: fixedDigest(index + 8), UnsignedBody: raw}, endpoint.NewEnrollmentCommitmentVerifier(s))
			return err
		}
		old, current := challenge(), challenge()
		if finish(old, false) == nil || finish(current, true) == nil {
			t.Fatal("replaced or expired challenge accepted")
		}
		if index == 1 {
			one(`INSERT INTO mdm_declaration_status_facts(enrolment_id,status_item,path,value,observed_at,report_id)
 SELECT enrolment_id,status_item,'management.declarations[unavailable]','null',observed_at,report_id FROM mdm_declaration_status_facts WHERE enrolment_id=$1 AND path='management.declarations'`, enrol)
			read(403)
			if finish(current, false) == nil {
				t.Fatal("stale installation accepted")
			}
			one(`DELETE FROM mdm_declaration_status_facts WHERE enrolment_id=$1 AND path='management.declarations[unavailable]'`, enrol)
			if err := finish(current, false); err != nil {
				t.Fatal(err)
			}
			var matches bool
			if err := pool.QueryRow(ctx, `SELECT reader_pair_matches($1,$2,$3)`, device, enrol, generation).Scan(&matches); err != nil || !matches {
				t.Fatalf("missing live pair: %v", err)
			}
			switch probe {
			case "reconcile", "rebind":
				reconcileReader(t, f, device, selection.OccurrenceID, true, true)
				observation := uuid.New()
				one(`UPDATE mdm_devices SET serial_number='PAIRTEST',model_identifier='Mac15,6' WHERE device_channel_id='pair-test'`)
				one(`INSERT INTO device_fact_observations(id,device_id,collected_at,accepted_at,content_digest,facts) VALUES($1,$2,now(),now(),$3,'{"hashRevision":"brewmdm.device-facts/v1","collectedAt":"2026-01-01T00:00:00Z","operatingSystem":{"name":"macOS","version":"15.6","build":"24G84"},"hardware":{"modelIdentifier":"Mac15,6","marketingName":null,"architecture":"arm64","chip":null,"physicalMemoryBytes":null,"storageCapacityBytes":null,"storageFreeBytes":null,"serialNumber":"PAIRTEST"},"runtime":{"uptimeSeconds":null,"lastBootAt":null,"locale":null,"timeZone":null},"security":{"systemIntegrityProtectionEnabled":null,"fileVaultEnabled":null,"gatekeeperEnabled":null,"firewallEnabled":null,"secureBoot":null,"xprotectVersion":null}}')`, observation, device, fixedDigest(21))
				one(`INSERT INTO device_fact_heads(device_id,observation_id,collected_at,accepted_at) VALUES($1,$2,now(),now())`, device, observation)
				reconcileReader(t, f, device, selection.OccurrenceID, true, true)
				if probe == "rebind" {
					// Unbinding by hand drops the pairing marker, so the bind that
					// follows stands on its own.
					resolveReader(t, f, f.session, nil)
					reconcileReader(t, f, device, selection.OccurrenceID, false, false)
					resolveReader(t, f, f.session, &device)
					reconcileManualBind(t, f, device)
				} else {
					resolveReader(t, f, f.session, &device)
					reconcileReader(t, f, device, selection.OccurrenceID, true, true)
				}
			case "projection":
				afterWithdrawal = proveGroupProjection(t, &projectionMac{f: f, key: key, device: device, keyID: keyID, enrol: enrol, generation: generation})
			case "contention":
				proveReaderContention(t, &projectionMac{f: f, key: key, device: device, keyID: keyID, enrol: enrol, generation: generation})
			case "combined":
				afterWithdrawal = proveCombinedReader(t, &projectionMac{f: f, key: key, device: device, keyID: keyID, enrol: enrol, generation: generation})
			case "tap-states":
				proveTapTrustStates(t, &projectionMac{f: f, key: key, device: device, keyID: keyID, enrol: enrol, generation: generation})
			case "tap-old-report":
				proveOldTapReport(t, &projectionMac{f: f, key: key, device: device, keyID: keyID, enrol: enrol, generation: generation})
			case "tap-report-lifecycle":
				proveTapReportLifecycle(t, &projectionMac{f: f, key: key, device: device, keyID: keyID, enrol: enrol, generation: generation})
			case "combined-scripts":
				proveCombinedScripts(t, &projectionMac{f: f, key: key, device: device, keyID: keyID, enrol: enrol, generation: generation})
			case "combined-refusal":
				afterWithdrawal = proveCombinedRefusal(t, &projectionMac{f: f, key: key, device: device, keyID: keyID, enrol: enrol, generation: generation})
			case "retention":
				sweepReaderClaim(t, f)
				page := readerQueue(t, f, false)
				if len(page.ReaderConfirmations) != 1 || !page.ReaderConfirmations[0].Active || page.ReaderConfirmations[0].Occurrence != selection.OccurrenceID {
					t.Fatal("retention hid a live reader confirmation")
				}
				read(401)
			}
		}
		if agentWithdrawal != nil {
			agentWithdrawal(t, f, p.ClaimID, confirmed[0].Occurrence)
			read(403)
			if finish(current, false) == nil {
				t.Fatal("agent withdrawal left staged challenge live")
			}
			return
		}
		body := withdraw(confirmed[0].Occurrence)
		post(withdrawalKey, withdraw(uuid.NewString()), 409)
		if index == 1 {
			post(approvalKey, body, 409)
		}
		var bindClock func() time.Time
		if probe == "order" && index == 1 {
			bindClock = holdReaderEndpoint(t, f, device)
		}
		first := post(withdrawalKey, body, 200)
		if afterWithdrawal != nil {
			afterWithdrawal()
		}
		if bindClock != nil {
			committed := bindClock()
			var later bool
			if err := pool.QueryRow(ctx, `SELECT reader_withdrawn_at>$2 FROM device_enrollment_approvals WHERE claim_id=$1`, claim, committed).Scan(&later); err != nil || !later {
				t.Fatalf("withdrawal is dated before a bind that committed first: %v", err)
			}
		}
		if post(withdrawalKey, body, 200) != first || post(approvalKey, approve, 200) != approved {
			t.Fatal("retry changed an immutable decision")
		}
		post(withdrawalKey, withdraw(uuid.NewString()), 409)
		post(uuid.NewString(), body, 409)
		readerDecision(t, f, other, p.ClaimID, withdrawalKey, body, 409)
		if index == 1 {
			one(`UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`, f.session.ID)
			post(withdrawalKey, body, 403)
		}
		previousKey = withdrawalKey
		if (probe == "reconcile" || probe == "rebind") && index == 1 {
			// A bind made before the withdrawal never restores the link.
			reconcileReader(t, f, device, selection.OccurrenceID, false, false)
			// A bind made after it is a new Owner decision and stands.
			resolveReader(t, f, other, &device)
			reconcileManualBind(t, f, device)
			var paired bool
			if err := pool.QueryRow(ctx, `SELECT reader_pair_matches($1,$2,$3)`, device, enrol, generation).Scan(&paired); err != nil || paired {
				t.Fatalf("manual bind restored the withdrawn pairing: %v", err)
			}
			// It follows the inventory like any other manual bind.
			one(`UPDATE mdm_devices SET os_version='15.7' WHERE device_channel_id='pair-test'`)
			reconcileReader(t, f, device, selection.OccurrenceID, false, false)
			one(`UPDATE mdm_devices SET os_version='15.6' WHERE device_channel_id='pair-test'`)
			reconcileManualBind(t, f, device)
			// After an unbind the matching inventory must not relink the Mac.
			resolveReader(t, f, other, nil)
			reconcileReader(t, f, device, selection.OccurrenceID, false, false)
		}
		if probe == "retention" && index == 1 {
			read(401)
		} else {
			read(403)
		}
		if probe == "retention" && index == 0 {
			sweepReaderClaim(t, f)
			post(withdrawalKey, body, 200)
			post(uuid.NewString(), body, 409)
		}
		if index == 0 && finish(current, false) == nil {
			t.Fatal("withdrawn challenge consumed")
		}
		var inactive bool
		if err := pool.QueryRow(ctx, `SELECT NOT reader_pair_matches($1,$2,$3) AND NOT EXISTS(SELECT 1 FROM mdm_agent_device_correlations WHERE agent_device_id=$1)`, device, enrol, generation).Scan(&inactive); err != nil || !inactive {
			t.Fatalf("withdrawn link retained: %v", err)
		}
	}
	var ok bool
	if err := pool.QueryRow(ctx, `SELECT count(*) FILTER(WHERE event_type='device.reader-pair.confirmed')=2 AND count(*) FILTER(WHERE event_type='device.reader-pair.withdrawn')=2 AND count(*) FILTER(WHERE event_type='device.reader-pair.activated')=1 FROM audit_events`).Scan(&ok); err != nil || !ok {
		t.Fatalf("audit: %v", err)
	}
}

func seedReaderInstallation(t *testing.T, one func(string, ...any), actor string, enrol, generation uuid.UUID) {
	t.Helper()
	seedReaderInstallationAt(t, one, actor, enrol, generation, 0)
}

// seedReaderInstallationAt seeds one more eligible Mac and profile; index 0
// is the original fixture.
func seedReaderInstallationAt(t *testing.T, one func(string, ...any), actor string, enrol, generation uuid.UUID, index int) {
	t.Helper()
	suffix := ""
	if index > 0 {
		suffix = fmt.Sprintf("-%d", index)
	}
	channel, token := "pair-test"+suffix, fmt.Sprintf("%02x", index)
	reader, configuration, raw := "test.example.reader"+suffix, "test.example.config"+suffix, "fixture"+suffix
	profile, assignment, config, activation := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	one(`INSERT INTO mdm_devices(device_channel_id,authentication_generation,platform,model_family,operating_system,os_version) VALUES($2,$1,'macos','Mac','macOS','15.6')`, generation, channel)
	one(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally) VALUES($1,$2,$2,'device','topic',$3,$4,true,1)`, enrol, channel, raw, token)
	one(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, enrol)
	one(`INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,raw_profile,raw_sha256,payload_types,source) VALUES($1,$2,gen_random_uuid(),convert_to($3::text,'UTF8'),sha256(convert_to($3::text,'UTF8')),ARRAY['com.example.payload'],'raw_upload')`, profile, reader, raw)
	one(`INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier,origin) VALUES($1,'configuration','com.apple.configuration.legacy',$2,'profile_route')`, config, configuration)
	one(`INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier,origin) VALUES($1,'activation','com.apple.activation.simple',$2::text||'.activation','profile_route')`, activation, configuration)
	for _, id := range []uuid.UUID{config, activation} {
		one(`INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) SELECT gen_random_uuid(),id,CASE WHEN declaration_class='configuration' THEN jsonb_build_object('ProfileURL','https://assets.example.test/mdm/v1/profiles/'||$2::uuid::text) ELSE jsonb_build_object('StandardConfigurations',jsonb_build_array($3::text)) END FROM mdm_declarations WHERE id=$1`, id, profile, configuration)
		one(`UPDATE mdm_declarations SET current_revision_id=(SELECT id FROM mdm_declaration_revisions WHERE declaration_id=$1) WHERE id=$1`, id)
		one(`INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES(gen_random_uuid(),$1,$2)`, id, enrol)
	}
	one(`INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,effective_profile_id,desired_present,desired_route,effective_route,route_reason,route_input_digest,generation,transition_state,profile_declaration_id) VALUES($1,$2,$5,$3,$3,true,'declarative','declarative','declarative_eligible',sha256($6::text::bytea),1,'effective',$4)`, assignment, enrol, profile, config, reader, "route"+suffix)
	one(`WITH receipt AS (INSERT INTO mdm_profile_intent_receipts(id,idempotency_digest,request_fingerprint,assignment_id,generation,actor_user_id,actor_session_id,authority,desired_profile_id,desired_present,authorised_profile_set_digest) VALUES(gen_random_uuid(),sha256(uuid_send($1)),sha256('intent'::bytea),$1,1,$2,gen_random_uuid(),'native_owner',$3,true,sha256('profile'::bytea)) RETURNING id) UPDATE mdm_profile_assignments SET authority_receipt_id=receipt.id FROM receipt WHERE mdm_profile_assignments.id=$1`, assignment, actor, profile)
	one(`INSERT INTO mdm_profile_route_actions(id,assignment_id,generation,action,profile_id,declaration_id,declaration_server_token,state) SELECT gen_random_uuid(),$1,1,'declarative_apply',$2,$3,server_token,'acknowledged' FROM mdm_declaration_revisions WHERE declaration_id=$3`, assignment, profile, config)
	one(`INSERT INTO mdm_profile_route_actions(id,assignment_id,generation,action,profile_id,declaration_id,declaration_server_token,state,profile_list_ownership) SELECT gen_random_uuid(),assignment_id,generation,'declarative_observation',profile_id,declaration_id,declaration_server_token,'acknowledged','declarative_managed' FROM mdm_profile_route_actions WHERE assignment_id=$1`, assignment)
	one(`WITH cmd AS (INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES(gen_random_uuid(),gen_random_uuid()::text,'ProfileList','list',now()+interval '1 hour') RETURNING *),
 q AS (INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state,sent_at,attempts) SELECT gen_random_uuid(),$1,id,1,'acknowledged',clock_timestamp(),1 FROM cmd RETURNING *),
 result AS (INSERT INTO mdm_command_results(queue_id,enrolment_id,command_id,status,raw_payload) SELECT id,enrolment_id,command_id,'Acknowledged','list' FROM q)
 INSERT INTO mdm_profile_command_ownership(queue_id,assignment_id,generation,action_id,profile_id,declaration_id,command_uuid)
 SELECT q.id,x.assignment_id,x.generation,x.id,x.profile_id,x.declaration_id,cmd.command_uuid FROM q CROSS JOIN cmd CROSS JOIN mdm_profile_route_actions x WHERE x.assignment_id=$2 AND x.action='declarative_observation'`, enrol, assignment)
	one(`WITH items AS (SELECT d.declaration_class||'s' AS category,jsonb_build_array(jsonb_build_object('identifier',d.identifier,'server-token',r.server_token,'valid','valid','active',true)) AS entries FROM mdm_declarations d JOIN mdm_declaration_revisions r ON d.current_revision_id=r.id WHERE d.identifier IN ($3::text,$3::text||'.activation')),
 rep AS (INSERT INTO mdm_declaration_status_reports(id,enrolment_id,authentication_generation,report,report_digest) SELECT gen_random_uuid(),$1,$2,jsonb_object_agg(category,entries),sha256(uuid_send(gen_random_uuid())) FROM items RETURNING *)
 INSERT INTO mdm_declaration_status_facts(enrolment_id,status_item,path,value,observed_at,report_id) SELECT enrolment_id,'management.declarations','management.declarations',report,received_at,id FROM rep`, enrol, generation, configuration)
}
