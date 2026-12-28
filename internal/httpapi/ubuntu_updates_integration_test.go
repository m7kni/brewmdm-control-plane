package httpapi

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/access"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/ubuntuupdates"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

type ubuntuHost struct {
	id        string
	token     string
	keyDigest string
}

type ubuntuUpdateFixture struct {
	t        *testing.T
	harness  *testdb.Harness
	router   http.Handler
	tokens   *apitoken.Service
	roles    *access.Service
	policy   *policy.Service
	service  *ubuntuupdates.Service
	root     protocol.PolicyRootV1
	keyFP    string
	owner    scriptCaller
	operator scriptCaller
	agent    scriptCaller
}

func newUbuntuUpdateFixture(t *testing.T) *ubuntuUpdateFixture {
	t.Helper()
	h := startAPITokenHarness(t)
	ctx := t.Context()
	app := h.ApplicationPool()

	if _, err := h.MigrationPool().Exec(ctx, `UPDATE brewmdm_instance_identity SET public_origin=$1, agent_origin=$2 WHERE singleton`,
		ownerOperationTestOrigin, readinessOrigin); err != nil {
		t.Fatal(err)
	}

	tokens, err := apitoken.NewServiceWithRateLimit(app, apitoken.RateLimit{Requests: 1000, Window: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	sessions := auth.NewStore(app)
	material := sha256.Sum256([]byte("ubuntu updates signing fixture"))
	keys, err := policy.NewStaticWrappingKeyProvider(1, material[:])
	if err != nil {
		t.Fatal(err)
	}
	policyService := policy.NewService(app, keys, audit.NewPostgresAppender())
	ubuntuService := ubuntuupdates.NewService(app, policyService)

	router := chi.NewRouter()
	var registry routeAuthorityRegistry
	router.Use(routeAuthorityBoundary(router, &registry))
	router.Use(deviceGroupScopeBoundary(sessions))
	router.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(contextWithAgentAuthority(r.Context(), tokens)))
		})
	})
	if err := MountUbuntuUpdateRoutes(router, &UbuntuUpdateRoutesConfig{
		Sessions: sessions, Service: ubuntuService, ExpectedOrigin: ownerOperationTestOrigin,
	}); err != nil {
		t.Fatal(err)
	}
	if err := MountAgentUbuntuUpdateRoutes(router, &AgentUbuntuUpdateRoutesConfig{
		Authority: NewAgentSessionAuthorizer(app), Service: ubuntuService,
	}); err != nil {
		t.Fatal(err)
	}
	if registry, err = compileRouteAuthority(router, routeAuthorityManifest); err != nil {
		t.Fatal(err)
	}

	f := &ubuntuUpdateFixture{
		t:       t,
		harness: h,
		router:  router,
		tokens:  tokens,
		roles:   access.NewService(app, audit.NewPostgresAppender()),
		policy:  policyService,
		service: ubuntuService,
	}
	f.owner = f.person(authz.Owner)
	f.operator = f.person(authz.Operator)
	f.agent = f.agentOf(f.owner)

	// Activate one baseline so policy_signing_roots holds an active signing root.
	open := protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open}
	input, err := policy.NewAuthoringInputWithTerms(open, open, &[]string{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("ubuntu fixture activation"))
	activation, err := policy.NewActivationRequest(f.owner.session.UserID, f.owner.session.ID, 0, digest[:], digest[:], input)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := policyService.Activate(ctx, activation); err != nil {
		t.Fatal(err)
	}
	rootRaw, err := policyService.PolicyRoot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	root, err := protocol.DecodePolicyRootV1(rootRaw)
	if err != nil {
		t.Fatal(err)
	}
	fp, err := protocol.ComputePolicyKeyFingerprintV2(root.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	f.root = root
	f.keyFP = fp
	return f
}

func (f *ubuntuUpdateFixture) person(role authz.Role) scriptCaller {
	f.t.Helper()
	caller := scriptCaller{
		name:    string(role),
		session: seedAPITokenBrowserSession(f.t.Context(), f.t, f.harness, role),
		token:   make([]byte, 32),
		csrf:    make([]byte, 32),
	}
	_, _ = rand.Read(caller.token)
	_, _ = rand.Read(caller.csrf)
	tokenDigest := profileRemovalHTTPDigest("brewmdm.session-token/v1", caller.token)
	csrfDigest := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", caller.csrf)
	if _, err := f.harness.ApplicationPool().Exec(f.t.Context(), `UPDATE sessions SET token_digest=$2, csrf_digest=$3 WHERE id=$1`, caller.session.ID, tokenDigest[:], csrfDigest[:]); err != nil {
		f.t.Fatal(err)
	}
	return caller
}

func (f *ubuntuUpdateFixture) agentOf(issuer scriptCaller) scriptCaller {
	f.t.Helper()
	minted, err := f.tokens.Mint(f.t.Context(), issuer.session, apitoken.MintInput{
		Name:      "ubuntu updates agent credential",
		Scopes:    []apitoken.Scope{apitoken.AgentOperations},
		ExpiresAt: time.Now().Add(time.Hour),
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return scriptCaller{name: "agent credential", session: issuer.session, bearer: minted.Secret, agent: minted.Token.ID}
}

func (f *ubuntuUpdateFixture) enrolLinux(name string) ubuntuHost {
	f.t.Helper()
	ctx := f.t.Context()
	deviceID, keyID, challengeID := uuid.New(), uuid.New(), uuid.New()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.t.Fatal(err)
	}
	pub, err := priv.PublicKey.Bytes()
	if err != nil {
		f.t.Fatal(err)
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		f.t.Fatal(err)
	}
	tokenDigest := sha256.Sum256(secret)
	keyDigest := sha256.Sum256(pub)
	if _, err := f.harness.MigrationPool().Exec(ctx, `INSERT INTO managed_endpoints
		(id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at, platform, homebrew_prefix)
		VALUES ($1,$2,'test','active',$3,clock_timestamp(),'linux','/home/linuxbrew/.linuxbrew')`,
		deviceID, name, f.owner.session.UserID); err != nil {
		f.t.Fatal(err)
	}
	if _, err := f.harness.MigrationPool().Exec(ctx, `INSERT INTO device_keys
		(id, device_id, generation, public_key, status, created_at)
		VALUES ($1,$2,1,$3,'active',clock_timestamp())`, keyID, deviceID, pub); err != nil {
		f.t.Fatal(err)
	}
	if _, err := f.harness.MigrationPool().Exec(ctx, `INSERT INTO device_authentication_challenges
		(id, device_id, key_id, challenge_digest, body_digest, purpose, status, issued_at, expires_at, consumed_at)
		VALUES ($1,$2,$3,sha256(uuid_send($1)),sha256(uuid_send($3)),'device-session','consumed',clock_timestamp(),clock_timestamp()+interval '5 minutes',clock_timestamp())`,
		challengeID, deviceID, keyID); err != nil {
		f.t.Fatal(err)
	}
	if _, err := f.harness.MigrationPool().Exec(ctx, `INSERT INTO device_sessions
		(id, device_id, key_id, authentication_challenge_id, token_digest, status, created_at, last_seen_at, idle_expires_at, absolute_expires_at)
		VALUES (gen_random_uuid(),$1,$2,$3,$4,'active',clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`,
		deviceID, keyID, challengeID, tokenDigest[:]); err != nil {
		f.t.Fatal(err)
	}
	return ubuntuHost{
		id:        deviceID.String(),
		token:     base64.RawURLEncoding.EncodeToString(secret),
		keyDigest: base64.RawURLEncoding.EncodeToString(keyDigest[:]),
	}
}

func (f *ubuntuUpdateFixture) group(name string, deviceIDs ...string) string {
	f.t.Helper()
	ctx := f.t.Context()
	groupID := uuid.New()
	tx, err := f.harness.MigrationPool().Begin(ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `INSERT INTO device_groups (id, name, current_revision, created_by_user_id, created_at, updated_at) VALUES ($1,$2,1,$3,now(),now())`, groupID, name, f.owner.session.UserID); err != nil {
		f.t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions (group_id, revision, name_snapshot, membership_digest, created_by_user_id, created_at) VALUES ($1,1,$2,sha256(uuid_send($1)),$3,now())`, groupID, name, f.owner.session.UserID); err != nil {
		f.t.Fatal(err)
	}
	for _, id := range deviceIDs {
		if _, err := tx.Exec(ctx, `INSERT INTO device_group_membership_spans (group_id, added_revision, endpoint_id) VALUES ($1,1,$2)`, groupID, id); err != nil {
			f.t.Fatal(err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		f.t.Fatal(err)
	}
	return groupID.String()
}

func (f *ubuntuUpdateFixture) setRole(who scriptCaller, role authz.Role, groups ...string) {
	f.t.Helper()
	ctx := f.t.Context()
	tx, err := f.harness.ApplicationPool().Begin(ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	current, err := access.ReadAssignments(ctx, tx, who.session.UserID)
	_ = tx.Rollback(ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	scope := access.Scope{Kind: "fleet"}
	if groups != nil {
		scope = access.Scope{Kind: "groups", DeviceGroupIDs: groups}
	}
	if _, err := f.roles.SetAssignments(ctx, f.owner.session, who.session.UserID, access.AssignmentSet{
		ExpectedVersion: current.Version,
		Assignments:     []access.RoleChoice{{Role: role, Scope: scope}},
	}); err != nil {
		f.t.Fatal(err)
	}
}

func (f *ubuntuUpdateFixture) callAgent(host ubuntuHost, method, path string, body []byte) *httptest.ResponseRecorder {
	f.t.Helper()
	req := httptest.NewRequestWithContext(f.t.Context(), method, path, bytes.NewReader(body))
	if body == nil {
		req.Body = http.NoBody
	} else {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+host.token)
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	return rec
}

func (f *ubuntuUpdateFixture) callConsole(caller scriptCaller, method, path string, body any, idempotencyKey string) *httptest.ResponseRecorder {
	f.t.Helper()
	var payload []byte
	if body != nil {
		var err error
		payload, err = json.Marshal(body)
		if err != nil {
			f.t.Fatal(err)
		}
	}
	req := httptest.NewRequestWithContext(f.t.Context(), method, ownerOperationTestOrigin+path, bytes.NewReader(payload))
	if payload == nil {
		req.Body = http.NoBody
	} else {
		req.Header.Set("Content-Type", "application/json")
	}
	if idempotencyKey != "" {
		req.Header.Set("Idempotency-Key", idempotencyKey)
	}
	if caller.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+caller.bearer)
	} else {
		addBrowserSessionCredentials(req, caller.token, caller.csrf)
		req.Header.Set("Origin", ownerOperationTestOrigin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "cors")
	}
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	return rec
}

func (f *ubuntuUpdateFixture) reportStatus(host ubuntuHost, switchState, trustState string, obsID string, rebootRequired *bool) {
	f.t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	observedAt := now.Add(-2 * time.Minute).Format(time.RFC3339)
	indexDate := now.Add(-10 * time.Minute).Format(time.RFC3339)
	indexExpiresAt := now.Add(6 * time.Hour).Format(time.RFC3339)
	updates := []protocol.UbuntuSecurityUpdateCandidateV1{
		{
			Name: "jq", Architecture: "amd64",
			Installed: "1.7.1-3build1", Candidate: "1.7.1-3ubuntu0.24.04.1",
			Component: "universe", SHA256: strings.Repeat("a", 64),
			Eligibility: protocol.UbuntuSecurityUpdateV1EligibilityEligible,
			PlanStatus:  protocol.UbuntuSecurityUpdateV1PlanStatusReady,
			RequiredUpgrades: []protocol.UbuntuSecurityUpdatePackageRefV1{
				{Name: "libjq1", Architecture: "amd64"},
			},
		},
		{
			Name: "libjq1", Architecture: "amd64",
			Installed: "1.7.1-3build1", Candidate: "1.7.1-3ubuntu0.24.04.1",
			Component: "universe", SHA256: strings.Repeat("b", 64),
			Eligibility:      protocol.UbuntuSecurityUpdateV1EligibilityEligible,
			PlanStatus:       protocol.UbuntuSecurityUpdateV1PlanStatusReady,
			RequiredUpgrades: []protocol.UbuntuSecurityUpdatePackageRefV1{},
		},
	}
	status := protocol.UbuntuSecurityUpdateStatusV1{
		SchemaVersion:  protocol.UbuntuSecurityUpdateV1FormatVersion,
		RunnerVersion:  "1.0.0",
		SwitchState:    switchState,
		TrustState:     trustState,
		RebootRequired: rebootRequired,
		Assessment: protocol.UbuntuSecurityUpdateAssessmentV1{
			State:          protocol.UbuntuSecurityUpdateV1AssessmentStateComplete,
			ObservationID:  &obsID,
			ObservedAt:     &observedAt,
			IndexDate:      &indexDate,
			IndexExpiresAt: &indexExpiresAt,
			Updates:        &updates,
		},
	}
	if trustState == protocol.UbuntuSecurityUpdateV1TrustStateReady {
		epoch := f.root.SigningKeyEpoch
		fp := f.keyFP
		status.KeyEpoch = &epoch
		status.KeyFingerprint = &fp
	}
	raw, err := protocol.EncodeUbuntuSecurityUpdateStatusV1(status)
	if err != nil {
		f.t.Fatal(err)
	}
	rec := f.callAgent(host, http.MethodPut, agentUbuntuUpdatesStatusPath, raw)
	if rec.Code != http.StatusNoContent {
		f.t.Fatalf("PUT status = %d %s, want 204", rec.Code, rec.Body.String())
	}
}

func (f *ubuntuUpdateFixture) auditCount(eventType, runID string) int {
	f.t.Helper()
	var count int
	if err := f.harness.MigrationPool().QueryRow(f.t.Context(), `SELECT count(*) FROM audit_events WHERE event_type=$1 AND subject_id=$2`, eventType, runID).Scan(&count); err != nil {
		f.t.Fatal(err)
	}
	return count
}

func TestUbuntuSecurityUpdatesFullLifecycleAndAudit(t *testing.T) {
	f := newUbuntuUpdateFixture(t)
	host := f.enrolLinux("ubuntu-prod-01")
	obsID := uuid.NewString()
	rebootFalse := false
	rebootTrue := true

	// 1. Host starts off -> create/plan returns 409.
	f.reportStatus(host, protocol.UbuntuSecurityUpdateV1SwitchStateDisabledNotGranted, protocol.UbuntuSecurityUpdateV1TrustStateReady, obsID, &rebootFalse)
	if rec := f.callConsole(f.owner, http.MethodPost, "/api/v1/devices/"+host.id+"/ubuntu-security-updates/plan", ubuntuupdates.PlanInput{
		ObservationID:     obsID,
		RequestedPackages: []ubuntuupdates.PackageRef{{Name: "jq", Architecture: "amd64"}},
	}, ""); rec.Code != http.StatusConflict {
		t.Fatalf("plan while host off = %d %s, want 409", rec.Code, rec.Body.String())
	}

	// 2. Host enabled + ready -> overview & plan closure separate requested vs linked.
	f.reportStatus(host, protocol.UbuntuSecurityUpdateV1SwitchStateEnabled, protocol.UbuntuSecurityUpdateV1TrustStateReady, obsID, &rebootFalse)
	overviewRec := f.callConsole(f.owner, http.MethodGet, "/api/v1/devices/"+host.id+"/ubuntu-security-updates", nil, "")
	if overviewRec.Code != http.StatusOK {
		t.Fatalf("GET device overview = %d %s", overviewRec.Code, overviewRec.Body.String())
	}
	var overview ubuntuupdates.DeviceOverview
	if err := json.Unmarshal(overviewRec.Body.Bytes(), &overview); err != nil {
		t.Fatal(err)
	}
	if !overview.Reported || !overview.KeyEligible || overview.Assessment == nil || len(overview.Assessment.Updates) != 2 {
		t.Fatalf("unexpected overview: %+v", overview)
	}

	planRec := f.callConsole(f.owner, http.MethodPost, "/api/v1/devices/"+host.id+"/ubuntu-security-updates/plan", ubuntuupdates.PlanInput{
		ObservationID:     obsID,
		RequestedPackages: []ubuntuupdates.PackageRef{{Name: "jq", Architecture: "amd64"}},
	}, "")
	if planRec.Code != http.StatusOK {
		t.Fatalf("POST plan = %d %s", planRec.Code, planRec.Body.String())
	}
	var preview ubuntuupdates.PlanPreview
	if err := json.Unmarshal(planRec.Body.Bytes(), &preview); err != nil {
		t.Fatal(err)
	}
	if len(preview.Requested) != 1 || len(preview.Linked) != 1 || len(preview.Packages) != 2 {
		t.Fatalf("preview counts = %d/%d/%d, want 1/1/2", len(preview.Requested), len(preview.Linked), len(preview.Packages))
	}

	// 3. Plan drift (omitting linked package) -> 409.
	driftRec := f.callConsole(f.owner, http.MethodPost, "/api/v1/devices/"+host.id+"/ubuntu-security-updates", ubuntuupdates.CreateRequestInput{
		ObservationID:     obsID,
		RequestedPackages: []ubuntuupdates.PackageRef{{Name: "jq", Architecture: "amd64"}},
		ReviewedPackages:  preview.Requested,
	}, "ubuntu-drift-key-01")
	if driftRec.Code != http.StatusConflict {
		t.Fatalf("create with missing linked pkg = %d %s, want 409", driftRec.Code, driftRec.Body.String())
	}

	// 4. Create request -> 201 + idempotent replay -> 200 + idempotency mismatch -> 409 + second active request -> 409.
	createBody := ubuntuupdates.CreateRequestInput{
		ObservationID:     obsID,
		RequestedPackages: []ubuntuupdates.PackageRef{{Name: "jq", Architecture: "amd64"}},
		ReviewedPackages:  preview.Packages,
	}
	createRec := f.callConsole(f.owner, http.MethodPost, "/api/v1/devices/"+host.id+"/ubuntu-security-updates", createBody, "ubuntu-idem-key-01")
	if createRec.Code != http.StatusCreated {
		t.Fatalf("POST create = %d %s, want 201", createRec.Code, createRec.Body.String())
	}
	var created ubuntuupdates.CreateRequestResult
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.Replayed || created.Request.State != ubuntuupdates.StateWaitingForHost {
		t.Fatalf("unexpected create result: %+v", created)
	}
	runID := created.Request.RunID
	if f.auditCount("ubuntu.security-update.requested", runID) != 1 {
		t.Fatal("expected ubuntu.security-update.requested audit row")
	}

	replayRec := f.callConsole(f.owner, http.MethodPost, "/api/v1/devices/"+host.id+"/ubuntu-security-updates", createBody, "ubuntu-idem-key-01")
	if replayRec.Code != http.StatusOK {
		t.Fatalf("idempotent replay = %d %s, want 200", replayRec.Code, replayRec.Body.String())
	}
	var replayed ubuntuupdates.CreateRequestResult
	if err := json.Unmarshal(replayRec.Body.Bytes(), &replayed); err != nil || !replayed.Replayed || replayed.Request.RunID != runID {
		t.Fatalf("unexpected replay: %+v %v", replayed, err)
	}

	mismatchRec := f.callConsole(f.owner, http.MethodPost, "/api/v1/devices/"+host.id+"/ubuntu-security-updates", ubuntuupdates.CreateRequestInput{
		ObservationID:     uuid.NewString(),
		RequestedPackages: []ubuntuupdates.PackageRef{{Name: "jq", Architecture: "amd64"}},
		ReviewedPackages:  preview.Packages,
	}, "ubuntu-idem-key-01")
	if mismatchRec.Code != http.StatusConflict {
		t.Fatalf("idempotency mismatch = %d %s, want 409", mismatchRec.Code, mismatchRec.Body.String())
	}

	secondActiveRec := f.callConsole(f.owner, http.MethodPost, "/api/v1/devices/"+host.id+"/ubuntu-security-updates", createBody, "ubuntu-idem-key-02")
	if secondActiveRec.Code != http.StatusConflict {
		t.Fatalf("second active request = %d %s, want 409", secondActiveRec.Code, secondActiveRec.Body.String())
	}

	// 5. Single-sign delivery + cryptographic signature verification + lost-reply exact replay.
	workRec1 := f.callAgent(host, http.MethodGet, agentUbuntuUpdatesWorkPath, nil)
	if workRec1.Code != http.StatusOK {
		t.Fatalf("GET work 1 = %d %s, want 200", workRec1.Code, workRec1.Body.String())
	}
	workRec2 := f.callAgent(host, http.MethodGet, agentUbuntuUpdatesWorkPath, nil)
	if workRec2.Code != http.StatusOK {
		t.Fatalf("GET work 2 (lost reply) = %d %s, want 200", workRec2.Code, workRec2.Body.String())
	}
	if !bytes.Equal(workRec1.Body.Bytes(), workRec2.Body.Bytes()) {
		t.Fatal("lost-reply poll returned different envelope bytes; must return exact persisted signed envelope")
	}
	authd, err := protocol.AuthenticateUbuntuSecurityUpdateV1(workRec1.Body.Bytes(), protocol.UbuntuSecurityUpdateTrustV1{
		InstanceID:      f.root.InstanceID,
		SigningKeyEpoch: f.root.SigningKeyEpoch,
		PublicKey:       f.root.PublicKey,
		DeviceID:        host.id,
		DeviceKeySHA256: host.keyDigest,
	}, uint64(time.Now().UTC().UnixMilli()))
	if err != nil {
		t.Fatalf("AuthenticateUbuntuSecurityUpdateV1 failed: %v", err)
	}
	if authd.Payload.RunID != runID || len(authd.Payload.Packages) != 2 {
		t.Fatalf("unexpected authenticated payload: %+v", authd.Payload)
	}
	if f.auditCount("ubuntu.security-update.delivered", runID) != 1 {
		t.Fatal("expected single ubuntu.security-update.delivered audit row")
	}

	// 6. Cancel after delivered -> 409.
	if rec := f.callConsole(f.owner, http.MethodPost, "/api/v1/ubuntu-security-updates/"+runID+"/cancel", map[string]any{}, ""); rec.Code != http.StatusConflict {
		t.Fatalf("cancel after delivered = %d %s, want 409", rec.Code, rec.Body.String())
	}

	// 7. Record result -> committed, replay -> replayed, conflict -> 409.
	startedMS := uint64(time.Now().UTC().Add(-10 * time.Second).UnixMilli())
	finishedMS := uint64(time.Now().UTC().UnixMilli())
	exitZero := uint64(0)
	vBefore := "1.7.1-3build1"
	vAfter := "1.7.1-3ubuntu0.24.04.1"
	resBody, err := protocol.EncodeUbuntuSecurityUpdateResultV1(protocol.UbuntuSecurityUpdateResultV1{
		SchemaVersion:        protocol.UbuntuSecurityUpdateV1FormatVersion,
		RunID:                runID,
		InstanceID:           f.root.InstanceID,
		DeviceID:             host.id,
		DeviceKeySHA256:      host.keyDigest,
		RequestDigest:        authd.RequestDigest,
		Outcome:              protocol.UbuntuSecurityUpdateV1OutcomeSucceeded,
		StartedAt:            &startedMS,
		FinishedAt:           finishedMS,
		RebootRequiredBefore: &rebootFalse,
		RebootRequiredAfter:  &rebootTrue,
		DpkgExitCode:         &exitZero,
		Packages: []protocol.UbuntuSecurityUpdatePackageOutcomeV1{
			{Name: "jq", Architecture: "amd64", ExpectedInstalled: vBefore, ExpectedCandidate: vAfter, ObservedBefore: &vBefore, ObservedAfter: &vAfter, Status: protocol.UbuntuSecurityUpdateV1PackageOutcomeStatusUpgraded},
			{Name: "libjq1", Architecture: "amd64", ExpectedInstalled: vBefore, ExpectedCandidate: vAfter, ObservedBefore: &vBefore, ObservedAfter: &vAfter, Status: protocol.UbuntuSecurityUpdateV1PackageOutcomeStatusUpgraded},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	resRec1 := f.callAgent(host, http.MethodPost, agentUbuntuUpdatesResultsPath, resBody)
	if resRec1.Code != http.StatusOK {
		t.Fatalf("POST results 1 = %d %s", resRec1.Code, resRec1.Body.String())
	}
	var receipt1 ubuntuupdates.ResultReceipt
	if err := json.Unmarshal(resRec1.Body.Bytes(), &receipt1); err != nil || receipt1.Status != ubuntuupdates.ResultStatusCommitted {
		t.Fatalf("unexpected receipt 1: %+v %v", receipt1, err)
	}
	resRec2 := f.callAgent(host, http.MethodPost, agentUbuntuUpdatesResultsPath, resBody)
	if resRec2.Code != http.StatusOK {
		t.Fatalf("POST results 2 = %d %s", resRec2.Code, resRec2.Body.String())
	}
	var receipt2 ubuntuupdates.ResultReceipt
	if err := json.Unmarshal(resRec2.Body.Bytes(), &receipt2); err != nil || receipt2.Status != ubuntuupdates.ResultStatusReplayed {
		t.Fatalf("unexpected receipt 2: %+v %v", receipt2, err)
	}
	if f.auditCount("ubuntu.security-update.completed", runID) != 1 {
		t.Fatal("expected single ubuntu.security-update.completed audit row")
	}

	// Conflicting result for same runId -> 409.
	conflictBody, err := protocol.EncodeUbuntuSecurityUpdateResultV1(protocol.UbuntuSecurityUpdateResultV1{
		SchemaVersion:        protocol.UbuntuSecurityUpdateV1FormatVersion,
		RunID:                runID,
		InstanceID:           f.root.InstanceID,
		DeviceID:             host.id,
		DeviceKeySHA256:      host.keyDigest,
		RequestDigest:        authd.RequestDigest,
		Outcome:              protocol.UbuntuSecurityUpdateV1OutcomeFailed,
		StartedAt:            &startedMS,
		FinishedAt:           finishedMS + 1,
		RebootRequiredBefore: &rebootFalse,
		RebootRequiredAfter:  &rebootFalse,
		Packages: []protocol.UbuntuSecurityUpdatePackageOutcomeV1{
			{Name: "jq", Architecture: "amd64", ExpectedInstalled: vBefore, ExpectedCandidate: vAfter, ObservedBefore: &vBefore, ObservedAfter: &vBefore, Status: protocol.UbuntuSecurityUpdateV1PackageOutcomeStatusFailed},
			{Name: "libjq1", Architecture: "amd64", ExpectedInstalled: vBefore, ExpectedCandidate: vAfter, ObservedBefore: &vBefore, ObservedAfter: &vBefore, Status: protocol.UbuntuSecurityUpdateV1PackageOutcomeStatusUnchanged},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rec := f.callAgent(host, http.MethodPost, agentUbuntuUpdatesResultsPath, conflictBody); rec.Code != http.StatusConflict {
		t.Fatalf("conflicting result = %d %s, want 409", rec.Code, rec.Body.String())
	}

	// 8. Detail endpoint returns TransactionResult separately from LatestInventory.
	detailRec := f.callConsole(f.owner, http.MethodGet, "/api/v1/ubuntu-security-updates/"+runID, nil, "")
	if detailRec.Code != http.StatusOK {
		t.Fatalf("GET detail = %d %s", detailRec.Code, detailRec.Body.String())
	}
	var detail ubuntuupdates.RequestDetail
	if err := json.Unmarshal(detailRec.Body.Bytes(), &detail); err != nil {
		t.Fatal(err)
	}
	if detail.TransactionResult == nil || detail.TransactionResult.Outcome != "succeeded" ||
		detail.TransactionResult.RebootRequiredAfter == nil || !*detail.TransactionResult.RebootRequiredAfter ||
		detail.LatestInventory == nil || len(detail.LatestInventory.PendingPlannedPackages) != 2 {
		t.Fatalf("expected separate transactionResult and latestInventory, got %+v", detail)
	}

	// 9. Newer device-facts assessment supersedes older updater status in LatestInventory.
	newerObserved := time.Now().UTC().Add(5 * time.Minute).Truncate(time.Second)
	newerCollected := newerObserved.Add(30 * time.Second)
	newerIndexExpires := newerObserved.Add(6 * time.Hour)
	newerFacts, err := json.Marshal(map[string]any{
		"hashRevision": "brewmdm.device-facts/v5",
		"platform":     "linux",
		"collectedAt":  newerCollected.Format(time.RFC3339),
		"ubuntuSecurityUpdates": map[string]any{
			"state":          "complete",
			"observedAt":     newerObserved.Format(time.RFC3339),
			"indexExpiresAt": newerIndexExpires.Format(time.RFC3339),
			"updates":        []any{},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	factsDigest := sha256.Sum256(newerFacts)
	if _, err := f.harness.MigrationPool().Exec(t.Context(), `INSERT INTO device_fact_observations
		(id, device_id, collected_at, accepted_at, content_digest, facts)
		VALUES ($1, $2, $3, $3, $4, $5)`,
		uuid.New(), host.id, newerCollected, factsDigest[:], newerFacts); err != nil {
		t.Fatal(err)
	}
	detailAfterRec := f.callConsole(f.owner, http.MethodGet, "/api/v1/ubuntu-security-updates/"+runID, nil, "")
	if detailAfterRec.Code != http.StatusOK {
		t.Fatalf("GET detail after newer facts = %d %s", detailAfterRec.Code, detailAfterRec.Body.String())
	}
	var detailAfter ubuntuupdates.RequestDetail
	if err := json.Unmarshal(detailAfterRec.Body.Bytes(), &detailAfter); err != nil {
		t.Fatal(err)
	}
	if detailAfter.LatestInventory == nil ||
		len(detailAfter.LatestInventory.PendingPlannedPackages) != 0 ||
		detailAfter.LatestInventory.ObservationID != nil ||
		detailAfter.LatestInventory.ObservedAt == nil || !detailAfter.LatestInventory.ObservedAt.Equal(newerObserved) ||
		detailAfter.TransactionResult == nil || detailAfter.TransactionResult.Outcome != "succeeded" {
		t.Fatalf("expected newer device-facts assessment to supersede older updater status, got %+v", detailAfter.LatestInventory)
	}
}

func TestUbuntuSecurityUpdatesCancelRevocationExpiryScopeAndAgentCredential(t *testing.T) {
	f := newUbuntuUpdateFixture(t)
	hostA := f.enrolLinux("ubuntu-group-a")
	hostB := f.enrolLinux("ubuntu-group-b")
	groupA := f.group("Ubuntu Group A", hostA.id)
	f.setRole(f.operator, authz.Operator, groupA)

	obsA, obsB := uuid.NewString(), uuid.NewString()
	f.reportStatus(hostA, protocol.UbuntuSecurityUpdateV1SwitchStateEnabled, protocol.UbuntuSecurityUpdateV1TrustStateReady, obsA, nil)
	f.reportStatus(hostB, protocol.UbuntuSecurityUpdateV1SwitchStateEnabled, protocol.UbuntuSecurityUpdateV1TrustStateReady, obsB, nil)

	// Scoped operator can preview/create on hostA, but hostB is hidden (404).
	if rec := f.callConsole(f.operator, http.MethodGet, "/api/v1/devices/"+hostB.id+"/ubuntu-security-updates", nil, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("scoped operator reading out-of-scope device = %d, want 404", rec.Code)
	}
	planRec := f.callConsole(f.operator, http.MethodPost, "/api/v1/devices/"+hostA.id+"/ubuntu-security-updates/plan", ubuntuupdates.PlanInput{
		ObservationID:     obsA,
		RequestedPackages: []ubuntuupdates.PackageRef{{Name: "jq", Architecture: "amd64"}},
	}, "")
	if planRec.Code != http.StatusOK {
		t.Fatalf("scoped operator plan hostA = %d %s", planRec.Code, planRec.Body.String())
	}
	var previewA ubuntuupdates.PlanPreview
	if err := json.Unmarshal(planRec.Body.Bytes(), &previewA); err != nil {
		t.Fatal(err)
	}

	// 1. Cancel while waiting-for-host succeeds and audits ubuntu.security-update.cancelled.
	create1 := f.callConsole(f.operator, http.MethodPost, "/api/v1/devices/"+hostA.id+"/ubuntu-security-updates", ubuntuupdates.CreateRequestInput{
		ObservationID:     obsA,
		RequestedPackages: []ubuntuupdates.PackageRef{{Name: "jq", Architecture: "amd64"}},
		ReviewedPackages:  previewA.Packages,
	}, "ubuntu-cancel-key-01")
	if create1.Code != http.StatusCreated {
		t.Fatalf("create1 = %d %s", create1.Code, create1.Body.String())
	}
	var res1 ubuntuupdates.CreateRequestResult
	_ = json.Unmarshal(create1.Body.Bytes(), &res1)
	cancelRec := f.callConsole(f.operator, http.MethodPost, "/api/v1/ubuntu-security-updates/"+res1.Request.RunID+"/cancel", map[string]any{}, "")
	if cancelRec.Code != http.StatusOK {
		t.Fatalf("cancel while waiting = %d %s", cancelRec.Code, cancelRec.Body.String())
	}
	if f.auditCount("ubuntu.security-update.cancelled", res1.Request.RunID) != 1 {
		t.Fatal("expected ubuntu.security-update.cancelled audit row")
	}

	// 2. Agent credential creates request on hostB; revoking credential before poll closes as requester-ended.
	planBRec := f.callConsole(f.agent, http.MethodPost, "/api/v1/devices/"+hostB.id+"/ubuntu-security-updates/plan", ubuntuupdates.PlanInput{
		ObservationID:     obsB,
		RequestedPackages: []ubuntuupdates.PackageRef{{Name: "jq", Architecture: "amd64"}},
	}, "")
	if planBRec.Code != http.StatusOK {
		t.Fatalf("agent plan hostB = %d %s", planBRec.Code, planBRec.Body.String())
	}
	var previewB ubuntuupdates.PlanPreview
	_ = json.Unmarshal(planBRec.Body.Bytes(), &previewB)
	createB := f.callConsole(f.agent, http.MethodPost, "/api/v1/devices/"+hostB.id+"/ubuntu-security-updates", ubuntuupdates.CreateRequestInput{
		ObservationID:     obsB,
		RequestedPackages: []ubuntuupdates.PackageRef{{Name: "jq", Architecture: "amd64"}},
		ReviewedPackages:  previewB.Packages,
	}, "ubuntu-agent-key-01")
	if createB.Code != http.StatusCreated {
		t.Fatalf("agent create hostB = %d %s", createB.Code, createB.Body.String())
	}
	var resB ubuntuupdates.CreateRequestResult
	_ = json.Unmarshal(createB.Body.Bytes(), &resB)
	if !resB.Request.ViaAgentCredential {
		t.Fatal("expected ViaAgentCredential = true")
	}

	// Scoped operator cannot see hostB's run in list or detail.
	listRec := f.callConsole(f.operator, http.MethodGet, "/api/v1/ubuntu-security-updates", nil, "")
	if listRec.Code != http.StatusOK {
		t.Fatalf("scoped list = %d %s", listRec.Code, listRec.Body.String())
	}
	var list ubuntuupdates.RequestList
	_ = json.Unmarshal(listRec.Body.Bytes(), &list)
	for _, item := range list.Items {
		if item.DeviceID == hostB.id {
			t.Fatalf("scoped operator saw out-of-scope device %s in list", hostB.id)
		}
	}
	if rec := f.callConsole(f.operator, http.MethodGet, "/api/v1/ubuntu-security-updates/"+resB.Request.RunID, nil, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("scoped operator reading out-of-scope run = %d, want 404", rec.Code)
	}

	// Revoke agent credential before hostB polls -> NextWork closes as requester-ended & returns 204.
	if err := f.tokens.Revoke(f.t.Context(), f.owner.session, f.agent.agent); err != nil {
		t.Fatal(err)
	}
	if rec := f.callAgent(hostB, http.MethodGet, agentUbuntuUpdatesWorkPath, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("poll after agent credential revoked = %d %s, want 204", rec.Code, rec.Body.String())
	}
	if f.auditCount("ubuntu.security-update.closed", resB.Request.RunID) != 1 {
		t.Fatal("expected ubuntu.security-update.closed audit row after credential revocation")
	}
	detailBRec := f.callConsole(f.owner, http.MethodGet, "/api/v1/ubuntu-security-updates/"+resB.Request.RunID, nil, "")
	var detailB ubuntuupdates.RequestDetail
	_ = json.Unmarshal(detailBRec.Body.Bytes(), &detailB)
	if detailB.State != ubuntuupdates.StateClosed || detailB.ClosedReason == nil || *detailB.ClosedReason != "requester-ended" {
		t.Fatalf("expected closed/requester-ended, got %+v", detailB)
	}

	// 3. Operator loses operations.create before hostA polls -> closes as requester-ended.
	create2 := f.callConsole(f.operator, http.MethodPost, "/api/v1/devices/"+hostA.id+"/ubuntu-security-updates", ubuntuupdates.CreateRequestInput{
		ObservationID:     obsA,
		RequestedPackages: []ubuntuupdates.PackageRef{{Name: "jq", Architecture: "amd64"}},
		ReviewedPackages:  previewA.Packages,
	}, "ubuntu-revoke-op-key-01")
	if create2.Code != http.StatusCreated {
		t.Fatalf("create2 = %d %s", create2.Code, create2.Body.String())
	}
	var res2 ubuntuupdates.CreateRequestResult
	_ = json.Unmarshal(create2.Body.Bytes(), &res2)
	f.setRole(f.operator, authz.Auditor, groupA)
	if rec := f.callAgent(hostA, http.MethodGet, agentUbuntuUpdatesWorkPath, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("poll after operator demoted = %d %s, want 204", rec.Code, rec.Body.String())
	}
	if f.auditCount("ubuntu.security-update.closed", res2.Request.RunID) != 1 {
		t.Fatal("expected ubuntu.security-update.closed audit row after operator demotion")
	}

	// 4. Expiry via ExpireDueRequests -> state becomes expired & audits ubuntu.security-update.expired.
	create3 := f.callConsole(f.owner, http.MethodPost, "/api/v1/devices/"+hostA.id+"/ubuntu-security-updates", ubuntuupdates.CreateRequestInput{
		ObservationID:     obsA,
		RequestedPackages: []ubuntuupdates.PackageRef{{Name: "jq", Architecture: "amd64"}},
		ReviewedPackages:  previewA.Packages,
	}, "ubuntu-expire-key-01")
	if create3.Code != http.StatusCreated {
		t.Fatalf("create3 = %d %s", create3.Code, create3.Body.String())
	}
	var res3 ubuntuupdates.CreateRequestResult
	_ = json.Unmarshal(create3.Body.Bytes(), &res3)
	if _, err := f.harness.MigrationPool().Exec(f.t.Context(), `UPDATE ubuntu_security_update_requests
		SET created_at = clock_timestamp() - interval '2 hours',
		    expires_at = clock_timestamp() - interval '1 minute'
		WHERE run_id = $1`, res3.Request.RunID); err != nil {
		t.Fatal(err)
	}
	expiredCount, err := f.service.ExpireDueRequests(f.t.Context())
	if err != nil || expiredCount != 1 {
		t.Fatalf("ExpireDueRequests = (%d, %v), want (1, nil)", expiredCount, err)
	}
	if f.auditCount("ubuntu.security-update.expired", res3.Request.RunID) != 1 {
		t.Fatal("expected ubuntu.security-update.expired audit row")
	}
	detail3Rec := f.callConsole(f.owner, http.MethodGet, "/api/v1/ubuntu-security-updates/"+res3.Request.RunID, nil, "")
	var detail3 ubuntuupdates.RequestDetail
	_ = json.Unmarshal(detail3Rec.Body.Bytes(), &detail3)
	if detail3.State != ubuntuupdates.StateExpired {
		t.Fatalf("expected state=expired, got %q", detail3.State)
	}
}
