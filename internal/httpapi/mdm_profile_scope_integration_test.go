package httpapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/builderread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/posture"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type profileScopeActor struct {
	session auth.Session
	token   []byte
	csrf    []byte
}

func seedProfileScopeActor(ctx context.Context, t *testing.T, h *testdb.Harness, role string, customRoleID *uuid.UUID) profileScopeActor {
	t.Helper()
	pool := h.ApplicationPool()
	creds, err := auth.NewSessionCredentials(auth.GeneralSession, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tokenDigest := sha256.Sum256(append([]byte("brewmdm.session-token/v1\x00"), creds.SessionToken...))
	csrfDigest := sha256.Sum256(append([]byte("brewmdm.session-csrf/v1\x00"), creds.CSRFToken...))
	userID, sessionID := uuid.New(), uuid.New()
	if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,custom_role_id,limited) SELECT id,$2,$3,false FROM person`, userID, role, customRoleID); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at)
VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`,
		sessionID, userID, tokenDigest[:], csrfDigest[:]); err != nil {
		t.Fatalf("insert session: %v", err)
	}
	testdb.SignIn(ctx, t, pool, sessionID.String())
	return profileScopeActor{
		session: auth.Session{ID: sessionID.String(), UserID: userID.String(), Scope: authz.GeneralSession},
		token:   creds.SessionToken,
		csrf:    creds.CSRFToken,
	}
}

func seedProfileScopeCustomRole(ctx context.Context, t *testing.T, pool *pgxpool.Pool, ownerUserID, name string, caps ...authz.Capability) uuid.UUID {
	t.Helper()
	roleID := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO custom_roles(id,name,revision,created_by_user_id,created_at,updated_by_user_id,updated_at) VALUES($1,$2,1,$3,clock_timestamp(),$3,clock_timestamp())`, roleID, name, ownerUserID); err != nil {
		t.Fatalf("insert custom_roles: %v", err)
	}
	for _, c := range caps {
		if _, err := pool.Exec(ctx, `INSERT INTO custom_role_capabilities(role_id,capability) VALUES($1,$2)`, roleID, string(c)); err != nil {
			t.Fatalf("insert custom_role_capabilities: %v", err)
		}
	}
	return roleID
}

func seedProfileScopeEnrolment(ctx context.Context, t *testing.T, pool *pgxpool.Pool, label string) uuid.UUID {
	t.Helper()
	channelID := "scope-" + label + "-" + uuid.NewString()[:8]
	enrolmentID := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version) VALUES($1,'macos','Mac','macOS','15.2')`, channelID); err != nil {
		t.Fatalf("insert mdm_devices: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,true,'com.example.test','magic','aa',1)`, enrolmentID, channelID); err != nil {
		t.Fatalf("insert mdm_enrolments: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, enrolmentID); err != nil {
		t.Fatalf("insert mdm_issued_access_rights: %v", err)
	}
	return enrolmentID
}

func seedProfileScopeGroup(ctx context.Context, t *testing.T, pool *pgxpool.Pool, creatorUserID, name string, priority int, enrolments ...uuid.UUID) uuid.UUID {
	t.Helper()
	groupID := uuid.New()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,$2,1,$3,clock_timestamp(),clock_timestamp())`, groupID, name, creatorUserID); err != nil {
		t.Fatalf("insert device_groups: %v", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,$2,$3,$4,clock_timestamp())`, groupID, name, make([]byte, 32), creatorUserID); err != nil {
		t.Fatalf("insert device_group_revisions: %v", err)
	}
	for _, enr := range enrolments {
		if _, err := tx.Exec(ctx, `INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, groupID, enr); err != nil {
			t.Fatalf("insert device_group_enrolment_membership_spans: %v", err)
		}
	}
	if priority > 0 {
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_layer_group_priorities(group_id,priority,priority_revision,assigned_by_user_id,assigned_at) VALUES($1,$2,1,$3,clock_timestamp())`, groupID, priority, creatorUserID); err != nil {
			t.Fatalf("insert mdm_layer_group_priorities: %v", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return groupID
}

func moveProfileScopeEnrolmentOutOfGroup(ctx context.Context, t *testing.T, h *testdb.Harness, creatorUserID string, groupID, enrolment uuid.UUID) {
	t.Helper()
	tx, err := h.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var curRev int64
	var name string
	if err := tx.QueryRow(ctx, `SELECT current_revision, name FROM device_groups WHERE id=$1 FOR UPDATE`, groupID).Scan(&curRev, &name); err != nil {
		t.Fatal(err)
	}
	nextRev := curRev + 1
	if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,previous_revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,$2,$3,$4,$5,$6,clock_timestamp())`, groupID, nextRev, curRev, name, make([]byte, 32), creatorUserID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE device_group_enrolment_membership_spans SET removed_revision=$1 WHERE group_id=$2 AND enrolment_id=$3 AND removed_revision=9223372036854775807`, nextRev, groupID, enrolment); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE device_groups SET current_revision=$1, updated_at=clock_timestamp() WHERE id=$2`, nextRev, groupID); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func scopeActorToGroups(ctx context.Context, t *testing.T, pool *pgxpool.Pool, ownerUserID string, actor profileScopeActor, groups ...uuid.UUID) {
	t.Helper()
	if _, err := pool.Exec(ctx, `UPDATE access_assignments SET limited=true,set_by_user_id=$2,set_at=clock_timestamp() WHERE user_id=$1`, actor.session.UserID, ownerUserID); err != nil {
		t.Fatalf("limit assignment: %v", err)
	}
	for _, g := range groups {
		if _, err := pool.Exec(ctx, `INSERT INTO access_assignment_groups(assignment_id,group_id) SELECT id,$2 FROM access_assignments WHERE user_id=$1`, actor.session.UserID, g); err != nil {
			t.Fatalf("insert access_assignment_groups: %v", err)
		}
	}
}

func buildFullProfileScopeRouter(t *testing.T, pool *pgxpool.Pool) (http.Handler, *profiles.Service) {
	t.Helper()
	sessions := auth.NewStore(pool)
	validator, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	store := profiles.NewPostgresStore(pool, audit.NewPostgresAppender())
	profileSvc, err := profiles.NewService(store, validator)
	if err != nil {
		t.Fatal(err)
	}
	cert := []byte("synthetic-public-certificate")
	certDigest := sha256.Sum256(cert)
	if _, err := pool.Exec(context.Background(), `INSERT INTO mdm_filevault_escrow_keys(id,epoch,state,certificate_der,certificate_digest,dek_generation,aad_version,key_nonce,key_ciphertext,key_tag) VALUES($1,1,'active',$2,$3,1,1,$4,$5,$6) ON CONFLICT DO NOTHING`, uuid.New(), cert, certDigest[:], make([]byte, 12), []byte{1}, make([]byte, 16)); err != nil {
		t.Fatal(err)
	}
	layerSvc := layercompose.NewAuthoring(pool, validator, nil)
	profileSvc.SetLayerAdapter(layerSvc)
	layerCorr := standingTestCorrelation{}
	layerCtrl := layercompose.NewControlWriter(pool)
	postureLimits, err := adminapi.PostureLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	postureSvc, err := posture.NewService(pool, postureLimits)
	if err != nil {
		t.Fatal(err)
	}
	router, err := NewRouter(RouterConfig{
		ReleaseVersion:      "profile-scope-test",
		Ready:               mdmDeclarationRouterReady{},
		BrowserSessions:     sessions,
		BrowserOrigin:       ownerEnrollmentTestOrigin,
		DeviceGroupScopes:   sessions,
		MDMBuilder:          &MDMBuilderRoutesConfig{Pool: pool, ExpectedOrigin: ownerEnrollmentTestOrigin},
		MDMDeclarationsRead: &MDMDeclarationsReadRoutesConfig{Pool: pool, ExpectedOrigin: ownerEnrollmentTestOrigin, MaximumItems: 100},
		MDMProfiles: &MDMProfileRoutesConfig{
			Sessions:               sessions,
			Service:                profileSvc,
			ExpectedOrigin:         ownerEnrollmentTestOrigin,
			UploadBytes:            1 << 20,
			FileVaultPool:          pool,
			FileVaultEscrowEnabled: true,
		},
		MDMLayer: &MDMLayerRoutesConfig{
			Sessions:       sessions,
			Authoring:      layerSvc,
			Correlation:    layerCorr,
			Control:        layerCtrl,
			ExpectedOrigin: ownerEnrollmentTestOrigin,
			UploadBytes:    1 << 20,
			PageItems:      50,
		},
		Posture: &PostureRoutesConfig{
			Sessions:       sessions,
			Service:        postureSvc,
			ExpectedOrigin: ownerEnrollmentTestOrigin,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return router, profileSvc
}

func sendProfileScopeHTTP(router http.Handler, actor profileScopeActor, method, path, body string) *httptest.ResponseRecorder {
	var reader *bytes.Reader
	if body != "" {
		reader = bytes.NewReader([]byte(body))
	} else {
		reader = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, ownerEnrollmentTestOrigin+path, reader)
	addBrowserSessionCredentials(req, actor.token, actor.csrf)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Sec-Fetch-Mode", "cors")
	if method == http.MethodPost || method == http.MethodPut {
		req.Header.Set("Origin", ownerEnrollmentTestOrigin)
		req.Header.Set("Content-Type", "application/json")
		if method == http.MethodPost && !strings.HasPrefix(path, "/api/v1/posture/") && path != "/api/v1/mdm/builder/library/search" {
			req.Header.Set("Idempotency-Key", "http-scope-"+uuid.NewString())
		}
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

// AC3: Scoped profile reads (library, search, profile revisions, profile
// targets, layer assignments and members) show only profiles and revisions
// assigned to at least one visible device, hide unrelated group names, drafts,
// and other revisions, return 404 on invisible items, and re-evaluate after a
// group move.
func TestMDMScopedLibrarySearchRevisionsAndLayerReadsAC3(t *testing.T) {
	t.Parallel()
	h := startMDMDeclarationSyncHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	pool := h.ApplicationPool()

	owner := seedProfileScopeActor(ctx, t, h, "owner", nil)
	opA := seedProfileScopeActor(ctx, t, h, "operator", nil)
	enrA := seedProfileScopeEnrolment(ctx, t, pool, "alpha")
	enrB := seedProfileScopeEnrolment(ctx, t, pool, "beta")
	groupA := seedProfileScopeGroup(ctx, t, pool, owner.session.UserID, "AlphaTeam", 10, enrA)
	groupB := seedProfileScopeGroup(ctx, t, pool, owner.session.UserID, "SecretBetaTeam", 20, enrB)
	scopeActorToGroups(ctx, t, pool, owner.session.UserID, opA, groupA)

	router, _ := buildFullProfileScopeRouter(t, pool)

	insertProfile := func(identifier, name string, libRev int) uuid.UUID {
		t.Helper()
		id := uuid.New()
		raw := []byte(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>PayloadContent</key><array><dict><key>EnableFirewall</key><true/><key>PayloadIdentifier</key><string>` + identifier + `.payload</string><key>PayloadType</key><string>com.apple.security.firewall</string><key>PayloadUUID</key><string>` + uuid.NewString() + `</string><key>PayloadVersion</key><integer>1</integer></dict></array><key>PayloadDisplayName</key><string>` + name + `</string><key>PayloadIdentifier</key><string>` + identifier + `</string><key>PayloadScope</key><string>System</string><key>PayloadType</key><string>Configuration</string><key>PayloadUUID</key><string>` + uuid.NewString() + `</string><key>PayloadVersion</key><integer>1</integer></dict></plist>`)
		if _, err := pool.Exec(ctx, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source) VALUES($1,$2,$3,$4,$5,sha256($5),ARRAY['com.apple.security.firewall'],'raw_upload')`, id, identifier, uuid.New(), name, raw); err != nil {
			t.Fatal(err)
		}
		if libRev > 0 {
			if _, err := pool.Exec(ctx, `INSERT INTO mdm_profile_library_revisions(profile_identifier,revision,profile_id,reinstall,author_user_id) VALUES($1,$2,$3,$4,$5)`, identifier, libRev, id, libRev == 1, owner.session.UserID); err != nil {
				t.Fatal(err)
			}
		}
		return id
	}
	sharedRev1 := insertProfile("com.example.shared", "Shared Firewall", 1)
	sharedRev2 := insertProfile("com.example.shared", "Shared Firewall", 2)
	draftID := insertProfile("com.example.draft", "Unassigned Draft", 1)
	hiddenID := insertProfile("com.example.hidden", "Beta Only Profile", 1)

	seedLayer := func(groupID, profileID uuid.UUID, name string) uuid.UUID {
		t.Helper()
		aid := uuid.New()
		digest := sha256.Sum256([]byte(uuid.NewString()))
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_layer_assignments(id,authoring_kind,selector_kind,group_id,display_name,current_revision,created_by_user_id,created_at) VALUES($1,'profile','group',$2,$3,1,$4,clock_timestamp())`, aid, groupID, name, owner.session.UserID); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_layer_assignment_revisions(assignment_id,revision,state,profile_id,actor_user_id,actor_session_id,idempotency_digest,request_fingerprint,created_at) VALUES($1,1,'claim',$2,$3,$4,$5,$5,clock_timestamp())`, aid, profileID, owner.session.UserID, owner.session.ID, digest[:]); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		return aid
	}
	// Shared profile rev2 is assigned to Group A AND Group B (overlapping!).
	// Shared profile rev1 is assigned ONLY to Group B (other revision!).
	// Hidden profile is assigned ONLY to Group B.
	// Draft profile has NO assignments.
	assignSharedA := seedLayer(groupA, sharedRev2, "Shared Alpha")
	assignSharedB := seedLayer(groupB, sharedRev2, "Shared Beta")
	_ = seedLayer(groupB, hiddenID, "Hidden Beta")
	// Direct assignment on enrB for sharedRev1 and enrA for sharedRev2.
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state) VALUES($1,$2,'com.example.shared',$3,true,'imperative','imperative_below_product_floor',sha256('b'::bytea),1,'imperative_install_pending')`, uuid.New(), enrB, sharedRev1); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state) VALUES($1,$2,'com.example.shared',$3,true,'imperative','imperative_below_product_floor',sha256('a'::bytea),1,'imperative_install_pending')`, uuid.New(), enrA, sharedRev2); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_profile_deliveries(id,profile_id,enrolment_id,command_uuid,source) VALUES($1,$2,$3,$4,'raw_upload'),($5,$6,$7,$8,'raw_upload')`, uuid.New(), sharedRev2, enrA, uuid.NewString(), uuid.New(), sharedRev1, enrB, uuid.NewString()); err != nil {
		t.Fatal(err)
	}

	// 1. Library read: only com.example.shared, counts=1 (only enrA), groupNames=["AlphaTeam"], no SecretBetaTeam/draft/hidden.
	libRec := sendProfileScopeHTTP(router, opA, http.MethodGet, "/api/v1/mdm/builder/library", "")
	if libRec.Code != http.StatusOK {
		t.Fatalf("scoped library status=%d body=%s", libRec.Code, libRec.Body.String())
	}
	libBody := libRec.Body.String()
	for _, secret := range []string{"SecretBetaTeam", "com.example.draft", "com.example.hidden", draftID.String(), hiddenID.String(), enrB.String()} {
		if strings.Contains(libBody, secret) {
			t.Fatalf("scoped library leaked %q: %s", secret, libBody)
		}
	}
	var libResp struct {
		Items []struct {
			Identifier string `json:"identifier"`
			Targets    struct {
				Total int64 `json:"total"`
			} `json:"targets"`
			LayerAssignments *struct {
				Groups     int64    `json:"groups"`
				GroupNames []string `json:"groupNames"`
			} `json:"layerAssignments"`
		} `json:"items"`
	}
	if err := json.Unmarshal(libRec.Body.Bytes(), &libResp); err != nil || len(libResp.Items) != 1 || libResp.Items[0].Identifier != "com.example.shared" || libResp.Items[0].Targets.Total != 1 || libResp.Items[0].LayerAssignments == nil || libResp.Items[0].LayerAssignments.Groups != 1 || len(libResp.Items[0].LayerAssignments.GroupNames) != 1 || libResp.Items[0].LayerAssignments.GroupNames[0] != "AlphaTeam" {
		t.Fatalf("unexpected scoped library projection: %+v body=%s", libResp, libBody)
	}

	// 2. Search read: returns only Shared Firewall (sharedRev2), hides draft/hidden/SecretBetaTeam.
	searchRec := sendProfileScopeHTTP(router, opA, http.MethodPost, "/api/v1/mdm/builder/library/search", `{"search":"com.example"}`)
	if searchRec.Code != http.StatusOK || !strings.Contains(searchRec.Body.String(), "Shared Firewall") || !strings.Contains(searchRec.Body.String(), sharedRev2.String()) {
		t.Fatalf("scoped search status=%d body=%s", searchRec.Code, searchRec.Body.String())
	}
	for _, secret := range []string{"SecretBetaTeam", "Unassigned Draft", "Beta Only Profile", draftID.String(), hiddenID.String()} {
		if strings.Contains(searchRec.Body.String(), secret) {
			t.Fatalf("scoped search leaked %q: %s", secret, searchRec.Body.String())
		}
	}

	// 3. Profile revisions: visible rev2 returns 200 and hides rev1 (only assigned to enrB); invisible/draft return 404.
	revRec := sendProfileScopeHTTP(router, opA, http.MethodGet, "/api/v1/mdm/builder/profiles/"+sharedRev2.String()+"/revisions", "")
	if revRec.Code != http.StatusOK || !strings.Contains(revRec.Body.String(), sharedRev2.String()) || strings.Contains(revRec.Body.String(), sharedRev1.String()) {
		t.Fatalf("scoped revisions status=%d body=%s", revRec.Code, revRec.Body.String())
	}
	if rec := sendProfileScopeHTTP(router, opA, http.MethodGet, "/api/v1/mdm/builder/profiles/"+hiddenID.String()+"/revisions", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("hidden profile revisions status=%d, want 404", rec.Code)
	}
	if rec := sendProfileScopeHTTP(router, opA, http.MethodGet, "/api/v1/mdm/builder/profiles/"+draftID.String()+"/revisions", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("draft profile revisions status=%d, want 404", rec.Code)
	}

	// 4. Profile targets: visible profile shows only enrA; hidden profile returns 404.
	targetsRec := sendProfileScopeHTTP(router, opA, http.MethodGet, "/api/v1/mdm/profile-targets/"+sharedRev2.String(), "")
	if targetsRec.Code != http.StatusOK || !strings.Contains(targetsRec.Body.String(), enrA.String()) || strings.Contains(targetsRec.Body.String(), enrB.String()) {
		t.Fatalf("scoped profile targets status=%d body=%s", targetsRec.Code, targetsRec.Body.String())
	}
	if rec := sendProfileScopeHTTP(router, opA, http.MethodGet, "/api/v1/mdm/profile-targets/"+hiddenID.String(), ""); rec.Code != http.StatusNotFound {
		t.Fatalf("hidden profile targets status=%d, want 404", rec.Code)
	}

	// 5. Layer assignments list, detail and members hide Group B completely.
	layersRec := sendProfileScopeHTTP(router, opA, http.MethodGet, "/api/v1/mdm/layer-assignments", "")
	if layersRec.Code != http.StatusOK || !strings.Contains(layersRec.Body.String(), assignSharedA.String()) || strings.Contains(layersRec.Body.String(), assignSharedB.String()) || strings.Contains(layersRec.Body.String(), "SecretBetaTeam") {
		t.Fatalf("scoped layer assignments status=%d body=%s", layersRec.Code, layersRec.Body.String())
	}
	if rec := sendProfileScopeHTTP(router, opA, http.MethodGet, "/api/v1/mdm/layer-assignments/"+assignSharedA.String(), ""); rec.Code != http.StatusOK {
		t.Fatalf("visible layer assignment detail=%d", rec.Code)
	}
	if rec := sendProfileScopeHTTP(router, opA, http.MethodGet, "/api/v1/mdm/layer-assignments/"+assignSharedB.String(), ""); rec.Code != http.StatusNotFound {
		t.Fatalf("hidden layer assignment detail=%d, want 404", rec.Code)
	}
	if rec := sendProfileScopeHTTP(router, opA, http.MethodGet, "/api/v1/mdm/layer-assignments/"+assignSharedB.String()+"/members", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("hidden layer assignment members=%d, want 404", rec.Code)
	}

	// 6. Group move: remove enrA from Group A -> now opA sees zero devices, so
	// sharedRev2 disappears from library/search and returns 404 on direct reads!
	moveProfileScopeEnrolmentOutOfGroup(ctx, t, h, owner.session.UserID, groupA, enrA)
	afterLib := sendProfileScopeHTTP(router, opA, http.MethodGet, "/api/v1/mdm/builder/library", "")
	if afterLib.Code != http.StatusOK || strings.Contains(afterLib.Body.String(), "com.example.shared") {
		t.Fatalf("library after group move status=%d body=%s", afterLib.Code, afterLib.Body.String())
	}
	if rec := sendProfileScopeHTTP(router, opA, http.MethodGet, "/api/v1/mdm/builder/profiles/"+sharedRev2.String()+"/revisions", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("revisions after group move=%d, want 404", rec.Code)
	}
	if rec := sendProfileScopeHTTP(router, opA, http.MethodGet, "/api/v1/mdm/profile-targets/"+sharedRev2.String(), ""); rec.Code != http.StatusNotFound {
		t.Fatalf("profile targets after group move=%d, want 404", rec.Code)
	}

	t.Run("exact delivery counts for full and restricted readers with hidden device", func(t *testing.T) {
		macDirect := seedProfileScopeEnrolment(ctx, t, pool, "delivery-direct")
		macPartial := seedProfileScopeEnrolment(ctx, t, pool, "delivery-partial")
		macWithdraw := seedProfileScopeEnrolment(ctx, t, pool, "delivery-withdraw")
		directGroup := seedProfileScopeGroup(ctx, t, pool, owner.session.UserID, "DirectTeam", 30, macDirect, macWithdraw)
		partialGroup := seedProfileScopeGroup(ctx, t, pool, owner.session.UserID, "PartialTeam", 40, macPartial)
		if _, err := pool.Exec(ctx, `INSERT INTO access_assignment_groups(assignment_id,group_id) SELECT id,g FROM access_assignments, unnest($2::uuid[]) AS g WHERE user_id=$1`, opA.session.UserID, []uuid.UUID{directGroup, partialGroup}); err != nil {
			t.Fatal(err)
		}
		deliveryRev := insertProfile("com.example.delivery", "Delivery Counts", 1)
		partialClaim := seedLayer(partialGroup, deliveryRev, "Partial Delivery")
		_ = seedLayer(groupB, deliveryRev, "Hidden Delivery")
		deviceClaim := uuid.New()
		digest := sha256.Sum256([]byte(uuid.NewString()))
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		exec := func(query string, args ...any) {
			t.Helper()
			if _, err := tx.Exec(ctx, query, args...); err != nil {
				t.Fatal(err)
			}
		}
		exec(`INSERT INTO mdm_layer_assignments(id,authoring_kind,selector_kind,enrolment_id,display_name,current_revision,created_by_user_id,created_at) VALUES($1,'profile','device',$2,'Direct overlap',1,$3,clock_timestamp())`, deviceClaim, macDirect, owner.session.UserID)
		exec(`INSERT INTO mdm_layer_assignment_revisions(assignment_id,revision,state,profile_id,actor_user_id,actor_session_id,idempotency_digest,request_fingerprint,created_at) VALUES($1,1,'claim',$2,$3,$4,$5,$5,clock_timestamp())`, deviceClaim, deliveryRev, owner.session.UserID, owner.session.ID, digest[:])
		// Two compile units for the same group claim on one Mac: one effective, one failed.
		evaluation, unitOK, unitFail := uuid.New(), uuid.New(), uuid.New()
		exec(`INSERT INTO mdm_layer_evaluations(id,enrolment_id,sequence,status,targeting,adapter_version,generation,retained_generation,claim_inputs,causing_revisions,trigger_kinds,evaluated_at) VALUES($1,$2,1,'selected','live','fixture',1,0,'[]','[]','{}',clock_timestamp())`, evaluation, macPartial)
		exec(`INSERT INTO mdm_layer_device_state(enrolment_id,accepted_generation,accepted_evaluation_id,latest_evaluation_id,latest_sequence,dirty_seq,evaluated_seq) VALUES($1,1,$2,$2,1,1,1)`, macPartial, evaluation)
		exec(`INSERT INTO mdm_layer_generation_entries(enrolment_id,generation,canonical_key,desired,value,source_assignment_id,source_revision,authoring_kind,selector_kind,selector_id,selector_revision,group_priority,group_priority_revision,targeting,compile_unit)
VALUES($1,1,'delivery.ok','present','{}'::jsonb,$2,1,'profile','group',$3::uuid::text,1,40,1,'live','unit-ok'),
      ($1,1,'delivery.fail','present','{}'::jsonb,$2,1,'profile','group',$3::uuid::text,1,40,1,'live','unit-fail')`, macPartial, partialClaim, partialGroup)
		exec(`INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,effective_profile_id,desired_present,desired_route,effective_route,route_reason,route_input_digest,generation,transition_state,owner,layer_generation)
VALUES($1,$3,'com.example.delivery.ok',$4,$4,true,'imperative','imperative','imperative_below_product_floor',sha256(''::bytea),1,'effective','layer',1),
      ($2,$3,'com.example.delivery.fail',$4,NULL,true,'imperative',NULL,'imperative_below_product_floor',sha256(''::bytea),1,'failed','layer',1)`, unitOK, unitFail, macPartial, deliveryRev)
		exec(`INSERT INTO mdm_layer_units(enrolment_id,compile_unit,profile_assignment_id,last_changed_generation,authority_generation,contributors_digest,profile_id)
VALUES($1,'unit-ok',$2,1,1,sha256(''::bytea),$4),($1,'unit-fail',$3,1,1,sha256(''::bytea),$4)`, macPartial, unitOK, unitFail, deliveryRev)
		exec(`INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,effective_profile_id,desired_present,desired_route,effective_route,route_reason,route_input_digest,generation,transition_state)
VALUES($1,$2,'com.example.delivery',$3,$3,true,'imperative','imperative','imperative_below_product_floor',sha256('direct'::bytea),1,'effective'),
      ($4,$5,'com.example.delivery',NULL,NULL,false,'imperative',NULL,'imperative_below_product_floor',sha256('withdraw'::bytea),1,'imperative_remove_pending')`, uuid.New(), macDirect, deliveryRev, uuid.New(), macWithdraw)
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}

		path := "/api/v1/mdm/builder/library?configurationId=" + deliveryRev.String()
		fullRec := sendProfileScopeHTTP(router, owner, http.MethodGet, path, "")
		var full libraryRead
		if fullRec.Code != http.StatusOK || json.Unmarshal(fullRec.Body.Bytes(), &full) != nil || len(full.Items) != 1 {
			t.Fatalf("full delivery read=%d body=%s", fullRec.Code, fullRec.Body.String())
		}
		if got, want := full.Items[0].Targets, (targetsRead{Total: 3, OK: 1, Warn: 1, Fail: 1, Withdrawing: 1}); got != want ||
			full.Items[0].Worst != builderread.StatusFail || full.Items[0].LayerAssignments == nil ||
			full.Items[0].LayerAssignments.Groups != 2 || full.Items[0].LayerAssignments.Devices != 1 ||
			!slices.Equal(full.Items[0].LayerAssignments.GroupNames, []string{"PartialTeam", "SecretBetaTeam"}) ||
			!slices.Equal(full.Items[0].LayerAssignments.GroupIDs, []string{partialGroup.String(), groupB.String()}) {
			t.Fatalf("full delivery item=%+v", full.Items[0])
		}

		scopedRec := sendProfileScopeHTTP(router, opA, http.MethodGet, path, "")
		var scoped libraryRead
		if scopedRec.Code != http.StatusOK || json.Unmarshal(scopedRec.Body.Bytes(), &scoped) != nil || len(scoped.Items) != 1 {
			t.Fatalf("scoped delivery read=%d body=%s", scopedRec.Code, scopedRec.Body.String())
		}
		scopedBody := scopedRec.Body.String()
		for _, secret := range []string{"SecretBetaTeam", groupB.String(), enrB.String()} {
			if strings.Contains(scopedBody, secret) {
				t.Fatalf("scoped delivery read leaked %q: %s", secret, scopedBody)
			}
		}
		if got, want := scoped.Items[0].Targets, (targetsRead{Total: 2, OK: 1, Warn: 0, Fail: 1, Withdrawing: 1}); got != want ||
			scoped.Items[0].Worst != builderread.StatusFail || scoped.Items[0].LayerAssignments == nil ||
			scoped.Items[0].LayerAssignments.Groups != 1 || scoped.Items[0].LayerAssignments.Devices != 1 ||
			!slices.Equal(scoped.Items[0].LayerAssignments.GroupNames, []string{"PartialTeam"}) ||
			!slices.Equal(scoped.Items[0].LayerAssignments.GroupIDs, []string{partialGroup.String()}) {
			t.Fatalf("scoped delivery item=%+v", scoped.Items[0])
		}
		// None of these four enrolments has a delivery receipt for this profile.
		// Read the same states as the roll-up, including scoped members only.
		checkTargets := func(actor profileScopeActor, query string, want map[uuid.UUID]string) {
			t.Helper()
			rec := sendProfileScopeHTTP(router, actor, http.MethodGet, "/api/v1/mdm/profile-targets/"+deliveryRev.String()+"?"+query, "")
			var page struct {
				Items []struct {
					EnrolmentID uuid.UUID `json:"enrolmentId"`
					State       string    `json:"state"`
				} `json:"items"`
			}
			if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &page) != nil || len(page.Items) != len(want) {
				t.Fatalf("current profile targets %s status=%d body=%s", query, rec.Code, rec.Body.String())
			}
			for _, row := range page.Items {
				if state, ok := want[row.EnrolmentID]; !ok || state != row.State {
					t.Fatalf("unexpected current target %+v, wanted %v", row, want)
				}
				delete(want, row.EnrolmentID)
			}
		}
		checkTargets(owner, "state=all", map[uuid.UUID]string{macDirect: "deployed", macPartial: "failed", macWithdraw: "withdrawing", enrB: "pending"})
		checkTargets(opA, "state=all", map[uuid.UUID]string{macDirect: "deployed", macPartial: "failed", macWithdraw: "withdrawing"})
		checkTargets(owner, "state=pending", map[uuid.UUID]string{enrB: "pending"})
		checkTargets(opA, "state=pending", map[uuid.UUID]string{})
		checkTargets(owner, "state=pending&cursor="+enrB.String(), map[uuid.UUID]string{})
		opsRole := seedProfileScopeCustomRole(ctx, t, pool, owner.session.UserID, "History only", authz.OperationsRead)
		ops := seedProfileScopeActor(ctx, t, h, "custom", &opsRole)
		basePath := "/api/v1/mdm/profile-targets/" + deliveryRev.String()
		for query, want := range map[string]int{"": http.StatusOK, "?state=all": http.StatusForbidden, "?state=other": http.StatusBadRequest, "?state=all&state=pending": http.StatusBadRequest} {
			if got := sendProfileScopeHTTP(router, ops, http.MethodGet, basePath+query, ""); got.Code != want {
				t.Fatalf("history only %s = %d, want %d", query, got.Code, want)
			}
		}
	})
}

// AC6 + AC7: All six editor GET routes (static schemas with zero visible
// devices + scoped saved documents + 404 on hidden/moved-out + 403 without
// operations.read) and both builder/types routes (200 static list/descriptor
// with zero visible devices + 403 without fleet.read).
func TestMDMStaticDefinitionsAndDirectEditorReadsAC6AndAC7(t *testing.T) {
	t.Parallel()
	h := startMDMDeclarationSyncHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	pool := h.ApplicationPool()

	owner := seedProfileScopeActor(ctx, t, h, "owner", nil)
	opEmpty := seedProfileScopeActor(ctx, t, h, "operator", nil)
	opA := seedProfileScopeActor(ctx, t, h, "operator", nil)
	fleetOnlyRole := seedProfileScopeCustomRole(ctx, t, pool, owner.session.UserID, "Fleet Only", authz.FleetRead)
	opsOnlyRole := seedProfileScopeCustomRole(ctx, t, pool, owner.session.UserID, "Ops Only", authz.OperationsRead)
	fleetOnly := seedProfileScopeActor(ctx, t, h, "custom", &fleetOnlyRole)
	opsOnly := seedProfileScopeActor(ctx, t, h, "custom", &opsOnlyRole)

	enrA := seedProfileScopeEnrolment(ctx, t, pool, "a")
	enrB := seedProfileScopeEnrolment(ctx, t, pool, "b")
	emptyGroup := seedProfileScopeGroup(ctx, t, pool, owner.session.UserID, "EmptyGroup", 5)
	groupA := seedProfileScopeGroup(ctx, t, pool, owner.session.UserID, "GroupA", 10, enrA)
	_ = seedProfileScopeGroup(ctx, t, pool, owner.session.UserID, "GroupB", 20, enrB)
	scopeActorToGroups(ctx, t, pool, owner.session.UserID, opEmpty, emptyGroup)
	scopeActorToGroups(ctx, t, pool, owner.session.UserID, opA, groupA)

	router, profileSvc := buildFullProfileScopeRouter(t, pool)

	// AC7: GET /mdm/builder/types and /mdm/builder/types/{family}/{schema}
	for _, path := range []string{
		"/api/v1/mdm/builder/types",
		"/api/v1/mdm/builder/types/profile/com.apple.security.firewall",
	} {
		rec := sendProfileScopeHTTP(router, opEmpty, http.MethodGet, path, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("AC7 %s for zero-device operator=%d body=%s", path, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), enrA.String()) || strings.Contains(rec.Body.String(), enrB.String()) {
			t.Fatalf("AC7 %s leaked device data", path)
		}
		denied := sendProfileScopeHTTP(router, opsOnly, http.MethodGet, path, "")
		if denied.Code != http.StatusForbidden {
			t.Fatalf("AC7 %s without fleet.read=%d, want 403", path, denied.Code)
		}
	}

	// AC6: Three static editor schema GETs with zero visible devices.
	for _, path := range []string{
		"/api/v1/mdm/profile-editors/pppc/schema",
		"/api/v1/mdm/profile-editors/filevault/schema",
		"/api/v1/mdm/profile-editors/sysext/schema",
	} {
		rec := sendProfileScopeHTTP(router, opEmpty, http.MethodGet, path, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("AC6 %s for zero-device operator=%d body=%s", path, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), `"target"`) || strings.Contains(rec.Body.String(), enrA.String()) {
			t.Fatalf("AC6 %s leaked target/device data: %s", path, rec.Body.String())
		}
		denied := sendProfileScopeHTTP(router, fleetOnly, http.MethodGet, path, "")
		if denied.Code != http.StatusForbidden {
			t.Fatalf("AC6 %s without operations.read=%d, want 403", path, denied.Code)
		}
	}

	// Exercise layered HTTP saves on the visible device and seed unrelated documents on B.
	save := func(editor string, input, result any) {
		t.Helper()
		body, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		rec := sendProfileScopeHTTP(router, opA, http.MethodPost, "/api/v1/mdm/profile-editors/"+editor, string(body))
		if rec.Code != http.StatusAccepted {
			t.Fatalf("Operator %s save = %d: %s", editor, rec.Code, rec.Body.String())
		}
		if err := json.Unmarshal(rec.Body.Bytes(), result); err != nil {
			t.Fatal(err)
		}
	}
	var pppcA profiles.PPPCEditorSaveResponse
	save("pppc", profiles.PPPCEditorSaveRequest{
		EnrolmentID:       enrA.String(),
		DisplayName:       "PPPC A",
		ProfileIdentifier: "com.example.http.pppc.a",
		Payload:           []byte(`{"Services":{"SystemPolicyAllFiles":[{"Identifier":"com.example.tool","IdentifierType":"bundleID","CodeRequirement":"identifier \"com.example.tool\"","Authorization":"Allow"}]}}`),
	}, &pppcA)
	pppcB, err := profileSvc.SavePPPCEditor(ctx, owner.session, profiles.PPPCEditorSaveRequest{
		EnrolmentID:       enrB.String(),
		DisplayName:       "PPPC B",
		ProfileIdentifier: "com.example.http.pppc.b",
		Payload:           []byte(`{"Services":{"SystemPolicyAllFiles":[{"Identifier":"com.example.tool","IdentifierType":"bundleID","CodeRequirement":"identifier \"com.example.tool\"","Authorization":"Allow"}]}}`),
	}, "http-ac6-pppc-b-00002")
	if err != nil {
		t.Fatal(err)
	}
	var fvA profiles.FileVaultEditorSaveResponse
	save("filevault", profiles.FileVaultEditorSaveRequest{
		EnrolmentID:       enrA.String(),
		DisplayName:       "FV A",
		ProfileIdentifier: "com.example.http.fv.a",
		Payload:           []byte(`{"mode":"escrow_only","location":"IT"}`),
	}, &fvA)
	fvB, err := profileSvc.SaveFileVaultEditor(ctx, owner.session, profiles.FileVaultEditorSaveRequest{
		EnrolmentID:       enrB.String(),
		DisplayName:       "FV B",
		ProfileIdentifier: "com.example.http.fv.b",
		Payload:           []byte(`{"mode":"escrow_only","location":"IT"}`),
	}, "http-ac6-fv-b-0000002")
	if err != nil {
		t.Fatal(err)
	}
	var sysextA profiles.SystemExtensionsEditorSaveResponse
	save("sysext", profiles.SystemExtensionsEditorSaveRequest{
		EnrolmentID:       enrA.String(),
		DisplayName:       "SysExt A",
		ProfileIdentifier: "com.example.http.sysext.a",
		Payload:           []byte(`{"AllowedSystemExtensions":{"TEAM123456":["com.example.ext"]}}`),
	}, &sysextA)
	sysextB, err := profileSvc.SaveSystemExtensionsEditor(ctx, owner.session, profiles.SystemExtensionsEditorSaveRequest{
		EnrolmentID:       enrB.String(),
		DisplayName:       "SysExt B",
		ProfileIdentifier: "com.example.http.sysext.b",
		Payload:           []byte(`{"AllowedSystemExtensions":{"TEAM123456":["com.example.ext"]}}`),
	}, "http-ac6-sysext-b-002")
	if err != nil {
		t.Fatal(err)
	}

	docPairs := [][2]string{
		{"/api/v1/mdm/profile-editors/pppc/" + pppcA.Document.ID, "/api/v1/mdm/profile-editors/pppc/" + pppcB.Document.ID},
		{"/api/v1/mdm/profile-editors/filevault/" + fvA.Document.ID, "/api/v1/mdm/profile-editors/filevault/" + fvB.Document.ID},
		{"/api/v1/mdm/profile-editors/sysext/" + sysextA.Document.ID, "/api/v1/mdm/profile-editors/sysext/" + sysextB.Document.ID},
	}
	for _, pair := range docPairs {
		if rec := sendProfileScopeHTTP(router, opA, http.MethodGet, pair[0], ""); rec.Code != http.StatusOK {
			t.Fatalf("AC6 visible %s = %d body=%s", pair[0], rec.Code, rec.Body.String())
		}
		if rec := sendProfileScopeHTTP(router, opA, http.MethodGet, pair[1], ""); rec.Code != http.StatusNotFound {
			t.Fatalf("AC6 hidden %s = %d, want 404", pair[1], rec.Code)
		}
		if rec := sendProfileScopeHTTP(router, opEmpty, http.MethodGet, pair[0], ""); rec.Code != http.StatusNotFound {
			t.Fatalf("AC6 empty-scope %s = %d, want 404", pair[0], rec.Code)
		}
		if rec := sendProfileScopeHTTP(router, fleetOnly, http.MethodGet, pair[0], ""); rec.Code != http.StatusForbidden {
			t.Fatalf("AC6 missing operations.read %s = %d, want 403", pair[0], rec.Code)
		}
	}

	// Repeat after enrA leaves Group A -> all three return 404!
	moveProfileScopeEnrolmentOutOfGroup(ctx, t, h, owner.session.UserID, groupA, enrA)
	for _, pair := range docPairs {
		if rec := sendProfileScopeHTTP(router, opA, http.MethodGet, pair[0], ""); rec.Code != http.StatusNotFound {
			t.Fatalf("AC6 after move %s = %d, want 404", pair[0], rec.Code)
		}
	}
}

// AC1 + AC2 + AC4 + AC5 HTTP mutation proof: form-revisions endpoint (copy=true
// & copy=false) and both update delay endpoints over HTTP.
func TestMDMFormRevisionAndUpdateDelayHTTPRoutes(t *testing.T) {
	t.Parallel()
	h := startMDMDeclarationSyncHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	pool := h.ApplicationPool()

	owner := seedProfileScopeActor(ctx, t, h, "owner", nil)
	fleetOp := seedProfileScopeActor(ctx, t, h, "operator", nil)
	opA := seedProfileScopeActor(ctx, t, h, "operator", nil)
	enrA := seedProfileScopeEnrolment(ctx, t, pool, "form-a")
	enrB := seedProfileScopeEnrolment(ctx, t, pool, "form-b")
	groupA := seedProfileScopeGroup(ctx, t, pool, owner.session.UserID, "FormGroupA", 10, enrA)
	groupB := seedProfileScopeGroup(ctx, t, pool, owner.session.UserID, "FormGroupB", 20, enrB)
	scopeActorToGroups(ctx, t, pool, owner.session.UserID, opA, groupA)

	router, profileSvc := buildFullProfileScopeRouter(t, pool)

	// AC2 HTTP: fleet-wide Operator sets iOS and macOS update delays; scoped Operator gets 403.
	for _, path := range []string{"/api/v1/posture/ios-update-delay", "/api/v1/posture/macos-update-delay"} {
		if rec := sendProfileScopeHTTP(router, opA, http.MethodPost, path, `{"delayDays":7}`); rec.Code != http.StatusForbidden {
			t.Fatalf("scoped operator %s = %d, want 403", path, rec.Code)
		}
		if rec := sendProfileScopeHTTP(router, fleetOp, http.MethodPost, path, `{"delayDays":7}`); rec.Code != http.StatusOK {
			t.Fatalf("fleet operator %s = %d body=%s", path, rec.Code, rec.Body.String())
		}
	}

	// AC4 + AC5 HTTP: Owner imports form-shaped Firewall profile and assigns to Group A + Group B.
	formRaw := []byte(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>PayloadContent</key><array><dict><key>EnableFirewall</key><true/><key>PayloadIdentifier</key><string>com.example.http.shared.payload</string><key>PayloadType</key><string>com.apple.security.firewall</string><key>PayloadUUID</key><string>` + uuid.NewString() + `</string><key>PayloadVersion</key><integer>1</integer></dict></array><key>PayloadDisplayName</key><string>Shared Firewall</string><key>PayloadIdentifier</key><string>com.example.http.shared</string><key>PayloadScope</key><string>System</string><key>PayloadType</key><string>Configuration</string><key>PayloadUUID</key><string>` + uuid.NewString() + `</string><key>PayloadVersion</key><integer>1</integer></dict></plist>`)
	imported, err := profileSvc.Import(ctx, owner.session, formRaw, "http-ac4-import-000001")
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range []uuid.UUID{groupA, groupB} {
		aid := uuid.New()
		digest := sha256.Sum256([]byte(uuid.NewString()))
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_layer_assignments(id,authoring_kind,selector_kind,group_id,display_name,current_revision,created_by_user_id,created_at) VALUES($1,'profile','group',$2,'Shared',1,$3,clock_timestamp())`, aid, g, owner.session.UserID); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_layer_assignment_revisions(assignment_id,revision,state,profile_id,actor_user_id,actor_session_id,idempotency_digest,request_fingerprint,created_at) VALUES($1,1,'claim',$2,$3,$4,$5,$5,clock_timestamp())`, aid, imported.ProfileID, owner.session.UserID, owner.session.ID, digest[:]); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}

	// AC4 HTTP: in-place edit on shared item by opA -> 403.
	inPlaceBody := `{"expectedRevision":1,"settings":{"displayName":"Denied","payloadType":"com.apple.security.firewall","payload":{"EnableFirewall":true}},"reinstall":false,"groupIds":["` + groupA.String() + `"],"copy":false}`
	if rec := sendProfileScopeHTTP(router, opA, http.MethodPost, "/api/v1/mdm/profiles/library/"+imported.ProfileID+"/form-revisions", inPlaceBody); rec.Code != http.StatusForbidden {
		t.Fatalf("shared in-place HTTP edit = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// AC5 HTTP: Save as a new item for my groups (copy=true) -> 201 with distinct identifier + assignment.
	copyBody := `{"expectedRevision":1,"settings":{"displayName":"My Group Copy","payloadType":"com.apple.security.firewall","payload":{"EnableFirewall":true}},"reinstall":false,"groupIds":["` + groupA.String() + `"],"copy":true}`
	copyRec := sendProfileScopeHTTP(router, opA, http.MethodPost, "/api/v1/mdm/profiles/library/"+imported.ProfileID+"/form-revisions", copyBody)
	if copyRec.Code != http.StatusCreated {
		t.Fatalf("copy HTTP = %d, want 201: %s", copyRec.Code, copyRec.Body.String())
	}
	var copyResult profiles.FormRevisionResult
	if err := json.Unmarshal(copyRec.Body.Bytes(), &copyResult); err != nil || copyResult.ProfileIdentifier == "com.example.http.shared" || len(copyResult.AssignmentIDs) != 1 {
		t.Fatalf("unexpected copy result: %+v err=%v", copyResult, err)
	}

	// Later in-place correction on the local copy -> 201 Created rev 2.
	correctBody := `{"expectedRevision":1,"settings":{"displayName":"My Group Copy v2","payloadType":"com.apple.security.firewall","payload":{"EnableFirewall":true,"EnableStealthMode":true}},"reinstall":false,"groupIds":["` + groupA.String() + `"],"copy":false}`
	correctRec := sendProfileScopeHTTP(router, opA, http.MethodPost, "/api/v1/mdm/profiles/library/"+copyResult.ProfileID+"/form-revisions", correctBody)
	if correctRec.Code != http.StatusCreated {
		t.Fatalf("correct HTTP = %d, want 201: %s", correctRec.Code, correctRec.Body.String())
	}

	t.Run("pin waits for identifier before assignment", func(t *testing.T) {
		// A form save takes the identifier first. While a re-pin waits for
		// that lock the form must still be able to lock the assignment.
		blocker, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = blocker.Rollback(ctx) }()
		if err := profiles.LockLibraryIdentifier(ctx, blocker, copyResult.ProfileIdentifier); err != nil {
			t.Fatal(err)
		}
		done := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			done <- sendProfileScopeHTTP(router, fleetOp, http.MethodPost, "/api/v1/mdm/layer-assignments/"+copyResult.AssignmentIDs[0]+"/revisions", `{"state":"claim","expectedRevision":2,"claim":{"libraryProfileId":"`+copyResult.ProfileID+`"}}`)
		}()
		tick := time.NewTicker(10 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case res := <-done:
				t.Fatalf("pin completed before the identifier was unlocked: %d %s", res.Code, res.Body)
			case <-tick.C:
			}
			var waiting bool
			if err := h.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND $1::int=ANY(pg_blocking_pids(pid)))`, int64(blocker.Conn().PgConn().PID())).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
			if waiting {
				break
			}
		}
		var revision int64
		if err := blocker.QueryRow(ctx, `SELECT current_revision FROM mdm_layer_assignments WHERE id=$1 FOR UPDATE NOWAIT`, copyResult.AssignmentIDs[0]).Scan(&revision); err != nil || revision != 2 {
			t.Errorf("assignment unavailable while re-pin waits for identifier: revision=%d err=%v", revision, err)
		}
		if err := blocker.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case res := <-done:
			var receipt layercompose.AssignmentRevision
			if res.Code != http.StatusAccepted || json.Unmarshal(res.Body.Bytes(), &receipt) != nil || receipt.Revision != 3 || receipt.AssignmentID.String() != copyResult.AssignmentIDs[0] {
				t.Fatalf("re-pin after lock release: %d %s", res.Code, res.Body)
			}
		}
	})

	// AC1 + AC2 HTTP restore proof: custom software manager (holding software.manage
	// + operations.create + every ordinary prerequisite) is refused 403 on custom
	// profile restore without creating any revision, while Owner and Admin succeed;
	// scoped Operator succeeds on form-shaped restore on covered enrA.
	admin := seedProfileScopeActor(ctx, t, h, "admin", nil)
	mgrRole := seedProfileScopeCustomRole(ctx, t, pool, owner.session.UserID, "Custom Software Manager",
		authz.FleetRead, authz.OperationsRead, authz.OperationsCreate, authz.SoftwareManage, authz.DeviceGroupsRead)
	customMgr := seedProfileScopeActor(ctx, t, h, "custom", &mgrRole)

	backupJSON := func(key, name string, raw []byte) string {
		b, err := json.Marshal(map[string]any{
			"apiVersion":   fleetconfig.APIVersion,
			"kind":         "MDMProfile",
			"key":          key,
			"desiredState": "present",
			"spec": map[string]any{
				"name":         name,
				"mobileconfig": base64.StdEncoding.EncodeToString(raw),
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	customProfile := func(id string) []byte {
		raw := []byte(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>PayloadContent</key><array><dict><key>CustomFlag</key><true/><key>PayloadIdentifier</key><string>` + id + `.payload</string><key>PayloadType</key><string>com.example.custom.unlisted</string><key>PayloadUUID</key><string>` + uuid.NewString() + `</string><key>PayloadVersion</key><integer>1</integer></dict></array><key>PayloadDisplayName</key><string>Custom Restore</string><key>PayloadIdentifier</key><string>` + id + `</string><key>PayloadScope</key><string>System</string><key>PayloadType</key><string>Configuration</string><key>PayloadUUID</key><string>` + uuid.NewString() + `</string><key>PayloadVersion</key><integer>1</integer></dict></plist>`)
		return raw
	}
	customRestoreRaw := func(key, id string) string {
		return backupJSON(key, "Custom Restore", customProfile(id))
	}
	for _, allowed := range []profileScopeActor{owner, admin} {
		identifier := "com.example.protected." + uuid.NewString()
		assertRevisions := func(want int) {
			t.Helper()
			var got int
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_profile_library_revisions WHERE profile_identifier=$1`, identifier).Scan(&got); err != nil || got != want {
				t.Fatalf("protected revisions = %d, want %d: %v", got, want, err)
			}
		}
		path := "/api/v1/mdm/profiles"
		body := `{"profile":"` + base64.StdEncoding.EncodeToString(customProfile(identifier)) + `"}`
		if rec := sendProfileScopeHTTP(router, customMgr, http.MethodPost, path, body); rec.Code != http.StatusForbidden {
			t.Fatalf("custom manager import = %d, want 403", rec.Code)
		}
		assertRevisions(0)
		rec := sendProfileScopeHTTP(router, allowed, http.MethodPost, path, body)
		var receipt profiles.LibraryImport
		if rec.Code != http.StatusCreated || json.Unmarshal(rec.Body.Bytes(), &receipt) != nil || receipt.ProfileID == "" {
			t.Fatalf("administrative import = %d: %s", rec.Code, rec.Body.String())
		}
		assertRevisions(1)
		path += "/library/" + receipt.ProfileID + "/revisions"
		body = `{"profile":"` + base64.StdEncoding.EncodeToString(customProfile(identifier)) + `","expectedRevision":1,"reinstall":false}`
		if rec := sendProfileScopeHTTP(router, customMgr, http.MethodPost, path, body); rec.Code != http.StatusForbidden {
			t.Fatalf("custom manager replacement = %d, want 403", rec.Code)
		}
		assertRevisions(1)
		if rec := sendProfileScopeHTTP(router, allowed, http.MethodPost, path, body); rec.Code != http.StatusCreated {
			t.Fatalf("administrative replacement = %d: %s", rec.Code, rec.Body.String())
		}
		assertRevisions(2)
	}
	if rec := sendProfileScopeHTTP(router, customMgr, http.MethodPost, "/api/v1/mdm/profiles/restore/"+enrA.String(), customRestoreRaw("restore-mgr", "com.example.restore.custom.mgr")); rec.Code != http.StatusForbidden {
		t.Fatalf("custom software manager custom restore=%d, want 403: %s", rec.Code, rec.Body.String())
	}
	var leaked int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_profiles WHERE profile_identifier='com.example.restore.custom.mgr'`).Scan(&leaked); err != nil || leaked != 0 {
		t.Fatalf("refused custom restore created %d profile rows (err=%v)", leaked, err)
	}
	if rec := sendProfileScopeHTTP(router, admin, http.MethodPost, "/api/v1/mdm/profiles/restore/"+enrA.String(), customRestoreRaw("restore-admin", "com.example.restore.custom.admin")); rec.Code != http.StatusAccepted {
		t.Fatalf("admin custom restore=%d, want 202: %s", rec.Code, rec.Body.String())
	}
	if rec := sendProfileScopeHTTP(router, owner, http.MethodPost, "/api/v1/mdm/profiles/restore/"+enrA.String(), customRestoreRaw("restore-owner", "com.example.restore.custom.owner")); rec.Code != http.StatusAccepted {
		t.Fatalf("owner custom restore=%d, want 202: %s", rec.Code, rec.Body.String())
	}
	formRestoreRaw := []byte(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>PayloadContent</key><array><dict><key>EnableFirewall</key><true/><key>PayloadIdentifier</key><string>com.example.restore.form.op.payload</string><key>PayloadType</key><string>com.apple.security.firewall</string><key>PayloadUUID</key><string>` + uuid.NewString() + `</string><key>PayloadVersion</key><integer>1</integer></dict></array><key>PayloadDisplayName</key><string>Form Restore</string><key>PayloadIdentifier</key><string>com.example.restore.form.op</string><key>PayloadScope</key><string>System</string><key>PayloadType</key><string>Configuration</string><key>PayloadUUID</key><string>` + uuid.NewString() + `</string><key>PayloadVersion</key><integer>1</integer></dict></plist>`)
	formBackup := backupJSON("restore-form-op", "Form Restore", formRestoreRaw)
	if rec := sendProfileScopeHTTP(router, opA, http.MethodPost, "/api/v1/mdm/profiles/restore/"+enrA.String(), formBackup); rec.Code != http.StatusAccepted {
		t.Fatalf("scoped operator form restore=%d, want 202: %s", rec.Code, rec.Body.String())
	}
	if rec := sendProfileScopeHTTP(router, opA, http.MethodPost, "/api/v1/mdm/profiles/restore/"+enrB.String(), formBackup); rec.Code != http.StatusNotFound && rec.Code != http.StatusForbidden {
		t.Fatalf("scoped operator out-of-scope form restore=%d, want 404/403", rec.Code)
	}
}
