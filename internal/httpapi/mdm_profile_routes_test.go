package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
	"github.com/micromdm/plist"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

func TestSystemExtensionsEditorHTTPRealAuthorityAndPersistence(t *testing.T) {
	t.Parallel()
	for _, role := range []string{"operator", "auditor"} {
		t.Run(role, func(t *testing.T) {
			router, token, csrf, h := productionSystemExtensionsEditorRouter(t, role)
			const enrolment = "33333333-3333-4333-8333-333333333333"
			body := `{"enrolmentId":"33333333-3333-4333-8333-333333333333","displayName":"System extensions","profileIdentifier":"app.example.http-sysext","payload":{"AllowedSystemExtensions":{"TEAMFIXTURE":["app.example.extension"]},"AllowUserOverrides":false}}`
			send := func(method, path, body, key string, alter func(*http.Request)) *httptest.ResponseRecorder {
				req := ownerLogRequestWithCredentials(method, path, bytes.NewBufferString(body), token, csrf)
				req.Header.Set("Sec-Fetch-Site", "same-origin")
				req.Header.Set("Sec-Fetch-Mode", "cors")
				if method == http.MethodPost {
					req.Header.Set("Content-Type", "application/json")
					req.Header.Set("Origin", ownerEnrollmentTestOrigin)
					req.Header.Set("Idempotency-Key", key)
				}
				if alter != nil {
					alter(req)
				}
				response := httptest.NewRecorder()
				router.ServeHTTP(response, req)
				return response
			}
			schemaResponse := send(http.MethodGet, "/api/v1/mdm/profile-editors/sysext/schema?enrolmentId="+enrolment, "", "", nil)
			if schemaResponse.Code != http.StatusOK {
				t.Fatalf("real schema route=%d %s", schemaResponse.Code, schemaResponse.Body.String())
			}
			var descriptor profiles.SystemExtensionsEditorSchemaResponse
			if err := json.Unmarshal(schemaResponse.Body.Bytes(), &descriptor); err != nil || descriptor.PayloadType != "com.apple.system-extension-policy" || len(descriptor.Fields) == 0 {
				t.Fatalf("descriptor=%#v err=%v", descriptor, err)
			}
			response := send(http.MethodPost, "/api/v1/mdm/profile-editors/sysext", body, "http-sysext-create-key", nil)
			want := http.StatusAccepted
			if role == "auditor" {
				want = http.StatusForbidden
			}
			if response.Code != want {
				t.Fatalf("real save=%d %s", response.Code, response.Body.String())
			}
			if role == "auditor" {
				var rows int
				if err := h.ApplicationPool().QueryRow(context.Background(), `SELECT (SELECT count(*) FROM mdm_profile_documents)+(SELECT count(*) FROM mdm_profiles)+(SELECT count(*) FROM mdm_profile_intent_receipts)+(SELECT count(*) FROM mdm_commands)+(SELECT count(*) FROM audit_events)`).Scan(&rows); err != nil || rows != 0 {
					t.Fatalf("forbidden mutation rows=%d err=%v", rows, err)
				}
				return
			}
			var saved profiles.SystemExtensionsEditorSaveResponse
			if err := json.Unmarshal(response.Body.Bytes(), &saved); err != nil || saved.Assignment.Source != "editor_sysext" || saved.Assignment.DocumentID != saved.Document.ID {
				t.Fatalf("save response=%#v err=%v", saved, err)
			}
			read := send(http.MethodGet, "/api/v1/mdm/profile-editors/sysext/"+saved.Document.ID, "", "", nil)
			if read.Code != http.StatusOK || !strings.Contains(read.Body.String(), saved.Document.RevisionID) {
				t.Fatalf("document read=%d %s", read.Code, read.Body.String())
			}
			draftPath := "/api/v1/mdm/builder/profile-drafts/" + saved.Document.ProfileID
			draft := send(http.MethodGet, draftPath, "", "", nil)
			var draftFields map[string]json.RawMessage
			if draft.Code != http.StatusOK || json.Unmarshal(draft.Body.Bytes(), &draftFields) != nil || len(draftFields) != 3 ||
				string(draftFields["kind"]) != `"sysext"` || string(draftFields["name"]) != `"System extensions"` ||
				!strings.Contains(string(draftFields["payload"]), `"app.example.extension"`) || strings.Contains(draft.Body.String(), enrolment) || strings.Contains(draft.Body.String(), saved.Document.ID) {
				t.Fatalf("copy must contain settings only: %d %s", draft.Code, draft.Body.String())
			}
			if read.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("editor responses must be no-store")
			}
			if replay := send(http.MethodPost, "/api/v1/mdm/profile-editors/sysext", body, "http-sysext-create-key", nil); replay.Code != http.StatusAccepted || replay.Body.String() != response.Body.String() {
				t.Fatalf("replay=%d %s", replay.Code, replay.Body.String())
			}
			for _, candidate := range []struct {
				name                    string
				method, path, body, key string
				alter                   func(*http.Request)
				want                    int
			}{
				{"wrongbool", http.MethodPost, "/api/v1/mdm/profile-editors/sysext", strings.Replace(body, `"AllowUserOverrides":false`, `"AllowUserOverrides":"false"`, 1), "http-sysext-wrongbool-key", nil, 400},
				{"unknown root", http.MethodPost, "/api/v1/mdm/profile-editors/sysext", strings.Replace(body, `"payload":`, `"unexpected":true,"payload":`, 1), "http-sysext-unknown-key", nil, 400},
				{"duplicate nested", http.MethodPost, "/api/v1/mdm/profile-editors/sysext", strings.Replace(body, `"AllowUserOverrides":false`, `"AllowUserOverrides":true,"AllowUserOverrides":false`, 1), "http-sysext-duplicate-key", nil, 400},
				{"no csrf save", http.MethodPost, "/api/v1/mdm/profile-editors/sysext", body, "http-sysext-no-csrf", func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, 401},
				{"wrong origin", http.MethodPost, "/api/v1/mdm/profile-editors/sysext", body, "http-sysext-wrong-origin", func(r *http.Request) { r.Header.Set("Origin", "https://other.example") }, 400},
				{"short receipt", http.MethodPost, "/api/v1/mdm/profile-editors/sysext", body, "short", nil, 400},
				{"no csrf get", http.MethodGet, "/api/v1/mdm/profile-editors/sysext/" + saved.Document.ID, "", "", func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, 401},
				{"content type get", http.MethodGet, "/api/v1/mdm/profile-editors/sysext/" + saved.Document.ID, "", "", func(r *http.Request) { r.Header.Set("Content-Type", "application/json") }, 400},
				{"extra schema query", http.MethodGet, "/api/v1/mdm/profile-editors/sysext/schema?enrolmentId=" + enrolment + "&extra=true", "", "", nil, 400},
			} {
				t.Run(candidate.name, func(t *testing.T) {
					rejected := send(candidate.method, candidate.path, candidate.body, candidate.key, candidate.alter)
					if rejected.Code != candidate.want {
						t.Fatalf("refusal=%d %s", rejected.Code, rejected.Body.String())
					}
				})
			}
			var source, kind string
			var docs, commands, receipts int
			if err := h.ApplicationPool().QueryRow(context.Background(), `SELECT profile.source,document.editor_kind,(SELECT count(*) FROM mdm_profile_documents),(SELECT count(*) FROM mdm_commands),(SELECT count(*) FROM mdm_profile_intent_receipts) FROM mdm_profile_documents document JOIN mdm_profile_document_revisions revision ON revision.id=document.current_revision_id JOIN mdm_profiles profile ON profile.id=revision.profile_id WHERE document.id=$1`, saved.Document.ID).Scan(&source, &kind, &docs, &commands, &receipts); err != nil || source != "editor_sysext" || kind != "sysext" || docs != 1 || commands != 1 || receipts != 1 {
				t.Fatalf("persisted source=%s kind=%s docs=%d commands=%d receipts=%d err=%v", source, kind, docs, commands, receipts, err)
			}
			t.Run("profile draft bearer authority", func(t *testing.T) {
				checkProfileDraftBearerAuthority(t, h, draftPath, draft.Body.Bytes())
			})
		})
	}
}

func checkProfileDraftBearerAuthority(t *testing.T, h *testdb.Harness, path string, browserDraft []byte) {
	t.Helper()
	ctx := context.Background()
	pool := h.ApplicationPool()
	owner := seedAPITokenBrowserSession(ctx, t, h, authz.Owner)
	tokens, err := apitoken.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	tokens.EnableReadScopes()
	router, err := NewRouter(RouterConfig{
		ReleaseVersion: "profile-draft-bearer-test",
		Ready:          mdmProfileOpenAPIReadiness{},
		APITokens:      &APITokenRoutesConfig{Sessions: auth.NewStore(pool), Service: tokens, ExpectedOrigin: ownerEnrollmentTestOrigin},
		MDMBuilder:     &MDMBuilderRoutesConfig{Pool: pool, ExpectedOrigin: ownerEnrollmentTestOrigin},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range []struct {
		name  string
		scope apitoken.Scope
		want  int
	}{
		{"admitted agent", apitoken.AgentOperations, http.StatusOK},
		{"fleet only", apitoken.FleetRead, http.StatusForbidden},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			minted, err := tokens.Mint(ctx, owner, apitoken.MintInput{Name: candidate.name, Scopes: []apitoken.Scope{candidate.scope}, ExpiresAt: time.Now().Add(time.Hour)})
			if err != nil {
				t.Fatal(err)
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, bearerRequest(http.MethodGet, path, minted.Secret))
			if candidate.scope == apitoken.AgentOperations {
				var admitted bool
				if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM api_token_audit_events
					WHERE operation='use' AND actor_token_id=$1 AND actor_user_id=$2 AND request_operation=$3)`,
					minted.Token.ID, owner.UserID, "GET "+mdmBuilderProfileDuplicatePath).Scan(&admitted); err != nil || !admitted {
					t.Fatalf("profile draft agent use not admitted: %v", err)
				}
			}
			if response.Code != candidate.want {
				t.Fatalf("%s profile draft status=%d, want %d", candidate.name, response.Code, candidate.want)
			}
			if candidate.want == http.StatusOK && (!bytes.Equal(response.Body.Bytes(), browserDraft) || response.Header().Get("Cache-Control") != "no-store") {
				t.Fatal("agent must receive the same uncached, settings-only draft as the browser")
			}
		})
	}
}

func productionSystemExtensionsEditorRouter(t *testing.T, role string) (http.Handler, []byte, []byte, *testdb.Harness) {
	t.Helper()
	h := startLedgerSchemaHarness(t)
	ctx := context.Background()
	user, session := uuid.New(), uuid.New()
	token, csrf := bytes.Repeat([]byte{0x41}, 32), bytes.Repeat([]byte{0x42}, 32)
	if _, err := h.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, user, role); err != nil {
		t.Fatal(err)
	}
	tokenDigest, csrfDigest := profileRemovalHTTPDigest("brewmdm.session-token/v1", token), profileRemovalHTTPDigest("brewmdm.session-csrf/v1", csrf)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, session, user, tokenDigest[:], csrfDigest[:]); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(ctx, t, h.ApplicationPool(), session)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version) VALUES('sysext-http-device','macos','Mac','macOS','15.0')`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally) VALUES('33333333-3333-4333-8333-333333333333','sysext-http-device','sysext-http-device','device','com.apple.mgmt.test','magic','aa',true,1); INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES('33333333-3333-4333-8333-333333333333',8191)`); err != nil {
		t.Fatal(err)
	}
	validator, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	service, err := profiles.NewService(profiles.NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender()), validator)
	if err != nil {
		t.Fatal(err)
	}
	router, err := NewRouter(RouterConfig{ReleaseVersion: "sysext-http-test", Ready: mdmProfileOpenAPIReadiness{}, MDMBuilder: &MDMBuilderRoutesConfig{Pool: h.ApplicationPool(), ExpectedOrigin: ownerEnrollmentTestOrigin}, MDMProfiles: &MDMProfileRoutesConfig{Sessions: auth.NewStore(h.ApplicationPool()), Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin, UploadBytes: 1 << 20}})
	if err != nil {
		t.Fatal(err)
	}
	return router, token, csrf, h
}

func TestSystemExtensionsEditorOpenAPI(t *testing.T) {
	t.Parallel()
	document := map[string]any{"paths": map[string]any{}, "components": map[string]any{"securitySchemes": map[string]any{}, "schemas": map[string]any{}}}
	addMDMProfileEditorOpenAPI(document)
	paths := document["paths"].(map[string]any)
	for _, path := range []string{"/api/v1/mdm/profile-editors/sysext/schema", "/api/v1/mdm/profile-editors/sysext/{documentId}", "/api/v1/mdm/profile-editors/sysext"} {
		value, ok := paths[path].(map[string]any)
		if !ok {
			t.Fatalf("missing named-editor path %s", path)
		}
		for _, entry := range value {
			operation := entry.(map[string]any)
			if operation["security"] == nil || operation["responses"] == nil {
				t.Fatalf("missing browser contract %s", path)
			}
		}
	}
}

func TestMDMProfileUploadRequiresBrowserCSRFBeforeDispatch(t *testing.T) {
	t.Parallel()
	service := &mdmProfileServiceStub{}
	router := mdmProfileTestRouter(t, service)
	request := mdmProfileUploadRequest([]byte("profile"))
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || service.uploads != 0 {
		t.Fatalf("no CSRF = %d uploads=%d", response.Code, service.uploads)
	}
	request = mdmProfileUploadRequest([]byte("profile"))
	request.Body = io.NopCloser(strings.NewReader(`{"profile":"%","enrolmentId":"33333333-3333-4333-8333-333333333333"}`))
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated base64 parsing = %d", response.Code)
	}
	request = mdmProfileUploadRequest([]byte("profile"))
	addOnboardingBrowserCredentials(request)
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusAccepted || service.uploads != 1 {
		t.Fatalf("valid request = %d uploads=%d", response.Code, service.uploads)
	}
}

func TestMDMProfileUploadLinksToLayerOutcome(t *testing.T) {
	t.Parallel()
	const monitor = "/api/v1/mdm/profiles/enrolments/33333333-3333-4333-8333-333333333333"
	service := &mdmProfileServiceStub{layerUpload: &profiles.Delivery{
		LayerAssignmentID: "44444444-4444-4444-8444-444444444444", LayerRevision: 1, State: "evaluation_pending",
	}}
	router := mdmProfileTestRouter(t, service)
	request := mdmProfileUploadRequest([]byte("profile"))
	addOnboardingBrowserCredentials(request)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusAccepted || response.Header().Get("Link") != "<"+monitor+">; rel=\"monitor\"" {
		t.Fatalf("pending upload has no monitor link: status = %d, Link = %q", response.Code, response.Header().Get("Link"))
	}
	request = httptest.NewRequest(http.MethodGet, monitor, nil)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	addOnboardingBrowserCredentials(request)
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("monitor link did not reach the profile list: status = %d", response.Code)
	}
}

func TestMDMProfileUploadUsesProfileIngressLimit(t *testing.T) {
	t.Parallel()
	const uploadBytes = 77363
	profile, err := plist.Marshal(map[string]any{
		"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": "com.example.large-profile",
		"PayloadUUID": uuid.NewString(), "PayloadDisplayName": "Large upload fixture",
		"PayloadContent": []any{map[string]any{
			"PayloadType": "com.apple.TCC.configuration-profile-policy", "PayloadVersion": 1,
			"PayloadIdentifier": "com.example.large-profile.payload", "PayloadUUID": uuid.NewString(),
			"Services": map[string]any{"AddressBook": []any{map[string]any{
				"Identifier": "com.example.app", "IdentifierType": "bundleID",
				"CodeRequirement": "identifier com.example.app", "Authorization": "Allow",
			}}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	profile = append(profile, bytes.Repeat([]byte(" "), uploadBytes-len(profile))...)
	validator, err := profiles.NewValidator(uploadBytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := validator.Validate(profile, mdmschema.Target{OS: "macOS", OSVersion: "15.0", Channel: "device", Enrollment: "device", Scope: "system"}); err != nil {
		t.Fatalf("valid large profile fixture: %v", err)
	}
	service := &mdmProfileServiceStub{}
	sessions := ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
		return profileSessionForRoute(), nil
	})
	router, err := NewRouter(RouterConfig{ReleaseVersion: "profile-ingress-test", Ready: mdmProfileOpenAPIReadiness{}, MDMProfiles: &MDMProfileRoutesConfig{
		Sessions: sessions, Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin, UploadBytes: uploadBytes,
	}})
	if err != nil {
		t.Fatal(err)
	}
	send := func(request *http.Request) *httptest.ResponseRecorder {
		addOnboardingBrowserCredentials(request)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}

	t.Run("accept at decoded limit", func(t *testing.T) {
		response := send(mdmProfileUploadRequest(profile))
		if response.Code != http.StatusAccepted || !bytes.Equal(service.uploadedRaw, profile) {
			t.Fatalf("large upload status=%d, received %d bytes, response=%s", response.Code, len(service.uploadedRaw), response.Body.String())
		}
	})
	t.Run("reject over decoded limit", func(t *testing.T) {
		before := service.uploads
		// An extra byte fits in the same padded base64 length.
		response := send(mdmProfileUploadRequest(append(bytes.Clone(profile), ' ')))
		if response.Code != http.StatusBadRequest || service.uploads != before {
			t.Fatalf("oversized profile status=%d, uploads=%d", response.Code, service.uploads)
		}
	})
	t.Run("bound the outer JSON even without Content-Length", func(t *testing.T) {
		before := service.uploads
		request := mdmProfileUploadRequest(profile)
		body := request.Body
		defer func() { _ = body.Close() }()
		request.Body = io.NopCloser(io.MultiReader(body, strings.NewReader(strings.Repeat(" ", int(browserauth.BrowserAuthOuterIngressBytes)+1))))
		request.ContentLength = -1
		response := send(request)
		if response.Code != http.StatusBadRequest || service.uploads != before {
			t.Fatalf("oversized JSON status=%d, uploads=%d", response.Code, service.uploads)
		}
	})
	t.Run("keep the regular browser body limit on removal", func(t *testing.T) {
		request := mdmProfileRemovalRequest()
		body := request.Body
		defer func() { _ = body.Close() }()
		request.Body = io.NopCloser(io.MultiReader(body, strings.NewReader(strings.Repeat(" ", int(browserauth.BrowserAuthOuterIngressBytes)))))
		request.ContentLength = -1
		if response := send(request); response.Code != http.StatusBadRequest {
			t.Fatalf("oversized removal status=%d", response.Code)
		}
	})
}

func TestMDMProfileUploadExplainsSignedProfileRefusal(t *testing.T) {
	t.Parallel()
	service := &mdmProfileServiceStub{uploadErr: profiles.ErrSignedProfile}
	router := mdmProfileTestRouter(t, service)
	request := mdmProfileUploadRequest([]byte("signed"))
	addOnboardingBrowserCredentials(request)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "unsigned profiles only") || !strings.Contains(response.Body.String(), "MDM delivery does not use the signature") {
		t.Fatalf("signed refusal = %d %s", response.Code, response.Body.String())
	}
	var failure struct {
		Code  string `json:"error"`
		Cause string `json:"cause"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &failure); err != nil || failure.Code != "invalid-request" || !strings.Contains(failure.Cause, "unsigned profiles only") {
		t.Fatalf("signed refusal envelope = %s", response.Body.String())
	}
}

func TestMDMProfileUploadFileVaultRefusalContract(t *testing.T) {
	t.Parallel()
	response := httptest.NewRecorder()
	(mdmProfileRoutes{}).writeFailure(response, &profiles.ErrRefusedPayloadType{PayloadType: "com.apple.security.FDERecoveryKeyEscrow"})
	if response.Code != http.StatusBadRequest || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("status=%d headers=%v", response.Code, response.Header())
	}
	var body map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["error"] != "invalid-request" || body["cause"] != "invalid-profile" || body["parameter"] != "payloadType" || body["payloadType"] != "com.apple.security.FDERecoveryKeyEscrow" {
		t.Fatalf("body=%v", body)
	}
}

func TestMDMProfileUploadOpenAPIListsFileVaultRefusal(t *testing.T) {
	t.Parallel()
	document := map[string]any{"paths": map[string]any{}, "components": map[string]any{"securitySchemes": map[string]any{}, "schemas": map[string]any{}}}
	addMDMProfileUploadOpenAPI(document)
	paths := document["paths"].(map[string]any)
	operation := paths["/api/v1/mdm/profiles"].(map[string]any)["post"].(map[string]any)
	responses := operation["responses"].(map[string]any)
	if responses["400"] == nil {
		t.Fatal("raw upload 400 is missing")
	}
	security, ok := operation["security"].([]map[string]any)
	if !ok || len(security) != 2 || security[0]["BrowserSessionCookie"] == nil || security[0]["BrowserCSRFCookie"] == nil || security[1]["AgentCredentialBearer"] == nil {
		t.Fatalf("browser and agent security=%v", operation["security"])
	}
	parameters := operation["parameters"].([]map[string]any)
	// Browser headers are documented but optional: an agent credential omits them.
	for name, required := range map[string]bool{"Origin": false, "X-CSRF-Token": false, "Idempotency-Key": true} {
		found := false
		for _, parameter := range parameters {
			found = found || parameter["name"] == name && parameter["required"] == required
		}
		if !found {
			t.Fatalf("required header %s missing: %v", name, parameters)
		}
	}
	content := responses["400"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)
	alternatives, ok := content["schema"].(map[string]any)["oneOf"].([]map[string]any)
	if !ok || len(alternatives) != 8 {
		t.Fatalf("400 variants=%v", content["schema"])
	}
	for _, name := range []string{"MDMRawProfileRefusal", "MDMRawCompiledPPPCRefusal"} {
		if !slices.ContainsFunc(alternatives, func(alternative map[string]any) bool {
			return alternative["$ref"] == "#/components/schemas/"+name
		}) {
			t.Fatalf("400 variants missing %s: %v", name, alternatives)
		}
	}
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	fileVaultRefusal := schemas["MDMRawProfileRefusal"].(map[string]any)
	properties := fileVaultRefusal["properties"].(map[string]any)
	if properties["payloadType"] == nil || properties["parameter"] == nil {
		t.Fatalf("refusal schema=%v", fileVaultRefusal)
	}

	compiled := compileProfileUploadBadRequestSchema(t)
	for _, refusal := range []error{
		&profiles.ErrRefusedPayloadType{PayloadType: "com.apple.security.FDERecoveryKeyEscrow"},
		profiles.ErrRawCompiledPPPC,
	} {
		router := mdmProfileTestRouter(t, &mdmProfileServiceStub{uploadErr: refusal})
		request := mdmProfileUploadRequest([]byte("profile"))
		addOnboardingBrowserCredentials(request)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		var body map[string]any
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || response.Code != http.StatusBadRequest {
			t.Fatalf("raw upload refusal: %d %s (%v)", response.Code, response.Body, err)
		}
		if err := compiled.Validate(body); err != nil {
			t.Fatalf("raw upload refusal %s violates its schema: %v", response.Body, err)
		}
	}
}

func TestMDMProfileUploadConflictIsNotDependencyFailure(t *testing.T) {
	t.Parallel()
	router := mdmProfileTestRouter(t, &mdmProfileServiceStub{uploadErr: profiles.ErrConflict})
	request := mdmProfileUploadRequest([]byte("profile"))
	addOnboardingBrowserCredentials(request)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusConflict {
		t.Fatalf("conflict = %d", response.Code)
	}
}

func TestMDMProfileRemovalRequiresBrowserCSRFAndDispatchesClosedRequest(t *testing.T) {
	t.Parallel()
	service := &mdmProfileServiceStub{}
	router := mdmProfileTestRouter(t, service)
	request := mdmProfileRemovalRequest()
	request.Body = io.NopCloser(strings.NewReader(`{`))
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated malformed removal = %d", response.Code)
	}
	request = mdmProfileRemovalRequest()
	addOnboardingBrowserCredentials(request)
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusAccepted || !strings.Contains(response.Body.String(), `"payloadIdentifier":"com.example.enrolment"`) || strings.Contains(response.Body.String(), `"profile"`) {
		t.Fatalf("removal response = %d %s", response.Code, response.Body.String())
	}
	request = mdmProfileRemovalRequest()
	request.Body = io.NopCloser(strings.NewReader(`{"enrolmentId":"33333333-3333-4333-8333-333333333333","payloadIdentifier":"com.example\u0000enrolment"}`))
	addOnboardingBrowserCredentials(request)
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("NUL removal identifier = %d %s", response.Code, response.Body.String())
	}
	request = mdmProfileRemovalRequest()
	request.Body = io.NopCloser(strings.NewReader(`{"enrolmentId":"33333333-3333-4333-8333-333333333333","payloadIdentifier":"com.example.enrolment","profile":"forbidden"}`))
	addOnboardingBrowserCredentials(request)
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("extra removal field = %d %s", response.Code, response.Body.String())
	}
}

type mdmProfileOpenAPIReadiness struct{}

func (mdmProfileOpenAPIReadiness) Ready(context.Context) error { return nil }

func TestMDMProfileRemovalOpenAPIIsMountedWithClosedBrowserContract(t *testing.T) {
	t.Parallel()
	service := &mdmProfileServiceStub{}
	router, err := NewRouter(RouterConfig{
		ReleaseVersion: "test-release",
		Ready:          mdmProfileOpenAPIReadiness{},
		MDMProfiles: &MDMProfileRoutesConfig{
			Sessions: ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
				return profileSessionForRoute(), nil
			}),
			Service:        service,
			ExpectedOrigin: ownerEnrollmentTestOrigin,
			UploadBytes:    4096,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/openapi.json", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("OpenAPI status=%d body=%s", response.Code, response.Body.String())
	}
	var document map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	operation := document["paths"].(map[string]any)["/api/v1/mdm/profiles/removals"].(map[string]any)["post"].(map[string]any)
	if len(operation["security"].([]any)) != 1 || operation["responses"].(map[string]any)["202"] == nil {
		t.Fatalf("removal OpenAPI operation=%#v", operation)
	}
	schema := document["components"].(map[string]any)["schemas"].(map[string]any)["MDMProfileRemovalRequest"].(map[string]any)
	if schema["additionalProperties"] != false || len(schema["required"].([]any)) != 2 {
		t.Fatalf("removal request schema=%#v", schema)
	}
}

func TestMDMProfileRemovalUsesRealBrowserTransportAndAllowsAdmin(t *testing.T) {
	t.Parallel()
	for _, candidate := range []struct {
		name       string
		role       string
		wantStatus int
		wantRows   int
	}{
		{name: "native owner", role: "owner", wantStatus: http.StatusAccepted, wantRows: 1},
		{name: "admin", role: "admin", wantStatus: http.StatusAccepted, wantRows: 1},
		{name: "auditor", role: "auditor", wantStatus: http.StatusForbidden, wantRows: 0},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			router, token, csrf, harness := profileRemovalRouter(t, candidate.role, true)
			request := ownerLogRequestWithCredentials(http.MethodPost, "/api/v1/mdm/profiles/removals", bytes.NewBufferString(`{"enrolmentId":"33333333-3333-4333-8333-333333333333","payloadIdentifier":"com.example.enrolment"}`), token, csrf)
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Origin", ownerEnrollmentTestOrigin)
			request.Header.Set("Sec-Fetch-Site", "same-origin")
			request.Header.Set("Sec-Fetch-Mode", "cors")
			request.Header.Set("Idempotency-Key", "profile-removal-key")
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != candidate.wantStatus {
				t.Fatalf("response=%d body=%s", response.Code, response.Body.String())
			}
			var commands, audits, outbox int
			if err := harness.ApplicationPool().QueryRow(context.Background(), `SELECT
			(SELECT count(*) FROM mdm_commands WHERE request_type='RemoveProfile'),
			(SELECT count(*) FROM audit_events WHERE event_type='mdm.profile-removal.requested'),
			(SELECT count(*) FROM outbox_events)`).Scan(&commands, &audits, &outbox); err != nil {
				t.Fatal(err)
			}
			if commands != candidate.wantRows || audits != candidate.wantRows || outbox != candidate.wantRows {
				t.Fatalf("transport effects commands=%d audits=%d outbox=%d, want %d", commands, audits, outbox, candidate.wantRows)
			}
			if candidate.wantRows == 1 {
				ctx := t.Context()
				if _, err := harness.MigrationPool().Exec(ctx, `UPDATE users SET state='disabled',disabled_at=now() WHERE id IN (SELECT user_id FROM sessions)`); err != nil {
					t.Fatal(err)
				}
				queue := mdmcommand.NewPostgresQueue(harness.ApplicationPool())
				result, err := queue.ReportAndNext(ctx, uuid.MustParse("33333333-3333-4333-8333-333333333333"), mdmcommand.Result{Status: "Idle"})
				if err != nil || result.Command != nil {
					t.Fatalf("unassigned removal after Owner left: sent=%t, %v", result.Command != nil, err)
				}
				var closed int
				if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id JOIN sessions s ON s.user_id=c.requested_by_user_id WHERE q.closed_reason='requester-ended' AND c.request_type='RemoveProfile'`).Scan(&closed); err != nil || closed != 1 {
					t.Fatalf("closed Owner removals %d: %v", closed, err)
				}
			}

		})
	}
}

func TestReservedLayerDirectHTTPConflictWithoutMutation(t *testing.T) {
	t.Parallel()
	router, token, csrf, h := productionMDMProfileRemovalRouter(t, "owner")
	ctx := context.Background()
	const enrolment = "33333333-3333-4333-8333-333333333333"
	raw, err := plist.Marshal(map[string]any{"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": "com.brewmdm.layer.raw", "PayloadUUID": uuid.NewString(), "PayloadDisplayName": "Reserved", "PayloadContent": []any{map[string]any{"PayloadType": "com.apple.loginwindow", "PayloadVersion": 1, "PayloadIdentifier": "com.example.loginwindow", "PayloadUUID": uuid.NewString(), "SHOWFULLNAME": true}}})
	if err != nil {
		t.Fatal(err)
	}
	send := func(path string, body []byte, key string, auth bool) int {
		request := ownerLogRequestWithCredentials(http.MethodPost, path, bytes.NewBuffer(body), token, csrf)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", ownerEnrollmentTestOrigin)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		request.Header.Set("Idempotency-Key", key)
		if !auth {
			request.Header.Del("X-CSRF-Token")
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response.Code
	}
	upload := func(raw []byte) []byte {
		body, _ := json.Marshal(map[string]string{"profile": base64.StdEncoding.EncodeToString(raw), "enrolmentId": enrolment})
		return body
	}
	removal := func(id string) []byte {
		body, _ := json.Marshal(map[string]string{"enrolmentId": enrolment, "payloadIdentifier": id})
		return body
	}
	if got := send("/api/v1/mdm/profiles", upload(raw), "layer-http-no-csrf", false); got != http.StatusUnauthorized {
		t.Fatalf("CSRF status=%d", got)
	}
	if got := send("/api/v1/mdm/profiles", upload(raw), "layer-http-reserved-upload", true); got != http.StatusConflict {
		t.Fatalf("reserved upload status=%d", got)
	}
	if got := send("/api/v1/mdm/profiles", upload([]byte("not a profile")), "layer-http-invalid-upload", true); got != http.StatusBadRequest {
		t.Fatalf("nonreserved invalid upload status=%d", got)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state) VALUES ($1,$2,'com.brewmdm.layer.owned',false,'imperative','imperative_below_product_floor',$3,1,'absent')`, uuid.New(), enrolment, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	if got := send("/api/v1/mdm/profiles/removals", removal("com.brewmdm.layer.owned"), "layer-http-reserved-assigned", true); got != http.StatusConflict {
		t.Fatalf("reserved assigned removal status=%d", got)
	}
	if got := send("/api/v1/mdm/profiles/removals", removal("com.brewmdm.layer.unassigned"), "layer-http-reserved-unassigned", true); got != http.StatusConflict {
		t.Fatalf("reserved unassigned removal status=%d", got)
	}
	var rows [5]int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_enrolment_queue),(SELECT count(*) FROM audit_events),(SELECT count(*) FROM mdm_profile_intent_receipts),(SELECT count(*) FROM mdm_profiles),(SELECT count(*) FROM mdm_profile_assignments)`).Scan(&rows[0], &rows[1], &rows[2], &rows[3], &rows[4]); err != nil {
		t.Fatal(err)
	}
	if rows != [5]int{0, 0, 0, 0, 1} {
		t.Fatalf("reserved HTTP mutated queue/audit/receipt/profile/assignment: %v", rows)
	}
	forbiddenRouter, forbiddenToken, forbiddenCSRF, _ := productionMDMProfileRemovalRouter(t, "auditor")
	request := ownerLogRequestWithCredentials(http.MethodPost, "/api/v1/mdm/profiles/removals", bytes.NewBuffer(removal("com.example.not-reserved")), forbiddenToken, forbiddenCSRF)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", ownerEnrollmentTestOrigin)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	request.Header.Set("Idempotency-Key", "layer-http-forbidden-control")
	response := httptest.NewRecorder()
	forbiddenRouter.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("ordinary forbidden removal=%d %s", response.Code, response.Body.String())
	}
}

func productionMDMProfileRemovalRouter(t *testing.T, role string) (http.Handler, []byte, []byte, *testdb.Harness) {
	t.Helper()
	return profileRemovalRouter(t, role, false)
}

func profileRemovalRouter(t *testing.T, role string, layered bool) (http.Handler, []byte, []byte, *testdb.Harness) {
	t.Helper()
	harness := startMDMProfileRemovalHarness(t)
	ctx := context.Background()
	userID, sessionID := uuid.NewString(), uuid.NewString()
	token, csrf := bytes.Repeat([]byte{0x31}, 32), bytes.Repeat([]byte{0x32}, 32)
	tokenDigest := profileRemovalHTTPDigest("brewmdm.session-token/v1", token)
	csrfDigest := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", csrf)
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, userID, role); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO sessions (id, user_id, scope, token_digest, csrf_digest, fresh_at, last_seen_at, idle_expires_at, absolute_expires_at) VALUES ($1, $2, 'general', $3, $4, clock_timestamp(), clock_timestamp(), clock_timestamp()+interval '1 hour', clock_timestamp()+interval '1 hour')`, sessionID, userID, tokenDigest[:], csrfDigest[:]); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(ctx, t, harness.ApplicationPool(), sessionID)
	const enrolmentID = "33333333-3333-4333-8333-333333333333"
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices (device_channel_id, operating_system, os_version, platform, model_family) VALUES ('profile-removal-device', 'macOS', '26.0', 'macos', 'Mac')`); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments (id, normalised_id, device_channel_id, enrolment_type, topic, push_magic, token_hex, enabled, token_update_tally) VALUES ($1, 'profile-removal-device', 'profile-removal-device', 'device', 'com.apple.mgmt.test', 'magic', 'aa', true, 1)`, enrolmentID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights (enrolment_id, rights_mask) VALUES ($1, 8191)`, enrolmentID); err != nil {
		t.Fatal(err)
	}
	validator, err := profiles.NewValidator(4096)
	if err != nil {
		t.Fatal(err)
	}
	service, err := profiles.NewService(profiles.NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender()), validator)
	if err != nil {
		t.Fatal(err)
	}
	if layered {
		service.SetLayerAdapter(layercompose.NewAuthoring(harness.ApplicationPool(), validator, nil))
	}
	router := chi.NewRouter()
	if err := MountMDMProfileRoutes(router, MDMProfileRoutesConfig{Sessions: auth.NewStore(harness.ApplicationPool()), Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin, UploadBytes: 4096}); err != nil {
		t.Fatal(err)
	}
	return router, token, csrf, harness
}

var (
	mdmProfileRemovalSchemaOnce   sync.Once
	mdmProfileRemovalSchemaSource appschema.Source
	mdmProfileRemovalSchemaErr    error
)

// startMDMProfileRemovalHarness returns a harness holding the current schema,
// built with Build, on its own clone of the binary's template.
func startMDMProfileRemovalHarness(t *testing.T) *testdb.Harness {
	t.Helper()
	mdmProfileRemovalSchemaOnce.Do(func() {
		files := fstest.MapFS{}
		// Real routing now reads authentication-bound report provenance even when
		// capabilities are unavailable. Use the actual current schema, not a bounded
		// pre-generation fixture with synthetic columns standing in for migrations.
		root := os.DirFS("../../db/schema")
		names, err := fs.Glob(root, "*.sql")
		if err != nil {
			mdmProfileRemovalSchemaErr = err
			return
		}
		for _, name := range names {
			content, err := fs.ReadFile(root, name)
			if err != nil {
				mdmProfileRemovalSchemaErr = err
				return
			}
			files[name] = &fstest.MapFile{Data: content}
		}
		mdmProfileRemovalSchemaSource, mdmProfileRemovalSchemaErr = appschema.Build(files)
	})
	if mdmProfileRemovalSchemaErr != nil {
		t.Fatal(mdmProfileRemovalSchemaErr)
	}
	return testdb.StartWithSchema(t, mdmProfileRemovalSchemaSource)
}

func profileRemovalHTTPDigest(domain string, value []byte) [sha256.Size]byte {
	return sha256.Sum256(append(append([]byte(domain), 0), value...))
}

func mdmProfileTestRouter(t *testing.T, service *mdmProfileServiceStub) http.Handler {
	t.Helper()
	router := chi.NewRouter()
	sessions := ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
		return profileSessionForRoute(), nil
	})
	if err := MountMDMProfileRoutes(router, MDMProfileRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin, UploadBytes: 4096}); err != nil {
		t.Fatal(err)
	}
	return router
}

func profileSessionForRoute() auth.Session {
	return auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}
}

func mdmProfileUploadRequest(raw []byte) *http.Request {
	body := `{"profile":"` + base64.StdEncoding.EncodeToString(raw) + `","enrolmentId":"33333333-3333-4333-8333-333333333333"}`
	request := httptest.NewRequest(http.MethodPost, "/api/v1/mdm/profiles", bytes.NewBufferString(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", ownerEnrollmentTestOrigin)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	request.Header.Set("Idempotency-Key", "0123456789abcdef")
	return request
}

func mdmProfileRemovalRequest() *http.Request {
	request := httptest.NewRequest(http.MethodPost, "/api/v1/mdm/profiles/removals", strings.NewReader(`{"enrolmentId":"33333333-3333-4333-8333-333333333333","payloadIdentifier":"com.example.enrolment"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", ownerEnrollmentTestOrigin)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	request.Header.Set("Idempotency-Key", "0123456789abcdef")
	return request
}

type mdmProfileServiceStub struct {
	offeredName string
	uploads     int
	uploadErr   error
	uploadedRaw []byte
	layerUpload *profiles.Delivery
}

func (stub *mdmProfileServiceStub) Upload(_ context.Context, _ auth.Session, _ string, raw []byte, _ string) (profiles.Delivery, error) {
	stub.uploads++
	stub.uploadedRaw = raw
	if stub.uploadErr != nil {
		return profiles.Delivery{}, stub.uploadErr
	}
	if stub.layerUpload != nil {
		return *stub.layerUpload, nil
	}
	return profiles.Delivery{ID: "44444444-4444-4444-8444-444444444444", ProfileID: "55555555-5555-4555-8555-555555555555", ProfileIdentifier: "com.example.profile", ProfileUUID: "66666666-6666-4666-8666-666666666666", CommandUUID: "77777777-7777-4777-8777-777777777777", Source: "raw_upload"}, nil
}
func (stub *mdmProfileServiceStub) Remove(_ context.Context, _ auth.Session, enrolmentID, payloadIdentifier, _ string) (profiles.Removal, error) {
	if stub.uploadErr != nil {
		return profiles.Removal{}, stub.uploadErr
	}
	return profiles.Removal{EnrolmentID: enrolmentID, PayloadIdentifier: payloadIdentifier, CommandUUID: "77777777-7777-4777-8777-777777777777", State: "queued"}, nil
}
func (stub *mdmProfileServiceStub) ListForEnrolment(context.Context, auth.Session, string) ([]profiles.Delivery, error) {
	return nil, nil
}

func TestMDMProfileSupervisedKeyRefusalNamesTheKey(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		err              *profiles.ErrSupervisedKey
		cause, parameter string
	}{
		"key":            {&profiles.ErrSupervisedKey{Payload: "com.apple.applicationaccess", Key: "allowAppInstallation", Err: mdmschema.ErrSupervisionRequired}, "requires-supervision", "allowAppInstallation"},
		"payload":        {&profiles.ErrSupervisedKey{Payload: "com.apple.app.lock", Err: mdmschema.ErrSupervisionRequired}, "requires-supervision", "com.apple.app.lock"},
		"unknown status": {&profiles.ErrSupervisedKey{Payload: "com.apple.applicationaccess", Key: "allowAirDrop", Err: mdmschema.ErrKnownSupervisionRequired}, "requires-known-supervision", "allowAirDrop"},
	} {
		t.Run(name, func(t *testing.T) {
			response := httptest.NewRecorder()
			(mdmProfileRoutes{}).writeFailure(response, tc.err)
			var body map[string]any
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if response.Code != http.StatusBadRequest || body["error"] != "invalid-request" || body["cause"] != tc.cause || body["parameter"] != tc.parameter || body["payloadType"] != tc.err.Payload {
				t.Fatalf("status=%d body=%v", response.Code, body)
			}
		})
	}
}

// compileProfileUploadBadRequestSchema compiles the published 400 contract of
// the raw profile upload so actual route bodies can be validated against it.
func compileProfileUploadBadRequestSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	document := map[string]any{"paths": map[string]any{}, "components": map[string]any{"securitySchemes": map[string]any{}, "schemas": map[string]any{}}}
	addMDMProfileUploadOpenAPI(document)
	root := document["paths"].(map[string]any)["/api/v1/mdm/profiles"].(map[string]any)["post"].(map[string]any)["responses"].(map[string]any)["400"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"]
	encoded, err := json.Marshal(map[string]any{"components": document["components"], "allOf": []any{root}})
	if err != nil {
		t.Fatal(err)
	}
	var decoded any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat()
	if err := compiler.AddResource("https://example.test/profile-upload-refusal", decoded); err != nil {
		t.Fatal(err)
	}
	compiled, err := compiler.Compile("https://example.test/profile-upload-refusal")
	if err != nil {
		t.Fatal(err)
	}
	return compiled
}

// The actual 400 a supervised-only refusal produces through the upload route
// must satisfy the published contract, and the contract must stay closed.
func TestMDMProfileUploadSupervisionRefusalMatchesPublishedContract(t *testing.T) {
	t.Parallel()
	compiled := compileProfileUploadBadRequestSchema(t)
	for name, refusal := range map[string]*profiles.ErrSupervisedKey{
		"unsupervised key":  {Payload: "com.apple.applicationaccess", Key: "allowAppInstallation", Err: mdmschema.ErrSupervisionRequired},
		"unsupervised type": {Payload: "com.apple.app.lock", Err: mdmschema.ErrSupervisionRequired},
		"unknown":           {Payload: "com.apple.applicationaccess", Key: "allowAirDrop", Err: mdmschema.ErrKnownSupervisionRequired},
	} {
		t.Run(name, func(t *testing.T) {
			router := mdmProfileTestRouter(t, &mdmProfileServiceStub{uploadErr: refusal})
			request := mdmProfileUploadRequest([]byte("profile"))
			addOnboardingBrowserCredentials(request)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			var value map[string]any
			if err := json.Unmarshal(response.Body.Bytes(), &value); err != nil {
				t.Fatal(err)
			}
			if response.Code != http.StatusBadRequest || value["parameter"] == "" || value["payloadType"] != refusal.Payload {
				t.Fatalf("response %d %s", response.Code, response.Body)
			}
			if err := compiled.Validate(value); err != nil {
				t.Fatalf("actual refusal %s violates the published contract: %v", response.Body, err)
			}
			for _, mutation := range []string{"unknown property", "raw diagnostics", "wrong error"} {
				altered := make(map[string]any, len(value))
				for key, item := range value {
					altered[key] = item
				}
				switch mutation {
				case "unknown property":
					altered["diagnostic"] = "internal"
				case "raw diagnostics":
					altered["cause"] = "internal schema/table diagnostic"
				case "wrong error":
					altered["error"] = "unavailable"
				}
				if compiled.Validate(altered) == nil {
					t.Errorf("contract accepted %s mutation of %s", mutation, response.Body)
				}
			}
		})
	}
}

func TestMDMProfileKeyRefusalNamesTheKeyAndReason(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		err         *profiles.ErrRefusedKey
		parameter   string
		replacement string
	}{
		"platform":        {&profiles.ErrRefusedKey{Payload: "com.apple.wifi.managed", Key: "CaptiveBypass", Cause: profiles.KeyRefusalUnavailableOnPlatform, Err: mdmschema.ErrUnavailableOnPlatform}, "CaptiveBypass", ""},
		"removed":         {&profiles.ErrRefusedKey{Payload: "com.apple.applicationaccess", Key: "allowRapidSecurityResponseRemoval", Cause: profiles.KeyRefusalRemovedAtOS, Replacement: "com.apple.configuration.softwareupdate.settings", Err: mdmschema.ErrRemovedAtOS}, "allowRapidSecurityResponseRemoval", "com.apple.configuration.softwareupdate.settings"},
		"removed payload": {&profiles.ErrRefusedKey{Payload: "com.apple.SoftwareUpdate", Cause: profiles.KeyRefusalRemovedAtOS, Err: mdmschema.ErrRemovedAtOS}, "com.apple.SoftwareUpdate", ""},
		"unknown":         {&profiles.ErrRefusedKey{Payload: "com.apple.MCX", Key: "com.apple.EnergySaver.desktop.ACPower-ProfileNumber", Cause: profiles.KeyRefusalUnknownKey, Err: mdmschema.ErrUnknownKey}, "com.apple.EnergySaver.desktop.ACPower-ProfileNumber", ""},
	} {
		t.Run(name, func(t *testing.T) {
			response := httptest.NewRecorder()
			(mdmProfileRoutes{}).writeFailure(response, tc.err)
			var body map[string]any
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			replacement, hasReplacement := body["replacement"]
			if response.Code != http.StatusBadRequest || body["error"] != "invalid-request" || body["cause"] != tc.err.Cause || body["parameter"] != tc.parameter || body["payloadType"] != tc.err.Payload ||
				hasReplacement != (tc.replacement != "") || (hasReplacement && replacement != tc.replacement) {
				t.Fatalf("status=%d body=%v", response.Code, body)
			}
		})
	}
}

// The actual 400 for a platform, OS-removal or unknown-key refusal must satisfy
// the published contract, and the contract must stay closed.
func TestMDMProfileUploadKeyRefusalMatchesPublishedContract(t *testing.T) {
	t.Parallel()
	compiled := compileProfileUploadBadRequestSchema(t)
	for name, refusal := range map[string]*profiles.ErrRefusedKey{
		"platform":                  {Payload: "com.apple.wifi.managed", Key: "CaptiveBypass", Cause: profiles.KeyRefusalUnavailableOnPlatform, Err: mdmschema.ErrUnavailableOnPlatform},
		"removed with successor":    {Payload: "com.apple.applicationaccess", Key: "allowRapidSecurityResponseRemoval", Cause: profiles.KeyRefusalRemovedAtOS, Replacement: "com.apple.configuration.softwareupdate.settings", Err: mdmschema.ErrRemovedAtOS},
		"removed without successor": {Payload: "com.apple.applicationaccess", Key: "forceDelayedAppSoftwareUpdates", Cause: profiles.KeyRefusalRemovedAtOS, Err: mdmschema.ErrRemovedAtOS},
		"unknown":                   {Payload: "com.apple.MCX", Key: "com.apple.EnergySaver.desktop.ACPower-ProfileNumber", Cause: profiles.KeyRefusalUnknownKey, Err: mdmschema.ErrUnknownKey},
	} {
		t.Run(name, func(t *testing.T) {
			router := mdmProfileTestRouter(t, &mdmProfileServiceStub{uploadErr: refusal})
			request := mdmProfileUploadRequest([]byte("profile"))
			addOnboardingBrowserCredentials(request)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			var value map[string]any
			if err := json.Unmarshal(response.Body.Bytes(), &value); err != nil {
				t.Fatal(err)
			}
			if response.Code != http.StatusBadRequest || value["cause"] != refusal.Cause || value["parameter"] != refusal.Key || value["payloadType"] != refusal.Payload {
				t.Fatalf("response %d %s", response.Code, response.Body)
			}
			if err := compiled.Validate(value); err != nil {
				t.Fatalf("actual refusal %s violates the published contract: %v", response.Body, err)
			}
			for _, mutation := range []string{"unknown property", "raw diagnostics", "wrong error", "replacement type"} {
				altered := make(map[string]any, len(value))
				for key, item := range value {
					altered[key] = item
				}
				switch mutation {
				case "unknown property":
					altered["diagnostic"] = "internal"
				case "raw diagnostics":
					altered["cause"] = "internal schema/table diagnostic"
				case "wrong error":
					altered["error"] = "unavailable"
				case "replacement type":
					altered["replacement"] = 7
				}
				if compiled.Validate(altered) == nil {
					t.Errorf("contract accepted %s mutation of %s", mutation, response.Body)
				}
			}
		})
	}
}

func (stub *mdmProfileServiceStub) UploadInteractive(_ context.Context, _ auth.Session, _ string, _ []byte, _ string, name string) (profiles.Delivery, error) {
	stub.offeredName = name
	return profiles.Delivery{Source: "raw_upload", SelectedRoute: "declarative"}, nil
}

func TestInteractiveProfileUploadRequiresNamedDeviceOffer(t *testing.T) {
	t.Parallel()
	const target = `"enrolmentId":"33333333-3333-4333-8333-333333333333",`
	for _, tc := range []struct {
		fields string
		want   int
	}{
		{target + `"presentation":"interactive","visibleName":"Optional settings"`, http.StatusAccepted},
		{target + `"presentation":"interactive"`, http.StatusBadRequest},
		{target + `"presentation":"automatic","visibleName":"Optional settings"`, http.StatusBadRequest},
		{`"presentation":"interactive","visibleName":"Optional settings"`, http.StatusBadRequest},
	} {
		stub := &mdmProfileServiceStub{}
		req := mdmProfileUploadRequest([]byte("profile"))
		body := `{"profile":"cHJvZmlsZQ==",` + tc.fields + `}`
		req.Body = io.NopCloser(strings.NewReader(body))
		req.ContentLength = int64(len(body))
		addOnboardingBrowserCredentials(req)
		response := httptest.NewRecorder()
		mdmProfileTestRouter(t, stub).ServeHTTP(response, req)
		if response.Code != tc.want || stub.uploads != 0 || (stub.offeredName == "Optional settings") != (tc.want == http.StatusAccepted) {
			t.Fatalf("fields=%s response=%d offer=%q uploads=%d", tc.fields, response.Code, stub.offeredName, stub.uploads)
		}
	}
}
