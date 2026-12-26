package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
)

func TestLayerSelectorScopeWithStandingExclusions(t *testing.T) {
	t.Parallel()
	f := newEndpointAuditFixture(t)
	pool := f.h.ApplicationPool()
	router, _ := buildFullProfileScopeRouter(t, pool)
	owner := seedProfileScopeActor(f.ctx, t, f.h, "owner", nil)
	limited := seedProfileScopeActor(f.ctx, t, f.h, "operator", nil)
	fleet := seedProfileScopeActor(f.ctx, t, f.h, "operator", nil)
	device := seedProfileScopeEnrolment(f.ctx, t, pool, "local")
	other := seedProfileScopeEnrolment(f.ctx, t, pool, "other")
	group := seedProfileScopeGroup(f.ctx, t, pool, owner.session.UserID, "Local", 10, device)
	outside := seedProfileScopeGroup(f.ctx, t, pool, owner.session.UserID, "Other", 20, other)
	scopeActorToGroups(f.ctx, t, pool, owner.session.UserID, limited, group)
	declaration, revision := uuid.New(), uuid.New()
	f.exec(t, `INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES($1,'activation','com.apple.activation.simple','com.example.standing')`, declaration)
	f.exec(t, `INSERT INTO mdm_declaration_revisions(id,declaration_id,payload,payload_digest,server_token) VALUES($1,$2,'{"StandardConfigurations":[]}'::jsonb,decode(repeat('00',32),'hex'),'')`, revision, declaration)
	f.exec(t, `UPDATE mdm_declarations SET current_revision_id=$2 WHERE id=$1`, declaration, revision)

	const path = "/api/v1/mdm/layer-assignments"
	const absent = `{"absentKeys":["opaque/profile/com.example.fixture"]}`
	exclusions := `["` + group.String() + `"]`
	standing := `{"kind":"all-devices","platform":"ios","excludeGroupIds":` + exclusions + `}`
	create := func(actor profileScopeActor, kind, selector, claim string) *httptest.ResponseRecorder {
		body := `{"authoringKind":"` + kind + `","selector":` + selector + `,"displayName":"Fixture","claim":` + claim + `}`
		return sendProfileScopeHTTP(router, actor, http.MethodPost, path, body)
	}
	for _, tc := range []struct{ kind, claim string }{
		{"native-declaration", `{"declarationId":"` + declaration.String() + `"}`},
		{"profile", absent},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			if res := create(limited, tc.kind, standing, tc.claim); res.Code != http.StatusForbidden {
				t.Errorf("limited standing create = %d, want 403: %s", res.Code, res.Body)
			}
			var count int
			if err := pool.QueryRow(f.ctx, `SELECT count(*) FROM mdm_layer_assignments WHERE selector_kind='all-devices' AND authoring_kind=$1 AND created_by_user_id=$2`, tc.kind, limited.session.UserID).Scan(&count); err != nil || count != 0 {
				t.Errorf("limited standing claims = %d, want zero: %v", count, err)
			}
			res := create(fleet, tc.kind, standing, tc.claim)
			var receipt layercompose.AssignmentRevision
			if res.Code != http.StatusCreated || json.Unmarshal(res.Body.Bytes(), &receipt) != nil || receipt.AssignmentID == uuid.Nil {
				t.Fatalf("fleet standing create = %d: %s", res.Code, res.Body)
			}
			var stored uuid.UUID
			if err := pool.QueryRow(f.ctx, `SELECT group_id FROM mdm_standing_profile_exclusions WHERE assignment_id=$1`, receipt.AssignmentID).Scan(&stored); err != nil || stored != group {
				t.Fatalf("stored exclusion = %v, want %v: %v", stored, group, err)
			}
		})
	}
	missing := `{"kind":"all-devices","platform":"ios","excludeGroupIds":["` + uuid.NewString() + `"]}`
	if res := create(limited, "profile", missing, absent); res.Code != http.StatusForbidden {
		t.Errorf("limited missing exclusion = %d, want 403 before group lookup", res.Code)
	}
	if res := create(fleet, "profile", missing, absent); res.Code != http.StatusConflict {
		t.Errorf("fleet missing exclusion = %d, want 409", res.Code)
	}
	preview := `{"libraryProfileId":"` + uuid.NewString() + `","excludeGroupIds":` + exclusions + `}`
	if res := sendProfileScopeHTTP(router, limited, http.MethodPost, path+"/mobile-preview", preview); res.Code != http.StatusForbidden {
		t.Errorf("limited preview = %d, want 403 before profile lookup", res.Code)
	}
	for _, tc := range []struct {
		selector string
		want     int
	}{
		{`{"kind":"device","enrolmentId":"` + device.String() + `"}`, http.StatusCreated},
		{`{"kind":"device","enrolmentId":"` + other.String() + `"}`, http.StatusForbidden},
		{`{"kind":"group","groupId":"` + group.String() + `"}`, http.StatusCreated},
		{`{"kind":"group","groupId":"` + outside.String() + `"}`, http.StatusForbidden},
		{`{"kind":"all-devices"}`, http.StatusForbidden},
	} {
		if res := create(limited, "profile", tc.selector, absent); res.Code != tc.want {
			t.Errorf("selector %s = %d, want %d: %s", tc.selector, res.Code, tc.want, res.Body)
		}
	}
}

// A saved native declaration takes the all-devices selector through the same
// create route as a profile (#3057), and is retracted through the revision route.
func TestMountedStandingNativeDeclarationSelector(t *testing.T) {
	t.Parallel()
	f := newEndpointAuditFixture(t)
	pool := f.h.ApplicationPool()
	router := chi.NewRouter()
	if err := MountMDMLayerRoutes(router, MDMLayerRoutesConfig{
		Sessions: auth.NewStore(pool), Authoring: layercompose.NewAuthoring(pool, nil, nil),
		Correlation: standingTestCorrelation{}, Control: layercompose.NewControlWriter(pool),
		ExpectedOrigin: endpointTestOrigin, UploadBytes: 64 << 10,
	}); err != nil {
		t.Fatal(err)
	}
	declaration, revision := uuid.New(), uuid.New()
	f.exec(t, `INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES($1,'activation','com.apple.activation.simple','com.example.fleet-native')`, declaration)
	f.exec(t, `INSERT INTO mdm_declaration_revisions(id,declaration_id,payload,payload_digest,server_token) VALUES($1,$2,'{"StandardConfigurations":[]}'::jsonb,decode(repeat('00',32),'hex'),'')`, revision, declaration)
	f.exec(t, `UPDATE mdm_declarations SET current_revision_id=$2 WHERE id=$1`, declaration, revision)
	post := func(path, body, key string) *httptest.ResponseRecorder {
		t.Helper()
		request := endpointSecretOwnerRequest(http.MethodPost, path, body).WithContext(f.ctx)
		request.Header.Set("Idempotency-Key", key)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	create := func(selector, claim string) *httptest.ResponseRecorder {
		t.Helper()
		return post("/api/v1/mdm/layer-assignments", `{"authoringKind":"native-declaration","selector":`+selector+`,"displayName":"Fleet Wi-Fi","claim":`+claim+`}`, "synthetic-standing-native")
	}
	claim := `{"declarationId":"` + declaration.String() + `"}`
	for name, tc := range map[string]struct {
		selector, claim string
		status          int
	}{
		"device selector":     {`{"kind":"device","enrolmentId":"` + uuid.NewString() + `"}`, claim, http.StatusUnprocessableEntity},
		"group selector":      {`{"kind":"group","groupId":"` + uuid.NewString() + `"}`, claim, http.StatusUnprocessableEntity},
		"mixed selector":      {`{"kind":"all-devices","groupId":"` + uuid.NewString() + `"}`, claim, http.StatusBadRequest},
		"unknown platform":    {`{"kind":"all-devices","platform":"audioos"}`, claim, http.StatusBadRequest},
		"profile claim":       {`{"kind":"all-devices"}`, `{"absentKeys":["opaque/profile/com.example.fixture"]}`, http.StatusBadRequest},
		"mixed claim":         {`{"kind":"all-devices"}`, `{"declarationId":"` + declaration.String() + `","absentKeys":["x"]}`, http.StatusBadRequest},
		"unknown declaration": {`{"kind":"all-devices"}`, `{"declarationId":"` + uuid.NewString() + `"}`, http.StatusNotFound},
	} {
		if res := create(tc.selector, tc.claim); res.Code != tc.status {
			t.Errorf("%s: status %d, want %d: %s", name, res.Code, tc.status, res.Body)
		}
	}

	const selector = `{"kind":"all-devices","platform":"macos"}`
	created := create(selector, claim)
	if created.Code != http.StatusCreated {
		t.Fatalf("native all-devices assignment returned %d: %s", created.Code, created.Body)
	}
	var receipt layercompose.AssignmentRevision
	if err := json.Unmarshal(created.Body.Bytes(), &receipt); err != nil || receipt.AssignmentID == uuid.Nil || receipt.Revision != 1 || receipt.State != "evaluation_pending" {
		t.Fatalf("invalid receipt: %+v, %v", receipt, err)
	}
	if replay := create(selector, claim); replay.Code != created.Code || replay.Body.String() != created.Body.String() {
		t.Fatalf("replay did not return the exact receipt: %d %s", replay.Code, replay.Body)
	}
	if changed := create(`{"kind":"all-devices"}`, claim); changed.Code != http.StatusConflict {
		t.Fatalf("same key with a broader audience returned %d, want 409", changed.Code)
	}
	var kind, selectorKind, platform string
	var pinned uuid.UUID
	if err := f.h.AdminPool().QueryRow(f.ctx, `SELECT a.authoring_kind,a.selector_kind,a.selector_platform,r.declaration_revision_id
FROM mdm_layer_assignments a JOIN mdm_layer_assignment_revisions r ON r.assignment_id=a.id AND r.revision=a.current_revision WHERE a.id=$1`, receipt.AssignmentID).Scan(&kind, &selectorKind, &platform, &pinned); err != nil {
		t.Fatal(err)
	}
	if kind != "native-declaration" || selectorKind != "all-devices" || platform != "macos" || pinned != revision {
		t.Fatalf("stored claim: kind=%s selector=%s platform=%s revision=%s", kind, selectorKind, platform, pinned)
	}

	revisions := "/api/v1/mdm/layer-assignments/" + receipt.AssignmentID.String() + "/revisions"
	if res := post(revisions, `{"state":"claim","claim":{"absentKeys":["opaque/profile/com.example.fixture"]}}`, "synthetic-standing-native-claim"); res.Code != http.StatusUnprocessableEntity {
		t.Fatalf("profile revision of a native claim returned %d, want 422: %s", res.Code, res.Body)
	}
	if res := post(revisions, `{"state":"retracted"}`, "synthetic-standing-native-retract"); res.Code != http.StatusAccepted {
		t.Fatalf("retraction returned %d, want 202: %s", res.Code, res.Body)
	}
	var state string
	if err := f.h.AdminPool().QueryRow(f.ctx, `SELECT r.state FROM mdm_layer_assignments a JOIN mdm_layer_assignment_revisions r ON r.assignment_id=a.id AND r.revision=a.current_revision WHERE a.id=$1`, receipt.AssignmentID).Scan(&state); err != nil || state != "retracted" {
		t.Fatalf("current state after retraction: %q, %v", state, err)
	}
}
