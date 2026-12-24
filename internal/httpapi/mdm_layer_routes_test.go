package httpapi

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

func TestGroupLayerPriorityOpenAPI(t *testing.T) {
	t.Parallel()
	response := httptest.NewRecorder()
	composeFullManifestRouter(t, oidcOnlyManifestConfig(t)).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/openapi.json", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("OpenAPI document: HTTP %d", response.Code)
	}
	var document struct {
		Components struct {
			Schemas map[string]struct {
				Properties map[string]struct {
					Minimum *float64
					Maximum *float64
				}
			}
		}
	}
	if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"MDMLayerPriorityRequest", "MDMLayerPriorityRevision", "MDMLayerGroupPriority"} {
		priority := document.Components.Schemas[name].Properties["priority"]
		if priority.Minimum == nil || priority.Maximum == nil || *priority.Minimum != math.MinInt32 || *priority.Maximum != math.MaxInt32 {
			t.Errorf("%s priority must advertise the signed 32-bit range", name)
		}
	}
}

func TestLayerCreateReturnsMissingPriorityCause(t *testing.T) {
	t.Parallel()
	f := newEndpointAuditFixture(t)
	group := uuid.NewString()
	f.exec(t, `WITH seeded AS (
		INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
		VALUES($1,'Fixture group',1,$2,now(),now()) RETURNING id,name
	)
	INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
	SELECT id,1,name,decode(repeat('ab',32),'hex'),$2,now() FROM seeded`, group, assignmentOwner)
	pool := f.h.ApplicationPool()
	sessions := auth.NewStore(pool)
	routes := mdmLayerRoutes{
		config:  MDMLayerRoutesConfig{Sessions: sessions, Authoring: layercompose.NewAuthoring(pool, nil, nil), ExpectedOrigin: endpointTestOrigin, UploadBytes: 64 << 10},
		browser: ownerEnrollmentRoutes{sessions: sessions, expectedOrigin: endpointTestOrigin},
	}
	for _, groupID := range []string{group, uuid.NewString()} {
		body := `{"authoringKind":"profile","selector":{"kind":"group","groupId":"` + groupID + `"},"displayName":"Fixture","claim":{"absentKeys":["opaque/profile/com.example.fixture"]}}`
		request := endpointSecretOwnerRequest(http.MethodPost, "/api/v1/mdm/layer-assignments", body).WithContext(f.ctx)
		request.Header.Set("Idempotency-Key", "synthetic-unset-priority")
		response := httptest.NewRecorder()
		routes.create(response, request)
		var result struct {
			Code  string `json:"error"`
			Cause string `json:"cause"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || response.Code != http.StatusConflict || result.Code != "invalid-state" {
			t.Fatalf("group assignment refusal: %d %+v: %v", response.Code, result, err)
		}
		if (result.Cause == "group-priority-unset") != (groupID == group) {
			t.Fatalf("wrong group assignment conflict cause: %q", result.Cause)
		}
	}
}

// Only the assignment route is exercised; unrelated correlation routes are not used.
type standingTestCorrelation struct{ MDMLayerCorrelationService }

func TestMountedStandingProfileSelector(t *testing.T) {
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
	post := func(selector string) *httptest.ResponseRecorder {
		body := `{"authoringKind":"profile","selector":` + selector + `,"displayName":"Fixture","claim":{"absentKeys":["opaque/profile/com.example.fixture"]}}`
		req := endpointSecretOwnerRequest(http.MethodPost, "/api/v1/mdm/layer-assignments", body).WithContext(f.ctx)
		req.Header.Set("Idempotency-Key", "synthetic-standing-profile")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		return response
	}
	for _, selector := range []string{
		`{"kind":"all-devices","groupId":"` + uuid.NewString() + `"}`,
		`{"kind":"all-devices","enrolmentId":"` + uuid.NewString() + `"}`,
		`{"kind":"all-devices","platform":null}`,
		`{"kind":"all-devices","platform":""}`,
		`{"kind":"all-devices","platform":"*"}`,
	} {
		if res := post(selector); res.Code != http.StatusBadRequest {
			t.Fatalf("mixed or invalid standing selector returned %d, want 400", res.Code)
		}
	}
	const selector = `{"kind":"all-devices","platform":"macos"}`
	created := post(selector)
	if created.Code != http.StatusCreated {
		t.Fatalf("explicit standing selector returned %d, want 201", created.Code)
	}
	var receipt layercompose.AssignmentRevision
	if err := json.Unmarshal(created.Body.Bytes(), &receipt); err != nil || receipt.AssignmentID == uuid.Nil || receipt.Revision != 1 || receipt.State != "evaluation_pending" {
		t.Fatalf("invalid standing assignment receipt: %+v, %v", receipt, err)
	}
	if replay := post(selector); replay.Code != created.Code || replay.Body.String() != created.Body.String() {
		t.Fatalf("standing assignment did not replay the exact receipt: %d", replay.Code)
	}
	if changed := post(`{"kind":"all-devices"}`); changed.Code != http.StatusConflict {
		t.Fatalf("same key with broader audience returned %d, want 409", changed.Code)
	}
	t.Run("mobile exclusions are part of the selector", func(t *testing.T) {
		body := `{"authoringKind":"profile","selector":{"kind":"all-devices","platform":"ios","excludeGroupIds":["` + uuid.NewString() + `"]},"displayName":"Fixture","claim":{"absentKeys":["opaque/profile/com.example.fixture"]}}`
		req := endpointSecretOwnerRequest(http.MethodPost, "/api/v1/mdm/layer-assignments", body).WithContext(f.ctx)
		req.Header.Set("Idempotency-Key", "missing-standing-exclusion")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		if response.Code != http.StatusConflict {
			t.Fatalf("mobile selector with nonexistent exclusion returned %d, want 409", response.Code)
		}
	})
}

func TestMountedStandingLibraryProfilePinsSavedRevision(t *testing.T) {
	t.Parallel()
	f := newEndpointAuditFixture(t)
	pool := f.h.ApplicationPool()
	validator, err := profiles.NewValidator(64 << 10)
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := MountMDMLayerRoutes(router, MDMLayerRoutesConfig{
		Sessions: auth.NewStore(pool), Authoring: layercompose.NewAuthoring(pool, validator, nil),
		Correlation: standingTestCorrelation{}, Control: layercompose.NewControlWriter(pool),
		ExpectedOrigin: endpointTestOrigin, UploadBytes: 64 << 10,
	}); err != nil {
		t.Fatal(err)
	}
	seed := func(profileUUID string) uuid.UUID {
		t.Helper()
		id := uuid.New()
		raw := []byte(`<plist version="1.0"><dict>
<key>PayloadType</key><string>Configuration</string><key>PayloadVersion</key><integer>1</integer>
<key>PayloadIdentifier</key><string>com.example.library-profile</string><key>PayloadUUID</key><string>` + profileUUID + `</string>
<key>PayloadDisplayName</key><string>Saved Wi-Fi</string><key>PayloadContent</key><array><dict>
<key>PayloadType</key><string>com.apple.wifi.managed</string><key>PayloadVersion</key><integer>1</integer>
<key>PayloadIdentifier</key><string>com.example.library-profile.wifi</string><key>PayloadUUID</key><string>` + uuid.NewString() + `</string>
<key>SSID_STR</key><string>fixture-network</string><key>EncryptionType</key><string>None</string>
</dict></array></dict></plist>`)
		digest := sha256.Sum256(raw)
		f.exec(t, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source)
VALUES($1,'com.example.library-profile',$2,'Saved Wi-Fi',$3,$4,ARRAY['com.apple.wifi.managed'],'raw_upload')`, id, profileUUID, raw, digest[:])
		return id
	}
	old := seed(uuid.NewString())
	newer := seed(uuid.NewString())
	request := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := endpointSecretOwnerRequest(method, path, body).WithContext(f.ctx)
		if method == http.MethodPost {
			req.Header.Set("Idempotency-Key", "standing-library-profile-key")
		} else {
			req.Header.Del("Content-Type")
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		return response
	}
	const path = "/api/v1/mdm/layer-assignments"
	preview := request(http.MethodPost, path+"/mobile-preview", `{"libraryProfileId":"`+old.String()+`"}`)
	var count layercompose.StandingMobilePreview
	if err := json.Unmarshal(preview.Body.Bytes(), &count); preview.Code != http.StatusOK || err != nil || count.Eligible != 0 || count.Excluded != 0 {
		t.Fatalf("valid saved profile with no mobile enrolments: status %d, counts %+v, error %v", preview.Code, count, err)
	}
	t.Run("static group preview needs a numbered revision and never assigns it", func(t *testing.T) {
		group := uuid.NewString()
		f.exec(t, `WITH seeded AS (
		INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
		VALUES($1,'Fixture group',1,$2,now(),now()) RETURNING id,name
	)
	INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
	SELECT id,1,name,decode(repeat('ab',32),'hex'),$2,now() FROM seeded`, group, assignmentOwner)

		body := `{"libraryProfileId":"` + old.String() + `","groupId":"` + group + `"}`
		f.exec(t, `INSERT INTO mdm_profile_library_revisions(profile_id,profile_identifier,revision,reinstall) VALUES($1,'com.example.library-profile',1,true)`, old)
		response := request(http.MethodPost, path+"/group-preview", body)
		var counts map[string]int
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &counts) != nil || len(counts) != 5 {
			t.Fatalf("preview status %d, counts %v", response.Code, counts)
		}
		for key, n := range counts {
			if n != 0 {
				t.Errorf("%s=%d for empty group", key, n)
			}
		}
		endpoint := uuid.New()
		f.exec(t, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix)
        VALUES($1,'Fixture endpoint','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, endpoint, assignmentOwner)
		f.exec(t, `INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2)`, group, endpoint)
		response = request(http.MethodPost, path+"/group-preview", body)
		var unlinked layercompose.GroupProfilePreview
		if err := json.Unmarshal(response.Body.Bytes(), &unlinked); response.Code != http.StatusOK || err != nil || unlinked != (layercompose.GroupProfilePreview{Unlinked: 1}) {
			t.Fatalf("unlinked endpoint status %d, counts %+v, error %v", response.Code, unlinked, err)
		}
		if bad := request(http.MethodPost, path+"/group-preview", strings.Replace(body, old.String(), newer.String(), 1)); bad.Code != http.StatusNotFound {
			t.Errorf("unnumbered profile preview status %d", bad.Code)
		}
		var changed bool
		if err := pool.QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM mdm_layer_assignments WHERE group_id=$1)`, group).Scan(&changed); err != nil || changed {
			t.Fatalf("preview wrote assignment %v, error %v", changed, err)
		}
	})
	const prefix = `{"authoringKind":"profile","selector":{"kind":"all-devices","platform":"macos"},"displayName":"Saved Wi-Fi","claim":`
	if mixed := request(http.MethodPost, path, prefix+`{"libraryProfileId":"`+old.String()+`","absentKeys":[]}}`); mixed.Code != http.StatusBadRequest {
		t.Fatalf("mixed library reference status %d, want 400", mixed.Code)
	}
	created := request(http.MethodPost, path, prefix+`{"libraryProfileId":"`+old.String()+`"}}`)
	var receipt layercompose.AssignmentRevision
	if created.Code != http.StatusCreated || json.Unmarshal(created.Body.Bytes(), &receipt) != nil || receipt.AssignmentID == uuid.Nil {
		t.Fatalf("valid library reference status %d, want 201 and assignment", created.Code)
	}
	var pinned uuid.UUID
	if err := pool.QueryRow(f.ctx, `SELECT profile_id FROM mdm_layer_assignment_revisions WHERE assignment_id=$1 AND revision=1`, receipt.AssignmentID).Scan(&pinned); err != nil || pinned != old || pinned == newer {
		t.Fatalf("standing revision did not pin the selected stored row: %v", err)
	}
	read := request(http.MethodGet, path+"/"+receipt.AssignmentID.String(), "")
	var detail layercompose.AssignmentDetail
	if read.Code != http.StatusOK || json.Unmarshal(read.Body.Bytes(), &detail) != nil || detail.ID != receipt.AssignmentID || detail.SelectorKind != "all-devices" || detail.Platform == nil || *detail.Platform != "macos" || detail.GroupID != nil || detail.EnrolmentID != nil {
		t.Fatalf("standing assignment read status %d did not return the persisted selector", read.Code)
	}
}

// Reinstalling a replaced library profile moves a standing selector to the
// new immutable revision. The earlier revision stays recorded as revision 1.
func TestMountedStandingLibraryProfileRevisionRepinsSavedRevision(t *testing.T) {
	t.Parallel()
	f := newEndpointAuditFixture(t)
	pool := f.h.ApplicationPool()
	validator, err := profiles.NewValidator(64 << 10)
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := MountMDMLayerRoutes(router, MDMLayerRoutesConfig{
		Sessions: auth.NewStore(pool), Authoring: layercompose.NewAuthoring(pool, validator, nil),
		Correlation: standingTestCorrelation{}, Control: layercompose.NewControlWriter(pool),
		ExpectedOrigin: endpointTestOrigin, UploadBytes: 64 << 10,
	}); err != nil {
		t.Fatal(err)
	}
	seed := func(ssid string) uuid.UUID {
		t.Helper()
		id := uuid.New()
		profileUUID := uuid.NewString()
		raw := []byte(`<plist version="1.0"><dict>
<key>PayloadType</key><string>Configuration</string><key>PayloadVersion</key><integer>1</integer>
<key>PayloadIdentifier</key><string>com.example.replaced-profile</string><key>PayloadUUID</key><string>` + profileUUID + `</string>
<key>PayloadDisplayName</key><string>Replaced Wi-Fi</string><key>PayloadContent</key><array><dict>
<key>PayloadType</key><string>com.apple.wifi.managed</string><key>PayloadVersion</key><integer>1</integer>
<key>PayloadIdentifier</key><string>com.example.replaced-profile.wifi</string><key>PayloadUUID</key><string>` + uuid.NewString() + `</string>
<key>SSID_STR</key><string>` + ssid + `</string><key>EncryptionType</key><string>None</string>
</dict></array></dict></plist>`)
		digest := sha256.Sum256(raw)
		f.exec(t, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source)
VALUES($1,'com.example.replaced-profile',$2,'Replaced Wi-Fi',$3,$4,ARRAY['com.apple.wifi.managed'],'raw_upload')`, id, profileUUID, raw, digest[:])
		return id
	}
	earlier, replacement := seed("fixture-network"), seed("fixture-network-replaced")
	request := func(path, key, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := endpointSecretOwnerRequest(http.MethodPost, path, body).WithContext(f.ctx)
		req.Header.Set("Idempotency-Key", key)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		return response
	}
	const path = "/api/v1/mdm/layer-assignments"
	created := request(path, "standing-replaced-profile-create", `{"authoringKind":"profile","selector":{"kind":"all-devices","platform":"macos"},"displayName":"Replaced Wi-Fi","claim":{"libraryProfileId":"`+earlier.String()+`"}}`)
	var receipt layercompose.AssignmentRevision
	if created.Code != http.StatusCreated || json.Unmarshal(created.Body.Bytes(), &receipt) != nil || receipt.AssignmentID == uuid.Nil {
		t.Fatalf("standing library assignment status %d, want 201: %s", created.Code, created.Body.String())
	}
	revisions := path + "/" + receipt.AssignmentID.String() + "/revisions"
	pinned := func(revision int64) uuid.UUID {
		t.Helper()
		var current int64
		var profileID uuid.UUID
		if err := pool.QueryRow(f.ctx, `SELECT a.current_revision, r.profile_id FROM mdm_layer_assignments a
JOIN mdm_layer_assignment_revisions r ON r.assignment_id=a.id AND r.revision=$2 WHERE a.id=$1`, receipt.AssignmentID, revision).Scan(&current, &profileID); err != nil {
			t.Fatal(err)
		}
		if current != revision {
			t.Fatalf("current revision %d, want %d", current, revision)
		}
		return profileID
	}

	for _, refused := range []struct {
		name, body string
		status     int
	}{
		{"library reference beside another claim field", `{"claim":{"libraryProfileId":"` + replacement.String() + `","absentKeys":[]}}`, http.StatusBadRequest},
		{"malformed library reference", `{"claim":{"libraryProfileId":"not-a-profile"}}`, http.StatusBadRequest},
		{"library reference on a retraction", `{"state":"retracted","claim":{"libraryProfileId":"` + replacement.String() + `"}}`, http.StatusUnprocessableEntity},
		{"unknown library row", `{"claim":{"libraryProfileId":"` + uuid.NewString() + `"}}`, http.StatusNotFound},
	} {
		if response := request(revisions, "standing-replaced-refused-"+strings.ReplaceAll(refused.name, " ", "-"), refused.body); response.Code != refused.status {
			t.Fatalf("%s: status %d, want %d: %s", refused.name, response.Code, refused.status, response.Body.String())
		}
	}
	if got := pinned(1); got != earlier {
		t.Fatalf("a refused revision moved the standing pin to %s", got)
	}

	body := `{"claim":{"libraryProfileId":"` + replacement.String() + `"}}`
	revised := request(revisions, "standing-replaced-profile-repin", body)
	var next layercompose.AssignmentRevision
	if revised.Code != http.StatusAccepted || json.Unmarshal(revised.Body.Bytes(), &next) != nil || next.AssignmentID != receipt.AssignmentID || next.Revision != 2 {
		t.Fatalf("re-pin status %d, want 202 with revision 2: %s", revised.Code, revised.Body.String())
	}
	if got := pinned(2); got != replacement {
		t.Fatalf("re-pin pinned %s, want the replacement row %s", got, replacement)
	}
	if replay := request(revisions, "standing-replaced-profile-repin", body); replay.Code != http.StatusAccepted || replay.Body.String() != revised.Body.String() {
		t.Fatalf("re-pin replay status %d did not return the same receipt: %s", replay.Code, replay.Body.String())
	}
	var earlierPin uuid.UUID
	var rows int
	if err := pool.QueryRow(f.ctx, `SELECT (SELECT profile_id FROM mdm_layer_assignment_revisions WHERE assignment_id=$1 AND revision=1),
 (SELECT count(*) FROM mdm_profiles WHERE profile_identifier='com.example.replaced-profile')`, receipt.AssignmentID).Scan(&earlierPin, &rows); err != nil || earlierPin != earlier || rows != 2 {
		t.Fatalf("re-pin rewrote history or stored a copy: revision 1 pins %s, %d rows, %v", earlierPin, rows, err)
	}
}

type layerUntrustedBody struct {
	reads int
}

func (b *layerUntrustedBody) Read([]byte) (int, error) {
	b.reads++
	return 0, io.EOF
}

func TestLayerCreateAuthenticatesBeforeReadingBody(t *testing.T) {
	t.Parallel()
	const origin = "https://console.example.test"
	routes := mdmLayerRoutes{config: MDMLayerRoutesConfig{ExpectedOrigin: origin, UploadBytes: 64 << 10}}
	for _, tc := range []struct {
		name    string
		cookies bool
	}{
		{name: "no browser credentials"},
		{name: "CSRF header does not match cookie", cookies: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := &layerUntrustedBody{}
			request := httptest.NewRequest(http.MethodPost, "/api/v1/mdm/layer-assignments", body)
			request.Header.Set("Origin", origin)
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Sec-Fetch-Site", "same-origin")
			request.Header.Set("Sec-Fetch-Mode", "cors")
			request.Header.Set("Idempotency-Key", "synthetic-layer-creation")
			if tc.cookies {
				addOnboardingBrowserCredentials(request)
				var differentCSRF [browserauth.BrowserAuthGeneralSessionCsrfTokenBytes]byte
				request.Header.Set("X-CSRF-Token", base64.RawURLEncoding.EncodeToString(differentCSRF[:]))
			}
			response := httptest.NewRecorder()
			routes.create(response, request)
			if response.Code != http.StatusUnauthorized || body.reads != 0 {
				t.Fatalf("status=%d body reads=%d, want 401 and an unread body", response.Code, body.reads)
			}
		})
	}
}
