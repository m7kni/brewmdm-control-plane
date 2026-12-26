package mdmreadsuite

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

const layerHTTPProfile = `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>PayloadType</key><string>Configuration</string><key>PayloadVersion</key><integer>1</integer><key>PayloadIdentifier</key><string>com.example.layer-http</string><key>PayloadUUID</key><string>aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa</string><key>PayloadDisplayName</key><string>HTTP profile</string><key>PayloadContent</key><array><dict><key>PayloadType</key><string>com.apple.TCC.configuration-profile-policy</string><key>PayloadVersion</key><integer>1</integer><key>PayloadIdentifier</key><string>com.example.layer-http.payload</string><key>PayloadUUID</key><string>bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb</string><key>Services</key><dict><key>AddressBook</key><array><dict><key>Identifier</key><string>com.example.app</string><key>IdentifierType</key><string>bundleID</string><key>CodeRequirement</key><string>identifier com.example.app</string><key>Authorization</key><string>Allow</string></dict></array></dict></dict></array></dict></plist>`

func layerHTTPPrincipal(t *testing.T, h *testdb.Harness, role string, stale bool) auth.Session {
	t.Helper()
	ctx := context.Background()
	user, session := uuid.New(), uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id) VALUES($1) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, user, role); err != nil {
		t.Fatal(err)
	}
	token, csrf := sha256.Sum256([]byte("token:"+session.String())), sha256.Sum256([]byte("csrf:"+session.String()))
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 day')`, session, user, token[:], csrf[:]); err != nil {
		t.Fatal(err)
	}
	identity := testdb.SignIn(ctx, t, h.ApplicationPool(), session)
	if stale {
		// Layer authoring is routine (#1550): the refused session's identity has
		// ended; a day-old proof alone is admitted.
		if _, err := h.ApplicationPool().Exec(ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day' WHERE id=$1`, session); err != nil {
			t.Fatal(err)
		}
		if _, err := h.ApplicationPool().Exec(ctx, `UPDATE oidc_identities SET state='disabled',disabled_at=clock_timestamp() WHERE id=$1`, identity); err != nil {
			t.Fatal(err)
		}
	}
	return auth.Session{ID: session.String(), UserID: user.String(), Scope: authz.GeneralSession}
}

func layerHTTPEnrolment(t *testing.T, h *testdb.Harness) (uuid.UUID, string) {
	t.Helper()
	ctx := context.Background()
	enrolment, channel := uuid.New(), "layer-http-"+uuid.NewString()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,platform,model_family) VALUES($1,'macOS','14.0','macos','Mac')`, channel); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally) VALUES($1,$2,$2,'device','com.apple.mgmt.test','magic','aa',true,1)`, enrolment, channel); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, enrolment); err != nil {
		t.Fatal(err)
	}
	return enrolment, channel
}

func layerHTTPWrite(t *testing.T, router http.Handler, method, path, body, key string, credentials bool) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", ownerEnrollmentTestOrigin)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	request.Header.Set("Idempotency-Key", key)
	if credentials {
		addOnboardingBrowserCredentials(request)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	return response
}

func layerHTTPRows(t *testing.T, h *testdb.Harness, assignment uuid.UUID) string {
	t.Helper()
	_ = assignment
	var snapshot strings.Builder
	for _, table := range []string{
		"mdm_layer_assignments", "mdm_layer_assignment_revisions", "mdm_layer_triggers",
		"mdm_layer_group_priorities", "mdm_layer_group_priority_revisions", "mdm_layer_control",
		"mdm_layer_control_receipts", "mdm_correlation_resolutions", "mdm_profile_documents",
		"mdm_profile_document_revisions", "mdm_profiles", "mdm_commands",
		"mdm_profile_assignments", "mdm_profile_command_ownership", "mdm_profile_route_audit",
		"audit_events",
	} {
		var rows string
		query := fmt.Sprintf(`SELECT COALESCE(jsonb_agg(to_jsonb(row) ORDER BY to_jsonb(row)::text), '[]'::jsonb)::text FROM %s row`, table)
		if err := h.ApplicationPool().QueryRow(context.Background(), query).Scan(&rows); err != nil {
			t.Fatalf("readback %s: %v", table, err)
		}
		fmt.Fprintf(&snapshot, "%s:%s\n", table, rows)
	}
	return snapshot.String()
}

func TestLayerHTTPRowsDetectsSameCountMutation(t *testing.T) {
	t.Parallel()
	h := startLedgerSchemaHarness(t)
	ctx := context.Background()
	operator := layerHTTPPrincipal(t, h, "operator", false)
	enrolment, _ := layerHTTPEnrolment(t, h)
	a := layercompose.NewAuthoring(h.ApplicationPool(), nil, nil)
	seed, err := a.Create(ctx, operator, layercompose.AssignmentInput{SelectorKind: "device", EnrolmentID: enrolment, DisplayName: "Before", AbsentKeys: []string{"opaque/profile/com.example.seed"}}, "layer-snapshot-seed-key")
	if err != nil {
		t.Fatal(err)
	}
	before := layerHTTPRows(t, h, seed.AssignmentID)
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_layer_assignments SET display_name='After' WHERE id=$1`, seed.AssignmentID); err != nil {
		t.Fatal(err)
	}
	after := layerHTTPRows(t, h, seed.AssignmentID)
	if before == after {
		t.Fatal("same-count row change was invisible")
	}
}

func TestNoOtherGateWeakenedC1bHTTP(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startLedgerSchemaHarness(t)
	operator := layerHTTPPrincipal(t, h, "operator", false)
	auditor := layerHTTPPrincipal(t, h, "auditor", false)
	stale := layerHTTPPrincipal(t, h, "operator", true)
	enrolment, channel := layerHTTPEnrolment(t, h)
	validator, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	authoring := layercompose.NewAuthoring(h.ApplicationPool(), validator, nil)
	control := layercompose.NewControlWriter(h.ApplicationPool())
	correlation, err := deviceread.NewService(h.ApplicationPool(), deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 1000)
	if err != nil {
		t.Fatal(err)
	}
	profileService, err := profiles.NewService(profiles.NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender()), validator)
	if err != nil {
		t.Fatal(err)
	}
	profileService.SetLayerAdapter(authoring)
	seed, err := authoring.Create(ctx, operator, layercompose.AssignmentInput{SelectorKind: "device", EnrolmentID: enrolment, DisplayName: "Seed", AbsentKeys: []string{"opaque/profile/com.example.seed"}}, "layer-http-seed-key")
	if err != nil {
		t.Fatal(err)
	}
	assigned, err := profileService.Upload(ctx, operator, enrolment.String(), []byte(layerHTTPProfile), "layer-http-q4-seed")
	if err != nil {
		t.Fatal(err)
	}
	makeRouter := func(session auth.Session) http.Handler {
		router := chi.NewRouter()
		sessions := ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) { return session, nil })
		if err := httpapi.MountMDMLayerRoutes(router, httpapi.MDMLayerRoutesConfig{Sessions: sessions, Authoring: authoring, Control: control, Correlation: correlation, ExpectedOrigin: ownerEnrollmentTestOrigin, UploadBytes: 1 << 20}); err != nil {
			t.Fatal(err)
		}
		if err := httpapi.MountMDMProfileRoutes(router, httpapi.MDMProfileRoutesConfig{Sessions: sessions, Service: profileService, ExpectedOrigin: ownerEnrollmentTestOrigin, UploadBytes: 1 << 20}); err != nil {
			t.Fatal(err)
		}
		return router
	}
	createBody := fmt.Sprintf(`{"authoringKind":"profile","selector":{"kind":"device","enrolmentId":"%s"},"displayName":"Denied","claim":{"absentKeys":["opaque/profile/com.example.denied"]}}`, enrolment)
	claimBody := fmt.Sprintf(`{"state":"claim","claim":{"profile":{"rawBase64":"%s"}}}`, base64.StdEncoding.EncodeToString([]byte(layerHTTPProfile)))
	profilingBody := fmt.Sprintf(`{"profile":"%s","enrolmentId":"%s"}`, base64.StdEncoding.EncodeToString([]byte(layerHTTPProfile)), enrolment)
	editorBody := fmt.Sprintf(`{"enrolmentId":"%s","displayName":"Privacy","profileIdentifier":"com.example.layer-http-editor","payload":{"Services":{"AddressBook":[{"Identifier":"com.example.app","IdentifierType":"bundleID","CodeRequirement":"identifier com.example.app","Authorization":"Allow"}]}}}`, enrolment)
	removalBody := fmt.Sprintf(`{"enrolmentId":"%s","payloadIdentifier":"%s"}`, enrolment, assigned.ProfileIdentifier)
	cases := []struct{ name, method, path, body string }{
		{"assignment create", "POST", "/api/v1/mdm/layer-assignments", createBody},
		{"revision claim", "POST", "/api/v1/mdm/layer-assignments/" + seed.AssignmentID.String() + "/revisions", claimBody},
		{"revision retract", "POST", "/api/v1/mdm/layer-assignments/" + seed.AssignmentID.String() + "/revisions", `{"state":"retracted"}`},
		{"revision tombstone", "POST", "/api/v1/mdm/layer-assignments/" + seed.AssignmentID.String() + "/revisions", `{"state":"claim","claim":{"absentKeys":["opaque/profile/com.example.tombstone"]}}`},
		{"group priority", "PUT", "/api/v1/mdm/device-groups/" + uuid.NewString() + "/layer-priority", `{"priority":7}`},
		{"composer pause", "PUT", "/api/v1/mdm/layering/composer", `{"paused":true,"reason":"test"}`},
		{"composer resume", "PUT", "/api/v1/mdm/layering/composer", `{"paused":false}`},
		{"Q4 upload", "POST", "/api/v1/mdm/profiles", profilingBody},
		{"Q4 editor", "POST", "/api/v1/mdm/profile-editors/pppc", editorBody},
		{"Q4 removal", "POST", "/api/v1/mdm/profiles/removals", removalBody},
		{"correlation resolution", "POST", "/api/v1/mdm/device-correlations/" + channel + "/resolutions", `{"agentDeviceId":null}`},
	}
	for _, principal := range []struct {
		name    string
		session auth.Session
	}{{"auditor", auditor}, {"stale_operator", stale}} {
		router := makeRouter(principal.session)
		for index, candidate := range cases {
			t.Run(principal.name+"/"+candidate.name, func(t *testing.T) {
				before := layerHTTPRows(t, h, seed.AssignmentID)
				response := layerHTTPWrite(t, router, candidate.method, candidate.path, candidate.body, fmt.Sprintf("layer-http-deny-%02d-%s", index, principal.name), true)
				if response.Code != http.StatusForbidden || response.Header().Get("Cache-Control") != "no-store" {
					t.Fatalf("status %d body %s", response.Code, response.Body.String())
				}
				var envelope map[string]any
				if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil || envelope["error"] == nil {
					t.Fatalf("failure envelope %s err %v", response.Body.String(), err)
				}
				after := layerHTTPRows(t, h, seed.AssignmentID)
				if before != after {
					t.Fatalf("refused write changed rows: before %s after %s", before, after)
				}
			})
		}
	}
	withoutCSRF := layerHTTPWrite(t, makeRouter(operator), "POST", "/api/v1/mdm/layer-assignments", createBody, "layer-http-missing-csrf", false)
	if withoutCSRF.Code != http.StatusUnauthorized {
		t.Fatalf("missing CSRF status %d", withoutCSRF.Code)
	}
}
