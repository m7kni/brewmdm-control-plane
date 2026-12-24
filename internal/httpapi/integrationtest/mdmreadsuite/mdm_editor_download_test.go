package mdmreadsuite

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

func TestSystemExtensionsSavedRevisionDownloadHTTP(t *testing.T) {
	t.Parallel()
	assertSavedRevisionDownloadHTTP(t, "sysext", `{"AllowedSystemExtensions":{"TEAMFIXTURE":["app.example.extension"]},"AllowUserOverrides":false}`)
}

func TestPPPCSavedRevisionDownloadHTTP(t *testing.T) {
	t.Parallel()
	assertSavedRevisionDownloadHTTP(t, "pppc", `{"Services":{"AddressBook":[{"Identifier":"com.example.app","IdentifierType":"bundleID","CodeRequirement":"identifier com.example.app","Authorization":"Allow"}]}}`)
}

func assertSavedRevisionDownloadHTTP(t *testing.T, kind, payload string) {
	t.Helper()
	router, token, csrf, h := productionSystemExtensionsEditorRouter(t, "operator")
	pool := h.ApplicationPool()
	editor := "/api/v1/mdm/profile-editors/" + kind
	const enrolment = "33333333-3333-4333-8333-333333333333"
	request := func(method, path string, body []byte, key string, withCSRF bool) *httptest.ResponseRecorder {
		t.Helper()
		req := ownerLogRequestWithCredentials(method, path, bytes.NewBuffer(body), token, csrf)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		if !withCSRF {
			req.Header.Del("X-CSRF-Token")
		}
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Origin", ownerEnrollmentTestOrigin)
			req.Header.Set("Idempotency-Key", key)
		}
		res := httptest.NewRecorder()
		router.ServeHTTP(res, req)
		return res
	}
	save := func(document, name, identifier, key string) profiles.PPPCEditorDocument {
		t.Helper()
		body, err := json.Marshal(profiles.PPPCEditorSaveRequest{
			DocumentID: document, EnrolmentID: enrolment, DisplayName: name, ProfileIdentifier: identifier,
			Payload: json.RawMessage(payload),
		})
		if err != nil {
			t.Fatal(err)
		}
		res := request(http.MethodPost, editor, body, key, true)
		var saved profiles.PPPCEditorSaveResponse
		if res.Code != http.StatusAccepted || json.Unmarshal(res.Body.Bytes(), &saved) != nil || saved.Document.RevisionID == "" {
			t.Fatalf("save synthetic editor revision: HTTP %d", res.Code)
		}
		return saved.Document
	}
	first := save("", "../Fixture: Old", "app.example.saved-extension", "fixture-extension-first")
	latest := save(first.ID, "Fixture New", first.ProfileIdentifier, "fixture-extension-next")
	other := save("", "Other document", "app.example.other-extension", "fixture-extension-other")

	// Enter through the existing editor read. The first revision must still
	// resolve after a newer save, and not require an InstallProfile dispatch.
	entry := request(http.MethodGet, editor+"/"+first.ID, nil, "", true)
	var shown struct {
		Document profiles.PPPCEditorDocument `json:"document"`
	}
	if entry.Code != http.StatusOK || json.Unmarshal(entry.Body.Bytes(), &shown) != nil || shown.Document.RevisionID != latest.RevisionID {
		t.Fatalf("enter saved editor: HTTP %d", entry.Code)
	}
	var selectedRevision string
	for _, rev := range shown.Document.Revisions {
		if rev.ProfileID == first.ProfileID {
			selectedRevision = rev.ID
		}
	}
	if selectedRevision != first.RevisionID {
		t.Fatal("editor history did not expose the earlier saved revision")
	}
	var raw, storedDigest []byte
	if err := pool.QueryRow(t.Context(), `SELECT raw_profile, raw_sha256 FROM mdm_profiles WHERE id=$1`, first.ProfileID).Scan(&raw, &storedDigest); err != nil {
		t.Fatal("could not read stored fixture bytes")
	}
	path := func(document, revision string) string {
		return editor + "/" + document + "/revisions/" + revision + "/mobileconfig"
	}
	target := path(shown.Document.ID, selectedRevision)
	otherKind := "sysext"
	if kind == otherKind {
		otherKind = "pppc"
	}
	crossKind := request(http.MethodGet, "/api/v1/mdm/profile-editors/"+otherKind+"/"+shown.Document.ID+"/revisions/"+selectedRevision+"/mobileconfig", nil, "", true)
	if crossKind.Code != http.StatusNotFound || crossKind.Header().Get("Content-Disposition") != "" {
		t.Errorf("cross-editor revision returned HTTP %d with an unexpected attachment or status", crossKind.Code)
	}
	res := request(http.MethodGet, target, nil, "", true)
	if res.Code != http.StatusOK {
		t.Fatalf("saved editor download: HTTP %d, want 200", res.Code)
	}
	digest := sha256.Sum256(res.Body.Bytes())
	if !bytes.Equal(res.Body.Bytes(), raw) || !bytes.Equal(digest[:], storedDigest) {
		t.Fatal("download did not return exact authoring bytes")
	}
	detail := request(http.MethodGet, "/api/v1/mdm/profiles/revisions/"+first.ProfileID+"/mobileconfig", nil, "", true)
	if detail.Code != http.StatusOK || !bytes.Equal(detail.Body.Bytes(), raw) {
		t.Errorf("configuration detail did not return the same older editor revision: HTTP %d", detail.Code)
	}
	for header, want := range map[string]string{
		"Content-Type": "application/x-apple-aspen-config", "Content-Disposition": `attachment; filename="profile-Fixture-Old.mobileconfig"`,
		"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
	} {
		if res.Header().Get(header) != want {
			t.Errorf("incorrect download %s", header)
		}
	}
	for _, tc := range []struct {
		name, target string
		csrf         bool
		status       int
	}{
		{"other document's revision", path(first.ID, other.RevisionID), true, 404},
		{"missing revision", path(first.ID, uuid.NewString()), true, 404},
		{"profile ID is not revision ID", path(first.ID, first.ProfileID), true, 404},
		{"no CSRF", target, false, 401},
		{"query refused", target + "?variant=other", true, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			refused := request(http.MethodGet, tc.target, nil, "", tc.csrf)
			if refused.Code != tc.status || refused.Header().Get("Content-Disposition") != "" || bytes.Contains(refused.Body.Bytes(), raw) {
				t.Errorf("got HTTP %d, want %d without attachment or bytes", refused.Code, tc.status)
			}
		})
	}

	sessionDigest := profileRemovalHTTPDigest("brewmdm.session-token/v1", token)
	// Like the mounted sync wrong-scope fixture, seed a separate recovery
	// session, which no provider proves.
	recovery, err := auth.NewSessionCredentials(auth.GeneralSession, rand.Reader)
	if err != nil || len(recovery.SessionToken) != len(token) || len(recovery.CSRFToken) != len(csrf) {
		t.Fatal("could not prepare recovery credentials for the same transport")
	}
	recoveryToken := profileRemovalHTTPDigest("brewmdm.session-token/v1", recovery.SessionToken)
	recoveryCSRF := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", recovery.CSRFToken)
	if seeded, err := pool.Exec(t.Context(), `INSERT INTO sessions(user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at)
		SELECT user_id,'recovery',$2,$3,clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour'
		FROM sessions WHERE token_digest=$1 AND scope='general'`, sessionDigest[:], recoveryToken[:], recoveryCSRF[:]); err != nil || seeded.RowsAffected() != 1 {
		t.Fatal("could not seed recovery fixture session")
	}
	// Every person signs in through the provider (#1668), so a stored recovery
	// session authenticates in no scope, its own included.
	if _, err := auth.NewStore(pool).AuthorizeSession(t.Context(), recovery.SessionToken, recovery.CSRFToken, authz.SessionScope("recovery")); !errors.Is(err, auth.ErrSessionUnavailable) {
		t.Fatalf("recovery session in its own scope = %v, want unavailable", err)
	}
	req := ownerLogRequestWithCredentials(http.MethodGet, target, nil, recovery.SessionToken, recovery.CSRFToken)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Sec-Fetch-Mode", "cors")
	refused := httptest.NewRecorder()
	router.ServeHTTP(refused, req)
	if refused.Code != http.StatusUnauthorized || refused.Header().Get("Content-Disposition") != "" || bytes.Contains(refused.Body.Bytes(), raw) {
		t.Errorf("recovery session got HTTP %d, want 401 without attachment or bytes", refused.Code)
	}
	var count int
	var exact bool
	if err := pool.QueryRow(t.Context(), `SELECT count(*), coalesce(bool_and(
		e.actor_user_id=s.user_id AND e.actor_device_id IS NULL AND e.subject_id=$2 AND e.data=jsonb_build_object(
		'schemaVersion',1,'source','editor_document','signed',false,'profileId',$2::uuid,'documentId',$3::uuid,'documentRevisionId',$4::uuid,'sessionId',s.id)),false)
		FROM audit_events e CROSS JOIN sessions s WHERE s.token_digest=$1 AND e.event_type='mdm.profile.downloaded'`,
		sessionDigest[:], first.ProfileID, first.ID, first.RevisionID).Scan(&count, &exact); err != nil || count != 2 || !exact {
		t.Fatalf("expected one attributed, value-free audit for each authoring download: count=%d err=%v", count, err)
	}
}
