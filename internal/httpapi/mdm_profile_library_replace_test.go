package httpapi

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/builderread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/micromdm/plist"
)

// TestMDMProfileLibraryReplaceStoresRevisionWithoutDeploying replaces an
// imported profile from its own page: each replacement is a numbered revision
// of the same library profile, records the reinstall choice and its author,
// names the standing assignments still pinned to an earlier revision and
// delivers nothing by itself.
func TestMDMProfileLibraryReplaceStoresRevisionWithoutDeploying(t *testing.T) {
	t.Parallel()
	h := startMDMDeclarationSyncHarness(t)
	ctx := t.Context()
	pool := h.ApplicationPool()
	owner := seedDeclarationsReader(ctx, t, h, 0, "owner")
	auditor := seedDeclarationsReader(ctx, t, h, 1, "auditor")
	const author = "Fixture replacement author"
	if _, err := h.AdminPool().Exec(ctx, `UPDATE users SET display_name=$1, display_name_source='owner-maintained',
 display_name_updated_at=clock_timestamp(), display_name_updated_by_user_id=id WHERE id=$2`, author, owner.session.UserID); err != nil {
		t.Fatal(err)
	}
	validator, err := profiles.NewValidator(4096)
	if err != nil {
		t.Fatal(err)
	}
	service, err := profiles.NewService(profiles.NewPostgresStore(pool, audit.NewPostgresAppender()), validator)
	if err != nil {
		t.Fatal(err)
	}
	router, err := NewRouter(RouterConfig{
		ReleaseVersion: "profile-library-replace-test", Ready: mdmDeclarationRouterReady{},
		MDMProfiles: &MDMProfileRoutesConfig{Sessions: auth.NewStore(pool), Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin, UploadBytes: 4096},
		MDMBuilder:  &MDMBuilderRoutesConfig{Pool: pool, ExpectedOrigin: ownerEnrollmentTestOrigin},
		MDMLayer: &MDMLayerRoutesConfig{
			Sessions: auth.NewStore(pool), Authoring: layercompose.NewAuthoring(pool, validator, nil),
			Correlation: standingTestCorrelation{}, Control: layercompose.NewControlWriter(pool),
			ExpectedOrigin: ownerEnrollmentTestOrigin, UploadBytes: 4096,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	const identifier = "com.example.replaced-library-profile"
	makeProfile := func(identifier, profileUUID, name string) []byte {
		t.Helper()
		raw, err := plist.Marshal(map[string]any{
			"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": identifier,
			"PayloadUUID": profileUUID, "PayloadDisplayName": name,
			"PayloadContent": []any{map[string]any{
				"PayloadType": "com.apple.wifi.managed", "PayloadVersion": 1, "PayloadIdentifier": identifier + ".payload",
				"PayloadUUID": "22222222-2222-4222-8222-222222222222", "SSID_STR": name, "EncryptionType": "None",
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	send := func(identity mountedSyncIdentity, path, key, body string, csrf bool) *httptest.ResponseRecorder {
		t.Helper()
		r := mountedSyncRequest(identity)
		r.URL.Path = path
		r.Body, r.ContentLength = io.NopCloser(strings.NewReader(body)), int64(len(body))
		r.Header.Set("Idempotency-Key", key)
		if !csrf {
			r.Header.Del("X-CSRF-Token")
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		return w
	}
	imported := send(owner, "/api/v1/mdm/profiles", "fixture-library-replace-import", `{"profile":"`+base64.StdEncoding.EncodeToString(makeProfile(identifier, "11111111-1111-4111-8111-111111111111", "Fixture network"))+`"}`, true)
	var receipt struct {
		ProfileID uuid.UUID `json:"profileId"`
	}
	if imported.Code != http.StatusCreated || json.Unmarshal(imported.Body.Bytes(), &receipt) != nil || receipt.ProfileID == uuid.Nil {
		t.Fatalf("import status %d, want 201: %s", imported.Code, imported.Body.String())
	}
	first := receipt.ProfileID
	standing := send(owner, "/api/v1/mdm/layer-assignments", "fixture-library-replace-standing", `{"authoringKind":"profile","selector":{"kind":"all-devices","platform":"macos"},"displayName":"Fixture network","claim":{"libraryProfileId":"`+first.String()+`"}}`, true)
	var assignment layercompose.AssignmentRevision
	if standing.Code != http.StatusCreated || json.Unmarshal(standing.Body.Bytes(), &assignment) != nil || assignment.AssignmentID == uuid.Nil {
		t.Fatalf("standing assignment status %d, want 201: %s", standing.Code, standing.Body.String())
	}
	var before int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_commands) + (SELECT count(*) FROM mdm_profile_assignments) + (SELECT count(*) FROM mdm_layer_assignment_revisions)`).Scan(&before); err != nil {
		t.Fatal(err)
	}

	replacePath := func(id string) string { return "/api/v1/mdm/profiles/library/" + id + "/revisions" }
	replaceBody := func(raw []byte, expected int, reinstall string) string {
		body := `{"profile":"` + base64.StdEncoding.EncodeToString(raw) + `","expectedRevision":` + strconv.Itoa(expected)
		if reinstall != "" {
			body += `,"reinstall":` + reinstall
		}
		return body + "}"
	}
	second := makeProfile(identifier, "33333333-3333-4333-8333-333333333333", "Fixture network second")
	for _, refused := range []struct {
		name     string
		identity mountedSyncIdentity
		path     string
		body     string
		csrf     bool
		status   int
		cause    string
	}{
		{"no CSRF", owner, replacePath(first.String()), replaceBody(second, 1, "false"), false, http.StatusUnauthorized, ""},
		{"auditor", auditor, replacePath(first.String()), replaceBody(second, 1, "false"), true, http.StatusForbidden, ""},
		{"malformed profile id", owner, replacePath("not-a-profile"), replaceBody(second, 1, "false"), true, http.StatusBadRequest, ""},
		{"no reinstall choice", owner, replacePath(first.String()), replaceBody(second, 1, ""), true, http.StatusBadRequest, ""},
		{"zero expected revision", owner, replacePath(first.String()), replaceBody(second, 0, "false"), true, http.StatusBadRequest, ""},
		{"unknown library profile", owner, replacePath(uuid.NewString()), replaceBody(second, 1, "false"), true, http.StatusNotFound, ""},
		{"different identifier", owner, replacePath(first.String()), replaceBody(makeProfile(identifier+".other", "33333333-3333-4333-8333-333333333333", "Other"), 1, "false"), true, http.StatusBadRequest, ""},
		{"stale expected revision", owner, replacePath(first.String()), replaceBody(second, 2, "false"), true, http.StatusConflict, ""},
		{"unchanged file", owner, replacePath(first.String()), replaceBody(makeProfile(identifier, "11111111-1111-4111-8111-111111111111", "Fixture network"), 1, "true"), true, http.StatusConflict, ""},
		{"reused PayloadUUID", owner, replacePath(first.String()), replaceBody(makeProfile(identifier, "11111111-1111-4111-8111-111111111111", "Fixture network changed"), 1, "true"), true, http.StatusConflict, "profile-uuid-reused"},
	} {
		w := send(refused.identity, refused.path, "fixture-library-replace-refused-"+strings.ReplaceAll(refused.name, " ", "-"), refused.body, refused.csrf)
		if w.Code != refused.status || (refused.cause != "" && !strings.Contains(w.Body.String(), `"cause":"`+refused.cause+`"`)) {
			t.Fatalf("%s: status %d, want %d %s: %s", refused.name, w.Code, refused.status, refused.cause, w.Body.String())
		}
	}
	type replacement struct {
		ProfileID           uuid.UUID   `json:"profileId"`
		Revision            int         `json:"revision"`
		PreviousProfileID   uuid.UUID   `json:"previousProfileId"`
		Reinstall           bool        `json:"reinstall"`
		Workloads           []uuid.UUID `json:"workloads"`
		StandingAssignments []uuid.UUID `json:"standingAssignments"`
	}
	replace := func(id uuid.UUID, key, body string) (replacement, string) {
		t.Helper()
		w := send(owner, replacePath(id.String()), key, body, true)
		var result replacement
		decoder := json.NewDecoder(strings.NewReader(w.Body.String()))
		decoder.DisallowUnknownFields()
		if w.Code != http.StatusCreated || decoder.Decode(&result) != nil || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("replace status %d, want 201: %s", w.Code, w.Body.String())
		}
		return result, w.Body.String()
	}

	// Newly assigned devices only: revision 2 records reinstall=false.
	kept, keptBody := replace(first, "fixture-library-replace-second", replaceBody(second, 1, "false"))
	if kept.Revision != 2 || kept.PreviousProfileID != first || kept.Reinstall || len(kept.Workloads) != 0 || len(kept.StandingAssignments) != 1 || kept.StandingAssignments[0] != assignment.AssignmentID {
		t.Fatalf("unexpected replacement receipt: %s", keptBody)
	}
	if _, replay := replace(first, "fixture-library-replace-second", replaceBody(second, 1, "false")); replay != keptBody {
		t.Fatalf("replay changed the receipt: %s", replay)
	}
	if w := send(owner, replacePath(first.String()), "fixture-library-replace-second", replaceBody(makeProfile(identifier, "44444444-4444-4444-8444-444444444444", "Different"), 1, "false"), true); w.Code != http.StatusConflict {
		t.Fatalf("a reused key with a different file returned %d, want 409", w.Code)
	}

	// Reinstall on all: any revision id names the library profile.
	third := makeProfile(identifier, "55555555-5555-4555-8555-555555555555", "Fixture network third")
	moved, movedBody := replace(first, "fixture-library-replace-third", replaceBody(third, 2, "true"))
	if moved.Revision != 3 || moved.PreviousProfileID != kept.ProfileID || !moved.Reinstall || len(moved.StandingAssignments) != 1 || moved.StandingAssignments[0] != assignment.AssignmentID {
		t.Fatalf("unexpected reinstall receipt: %s", movedBody)
	}

	rows, err := pool.Query(ctx, `SELECT profile_id, revision, reinstall, author_user_id::text FROM mdm_profile_library_revisions WHERE profile_identifier=$1 ORDER BY revision`, identifier)
	if err != nil {
		t.Fatal(err)
	}
	type lineage struct {
		id        uuid.UUID
		revision  int
		reinstall bool
		author    string
	}
	var got []lineage
	for rows.Next() {
		var row lineage
		if err := rows.Scan(&row.id, &row.revision, &row.reinstall, &row.author); err != nil {
			t.Fatal(err)
		}
		got = append(got, row)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	want := []lineage{{first, 1, true, owner.session.UserID}, {kept.ProfileID, 2, false, owner.session.UserID}, {moved.ProfileID, 3, true, owner.session.UserID}}
	if len(got) != len(want) {
		t.Fatalf("lineage = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("lineage = %+v, want %+v", got, want)
		}
	}

	status, body := builderReadServerHTTP(t, pool)(owner, mdmBuilderLibraryPath, nil)
	var library builderread.Library
	if err := json.Unmarshal([]byte(body), &library); status != http.StatusOK || err != nil || len(library.Items) != 1 {
		t.Fatalf("library did not list one profile: status=%d err=%v body=%.300s", status, err, body)
	}
	item := library.Items[0]
	if item.ID != moved.ProfileID.String() || item.RevisionID != moved.ProfileID.String() || item.LibraryRevision == nil || *item.LibraryRevision != 3 || item.RevisionCount != 3 {
		t.Fatalf("library item did not move to revision 3: %s", body)
	}

	// The Revisions tab lists each stored file, newest first, with its author.
	revisionsRequest := httptest.NewRequest(http.MethodGet, "/api/v1/mdm/builder/profiles/"+moved.ProfileID.String()+"/revisions", nil)
	revisionsRequest.Header = mountedSyncRequest(auditor).Header
	revisionsRequest.Header.Del("Content-Type")
	revisionsRequest.Header.Del("Idempotency-Key")
	revisionsResponse := httptest.NewRecorder()
	router.ServeHTTP(revisionsResponse, revisionsRequest)
	var history builderread.ProfileRevisions
	if err := json.Unmarshal(revisionsResponse.Body.Bytes(), &history); revisionsResponse.Code != http.StatusOK || err != nil || len(history.Revisions) != 3 {
		t.Fatalf("revisions read: status=%d err=%v body=%.400s", revisionsResponse.Code, err, revisionsResponse.Body.String())
	}
	for i, id := range []uuid.UUID{moved.ProfileID, kept.ProfileID, first} {
		if got := history.Revisions[i]; got.ID != id.String() || got.Author == nil || *got.Author != author || got.CreatedAt.IsZero() {
			t.Fatalf("revision %d = %+v, want %s by %q", i, got, id, author)
		}
	}

	// Each stored file shows the reinstall choice recorded with its number.
	var shown struct {
		Profile struct {
			Reinstall *bool `json:"reinstall"`
		} `json:"profile"`
		Revisions []struct {
			Reinstall *bool `json:"reinstall"`
		} `json:"revisions"`
	}
	if err := json.Unmarshal(revisionsResponse.Body.Bytes(), &shown); err != nil || len(shown.Revisions) != 3 {
		t.Fatalf("revisions read: err=%v body=%.400s", err, revisionsResponse.Body.String())
	}
	for i, want := range []bool{true, false, true} {
		if got := shown.Revisions[i].Reinstall; got == nil || *got != want {
			t.Fatalf("revision %d reinstall = %v, want %t: %.400s", i, got, want, revisionsResponse.Body.String())
		}
	}
	if got := shown.Profile.Reinstall; got == nil || !*got {
		t.Fatalf("requested revision reinstall = %v, want true", got)
	}

	compare := func(identity mountedSyncIdentity, suffix string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodGet, "/api/v1/mdm/builder/profiles/"+moved.ProfileID.String()+"/revisions/"+first.String()+"/diff/"+moved.ProfileID.String()+suffix, nil)
		request.Header = mountedSyncRequest(identity).Header
		request.Header.Del("Content-Type")
		request.Header.Del("Idempotency-Key")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	for _, identity := range []mountedSyncIdentity{owner, auditor} {
		response := compare(identity, "")
		if response.Code != 200 || !strings.Contains(response.Body.String(), "SSID_STR") || strings.Contains(response.Body.String(), "Fixture network third") {
			t.Fatalf("metadata returned %d %.400s", response.Code, response.Body.String())
		}
	}
	if response := compare(auditor, "/values"); response.Code != 403 {
		t.Fatalf("auditor values %d", response.Code)
	}
	if response := compare(owner, "/values"); response.Code != 200 || !strings.Contains(response.Body.String(), "Fixture network third") {
		t.Fatalf("owner values %d %.400s", response.Code, response.Body.String())
	}
	var views int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='mdm.profile.revision-values-read' AND actor_user_id=$1 AND subject_id=$2 AND data->>'fromRevisionId'=$3 AND data->>'toRevisionId'=$4`, owner.session.UserID, moved.ProfileID, first.String(), moved.ProfileID.String()).Scan(&views); err != nil || views != 1 {
		t.Fatalf("views %d %v", views, err)
	}
	var after int
	var pinned uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_commands) + (SELECT count(*) FROM mdm_profile_assignments) + (SELECT count(*) FROM mdm_layer_assignment_revisions),
 (SELECT r.profile_id FROM mdm_layer_assignments a JOIN mdm_layer_assignment_revisions r ON r.assignment_id=a.id AND r.revision=a.current_revision WHERE a.id=$1)`, assignment.AssignmentID).Scan(&after, &pinned); err != nil {
		t.Fatal(err)
	}
	if after != before || pinned != first {
		t.Fatalf("replacing delivered or re-pinned by itself: effects %d -> %d, standing pin %s", before, after, pinned)
	}
}

// TestMDMProfileLibraryRollbackHistoryKeepsReuploadedRevision rolls a library
// profile back by re-uploading earlier bytes as later revisions with different
// reinstall choices. Profile revision history must keep every numbered library
// revision and its own reinstall flag instead of collapsing them by raw_sha256,
// while still omitting unnumbered delivery copies of the same bytes.
func TestMDMProfileLibraryRollbackHistoryKeepsReuploadedRevision(t *testing.T) {
	t.Parallel()
	h := startMDMDeclarationSyncHarness(t)
	ctx := t.Context()
	pool := h.ApplicationPool()
	owner := seedDeclarationsReader(ctx, t, h, 0, "owner")
	auditor := seedDeclarationsReader(ctx, t, h, 1, "auditor")
	const author = "Fixture rollback author"
	if _, err := h.AdminPool().Exec(ctx, `UPDATE users SET display_name=$1, display_name_source='owner-maintained',
 display_name_updated_at=clock_timestamp(), display_name_updated_by_user_id=id WHERE id=$2`, author, owner.session.UserID); err != nil {
		t.Fatal(err)
	}
	validator, err := profiles.NewValidator(4096)
	if err != nil {
		t.Fatal(err)
	}
	service, err := profiles.NewService(profiles.NewPostgresStore(pool, audit.NewPostgresAppender()), validator)
	if err != nil {
		t.Fatal(err)
	}
	router, err := NewRouter(RouterConfig{
		ReleaseVersion: "profile-library-rollback-test", Ready: mdmDeclarationRouterReady{},
		MDMProfiles: &MDMProfileRoutesConfig{Sessions: auth.NewStore(pool), Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin, UploadBytes: 4096},
		MDMBuilder:  &MDMBuilderRoutesConfig{Pool: pool, ExpectedOrigin: ownerEnrollmentTestOrigin},
	})
	if err != nil {
		t.Fatal(err)
	}
	const identifier = "com.example.rollback-library-profile"
	makeProfile := func(profileUUID, name string) []byte {
		t.Helper()
		raw, err := plist.Marshal(map[string]any{
			"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": identifier,
			"PayloadUUID": profileUUID, "PayloadDisplayName": name,
			"PayloadContent": []any{map[string]any{
				"PayloadType": "com.apple.wifi.managed", "PayloadVersion": 1, "PayloadIdentifier": identifier + ".payload",
				"PayloadUUID": "22222222-2222-4222-8222-222222222222", "SSID_STR": name, "EncryptionType": "None",
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	send := func(path, key, body string) *httptest.ResponseRecorder {
		t.Helper()
		r := mountedSyncRequest(owner)
		r.URL.Path = path
		r.Body, r.ContentLength = io.NopCloser(strings.NewReader(body)), int64(len(body))
		r.Header.Set("Idempotency-Key", key)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		return w
	}
	firstRaw := makeProfile("11111111-1111-4111-8111-111111111111", "Fixture rollback one")
	secondRaw := makeProfile("33333333-3333-4333-8333-333333333333", "Fixture rollback two")
	imported := send("/api/v1/mdm/profiles", "fixture-rollback-import-01", `{"profile":"`+base64.StdEncoding.EncodeToString(firstRaw)+`"}`)
	var importReceipt struct {
		ProfileID uuid.UUID `json:"profileId"`
	}
	if imported.Code != http.StatusCreated || json.Unmarshal(imported.Body.Bytes(), &importReceipt) != nil || importReceipt.ProfileID == uuid.Nil {
		t.Fatalf("import status %d, want 201: %s", imported.Code, imported.Body.String())
	}
	rev1 := importReceipt.ProfileID
	var firstAt time.Time
	if err := pool.QueryRow(ctx, `SELECT created_at FROM mdm_profiles WHERE id=$1`, rev1).Scan(&firstAt); err != nil {
		t.Fatal(err)
	}
	// An earlier unnumbered copy of secondRaw must not shadow numbered revisions
	// or erase their reinstall flag.
	secondDigest := sha256.Sum256(secondRaw)
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source,created_at)
VALUES($1,$2,'33333333-3333-4333-8333-333333333333','Fixture rollback two',$3,$4,ARRAY['com.apple.wifi.managed'],'raw_upload',$5)`,
		uuid.New(), identifier, secondRaw, secondDigest[:], firstAt.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	replace := func(raw []byte, expected int, reinstall bool, key string) uuid.UUID {
		t.Helper()
		body := `{"profile":"` + base64.StdEncoding.EncodeToString(raw) + `","expectedRevision":` + strconv.Itoa(expected) + `,"reinstall":` + strconv.FormatBool(reinstall) + `}`
		w := send("/api/v1/mdm/profiles/library/"+rev1.String()+"/revisions", key, body)
		var result struct {
			ProfileID uuid.UUID `json:"profileId"`
		}
		if w.Code != http.StatusCreated || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.ProfileID == uuid.Nil {
			t.Fatalf("replace rev %d status %d: %s", expected+1, w.Code, w.Body.String())
		}
		return result.ProfileID
	}
	rev2 := replace(secondRaw, 1, false, "fixture-rollback-replace-02")
	rev3 := replace(firstRaw, 2, false, "fixture-rollback-replace-03")
	rev4 := replace(secondRaw, 3, true, "fixture-rollback-replace-04")
	// A later unnumbered delivery copy of firstRaw must stay hidden.
	firstDigest := sha256.Sum256(firstRaw)
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source,created_at)
VALUES($1,$2,'11111111-1111-4111-8111-111111111111','Fixture rollback one',$3,$4,ARRAY['com.apple.wifi.managed'],'raw_upload',$5)`,
		uuid.New(), identifier, firstRaw, firstDigest[:], firstAt.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/mdm/builder/profiles/"+rev4.String()+"/revisions", nil)
	req.Header = mountedSyncRequest(auditor).Header
	req.Header.Del("Content-Type")
	req.Header.Del("Idempotency-Key")
	res := httptest.NewRecorder()
	router.ServeHTTP(res, req)
	var history builderread.ProfileRevisions
	decoder := json.NewDecoder(strings.NewReader(res.Body.String()))
	decoder.DisallowUnknownFields()
	if res.Code != http.StatusOK || decoder.Decode(&history) != nil {
		t.Fatalf("revisions read: status=%d body=%.400s", res.Code, res.Body.String())
	}
	if history.Profile.ID != rev4.String() || history.Profile.Reinstall == nil || !*history.Profile.Reinstall || history.Profile.Author == nil || *history.Profile.Author != author {
		t.Fatalf("requested revision = %+v, want %s reinstall=true by %q", history.Profile, rev4, author)
	}
	want := []struct {
		id        uuid.UUID
		reinstall bool
	}{
		{rev4, true},
		{rev3, false},
		{rev2, false},
		{rev1, true},
	}
	if len(history.Revisions) != len(want) {
		t.Fatalf("revisions count = %d, want %d (rollback re-uploads must not collapse): %s", len(history.Revisions), len(want), res.Body.String())
	}
	for i, expected := range want {
		got := history.Revisions[i]
		if got.ID != expected.id.String() || got.Reinstall == nil || *got.Reinstall != expected.reinstall || got.Author == nil || *got.Author != author {
			t.Fatalf("revision %d = %+v, want id=%s reinstall=%t author=%q", i, got, expected.id, expected.reinstall, author)
		}
	}

	body := `{"restoreProfileId":"` + rev1.String() + `","expectedRevision":4,"reinstall":false}`
	path := "/api/v1/mdm/profiles/library/" + rev4.String() + "/revisions"
	restored := send(path, "fixture-restore-by-id-05", body)
	var receipt profiles.LibraryReplacement
	if restored.Code != 201 || json.Unmarshal(restored.Body.Bytes(), &receipt) != nil || receipt.Revision != 5 || receipt.Reinstall || receipt.ProfileID == rev1.String() {
		t.Fatalf("restore %d %s", restored.Code, restored.Body.String())
	}
	var exact bool
	if err := pool.QueryRow(ctx, `SELECT raw_profile=$2 FROM mdm_profiles WHERE id=$1`, receipt.ProfileID, firstRaw).Scan(&exact); err != nil || !exact {
		t.Fatalf("file restoration: %t %v", exact, err)
	}
	if stale := send(path, "fixture-restore-stale-06", body); stale.Code != 409 {
		t.Fatalf("stale restore status %d", stale.Code)
	}
}
