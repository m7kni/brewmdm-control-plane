package httpapi

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/builderread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/micromdm/plist"
)

func TestMDMProfileLibraryImportStoresWithoutDeploying(t *testing.T) {
	t.Parallel()
	h := startMDMDeclarationSyncHarness(t)
	ctx := t.Context()
	pool := h.ApplicationPool()
	owner := seedDeclarationsReader(ctx, t, h, 0, "owner")
	auditor := seedDeclarationsReader(ctx, t, h, 1, "auditor")
	const author = "Fixture profile author"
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
		ReleaseVersion: "profile-library-test", Ready: mdmDeclarationRouterReady{},
		MDMProfiles: &MDMProfileRoutesConfig{Sessions: auth.NewStore(pool), Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin, UploadBytes: 4096},
		MDMBuilder:  &MDMBuilderRoutesConfig{Pool: pool, ExpectedOrigin: ownerEnrollmentTestOrigin},
	})
	if err != nil {
		t.Fatal(err)
	}
	const identifier = "com.example.library-profile"
	makeProfile := func(identifier, payloadType, name string) []byte {
		t.Helper()
		raw, err := plist.Marshal(map[string]any{
			"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": identifier,
			"PayloadUUID": "11111111-1111-4111-8111-111111111111", "PayloadDisplayName": name,
			"PayloadContent": []any{map[string]any{
				"PayloadType": payloadType, "PayloadVersion": 1, "PayloadIdentifier": identifier + ".payload",
				"PayloadUUID": "22222222-2222-4222-8222-222222222222",
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	post := func(identity mountedSyncIdentity, raw []byte, key string, csrf bool, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := mountedSyncRequest(identity)
		r.URL.Path = "/api/v1/mdm/profiles"
		body := `{"profile":"` + base64.StdEncoding.EncodeToString(raw) + `"}`
		r.Body, r.ContentLength = io.NopCloser(strings.NewReader(body)), int64(len(body))
		r.Header.Set("Idempotency-Key", key)
		if !csrf {
			r.Header.Del("X-CSRF-Token")
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("import status = %d, want %d: %.300s", w.Code, want, w.Body.String())
		}
		return w
	}
	const key = "fixture-library-profile-import"
	raw := makeProfile(identifier, "com.apple.wifi.managed", "Fixture network")
	first := post(owner, raw, key, true, http.StatusCreated)
	var receipt struct {
		ProfileID uuid.UUID `json:"profileId"`
	}
	if err := json.Unmarshal(first.Body.Bytes(), &receipt); err != nil || receipt.ProfileID == uuid.Nil || first.Header().Get("Link") != "" {
		t.Fatalf("expected a library receipt, not a delivery: %v, %s", err, first.Body.String())
	}
	if replay := post(owner, raw, key, true, http.StatusCreated); replay.Body.String() != first.Body.String() {
		t.Fatal("the same key and file did not replay the library receipt")
	}
	post(owner, makeProfile(identifier, "com.apple.wifi.managed", "Conflicting revision"), key, true, http.StatusConflict)
	post(owner, raw, key+"-new", true, http.StatusConflict)
	post(auditor, raw, key, true, http.StatusForbidden)
	post(owner, raw, key, false, http.StatusUnauthorized)
	post(owner, []byte("not a profile"), key+"-bad", true, http.StatusBadRequest)
	refused := post(owner, makeProfile(identifier, "com.apple.MCX.FileVault2", "Refused profile"), key, true, http.StatusBadRequest)
	if !strings.Contains(refused.Body.String(), `"payloadType":"com.apple.MCX.FileVault2"`) {
		t.Fatalf("raw FileVault refusal lost its reason: %s", refused.Body.String())
	}
	compiled := post(owner, makeProfile(profiles.LayerPPPCProfileIdentifier, "com.apple.TCC.configuration-profile-policy", "Refused compiled profile"), key, true, http.StatusBadRequest)
	var guidance struct {
		Error  string `json:"error"`
		Cause  string `json:"cause"`
		Editor string `json:"editor"`
	}
	if err := json.Unmarshal(compiled.Body.Bytes(), &guidance); err != nil || guidance.Error != "invalid-request" || guidance.Cause != "server-compiled-profile" || guidance.Editor != "/api/v1/mdm/profile-editors/pppc" {
		t.Fatalf("compiled PPPC refusal lost its editor guidance: %v, %s", err, compiled.Body.String())
	}

	status, body := builderReadServerHTTP(t, pool)(owner, mdmBuilderLibraryPath, nil)
	var library builderread.Library
	if err := json.Unmarshal([]byte(body), &library); status != http.StatusOK || err != nil || len(library.Items) != 1 {
		t.Fatalf("library did not list one imported profile: status=%d err=%v body=%.300s", status, err, body)
	}
	item := library.Items[0]
	if item.ID != receipt.ProfileID.String() || item.Identifier != identifier || item.Kind != "profile" || item.Worst != builderread.StatusInfo || item.Targets.Total != 0 {
		t.Fatalf("unexpected imported library item: %+v", item)
	}
	t.Run("recorded revisions", func(t *testing.T) {
		var firstAt time.Time
		if err := pool.QueryRow(ctx, `SELECT created_at FROM mdm_profiles WHERE id=$1`, receipt.ProfileID).Scan(&firstAt); err != nil {
			t.Fatal(err)
		}
		const originalUUID = "11111111-1111-4111-8111-111111111111"
		const updatedUUID = "33333333-3333-4333-8333-333333333333"
		insert := func(payloadIdentifier, profileUUID, name, source string, content []byte, at time.Time) uuid.UUID {
			t.Helper()
			id := uuid.New()
			digest := sha256.Sum256(content)
			if _, err := pool.Exec(ctx, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source,created_at)
VALUES($1,$2,$3,$4,$5,$6,ARRAY['com.apple.wifi.managed'],$7,$8)`, id, payloadIdentifier, profileUUID, name, content, digest[:], source, at); err != nil {
				t.Fatal(err)
			}
			return id
		}
		updatedAt, delayedAt := firstAt.Add(time.Minute), firstAt.Add(2*time.Minute)
		updatedRaw := []byte(strings.ReplaceAll(string(makeProfile(identifier, "com.apple.wifi.managed", "Fixture network updated")), originalUUID, updatedUUID))
		updated := insert(identifier, updatedUUID, "Fixture network updated", "raw_upload", updatedRaw, updatedAt)
		delayed := insert(identifier, originalUUID, "Fixture network", "raw_upload", raw, delayedAt)
		compiledRaw := makeProfile(identifier, "com.apple.wifi.managed", "Derived fixture")
		derived := insert(identifier, originalUUID, "Derived fixture", "layer_compiled", compiledRaw, delayedAt)
		edited := insert(identifier, originalUUID, "Editor fixture", "editor_pppc", makeProfile(identifier, "com.apple.wifi.managed", "Editor fixture"), delayedAt)
		otherIdentifier := "com.example.other-profile"
		insert(otherIdentifier, originalUUID, "Other fixture", "raw_upload", makeProfile(otherIdentifier, "com.apple.wifi.managed", "Other fixture"), delayedAt)

		read := func(id uuid.UUID, csrf bool) *httptest.ResponseRecorder {
			r := httptest.NewRequest(http.MethodGet, "/api/v1/mdm/builder/profiles/"+id.String()+"/revisions", nil)
			r.Header = mountedSyncRequest(auditor).Header
			r.Header.Del("Content-Type")
			r.Header.Del("Idempotency-Key")
			if !csrf {
				r.Header.Del("X-CSRF-Token")
			}
			w := httptest.NewRecorder()
			router.ServeHTTP(w, r)
			return w
		}
		type revision struct {
			ID        uuid.UUID `json:"id"`
			CreatedAt time.Time `json:"createdAt"`
			Author    *string   `json:"author"`
			Reinstall *bool     `json:"reinstall"`
		}
		for _, exact := range []struct {
			id       uuid.UUID
			at       time.Time
			authored bool
		}{{receipt.ProfileID, firstAt, true}, {delayed, delayedAt, false}} {
			w := read(exact.id, true)
			body := w.Body.String()
			var result struct {
				Status     string     `json:"status"`
				Identifier string     `json:"identifier"`
				Profile    revision   `json:"profile"`
				Revisions  []revision `json:"revisions"`
			}
			decoder := json.NewDecoder(strings.NewReader(body))
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(&result); w.Code != http.StatusOK || err != nil {
				t.Fatalf("exact profile revision read: status=%d err=%v body=%.300s", w.Code, err, body)
			}
			if w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("cacheable profile revision read: %s", w.Header().Get("Cache-Control"))
			}
			if result.Status != "complete" || result.Identifier != identifier || result.Profile.ID != exact.id || !result.Profile.CreatedAt.Equal(exact.at) {
				t.Fatalf("exact profile row changed: %s", body)
			}
			if len(result.Revisions) != 2 || result.Revisions[0].ID != updated || !result.Revisions[0].CreatedAt.Equal(updatedAt) || result.Revisions[1].ID != receipt.ProfileID || !result.Revisions[1].CreatedAt.Equal(firstAt) {
				t.Fatalf("delayed delivery, compiled, editor or unrelated row changed the recorded files: %s", body)
			}
			if got := result.Revisions[1].Author; got == nil || *got != author {
				t.Fatalf("recorded import did not identify its author: %s", body)
			}
			if result.Revisions[0].Author != nil {
				t.Fatalf("a historical row without attribution acquired an author: %s", body)
			}
			if got := result.Profile.Author; (exact.authored && (got == nil || *got != author)) || (!exact.authored && got != nil) {
				t.Fatalf("exact record inherited or lost author attribution: %s", body)
			}
		}
		for _, nonRaw := range []uuid.UUID{derived, edited} {
			if status := read(nonRaw, true).Code; status != http.StatusNotFound {
				t.Fatalf("non-raw profile status=%d, want 404", status)
			}
		}
		if status := read(receipt.ProfileID, false).Code; status != http.StatusUnauthorized {
			t.Fatalf("read without CSRF status=%d, want 401", status)
		}
	})
	var effects int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_commands) + (SELECT count(*) FROM mdm_layer_assignments) + (SELECT count(*) FROM mdm_profile_assignments)`).Scan(&effects); err != nil || effects != 0 {
		t.Fatalf("library import produced delivery effects: %d, %v", effects, err)
	}
}
