package thirdpartypatcher_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher/aaprelease"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

func TestMountedAppAutoPatchPreviewIsReadOnly(t *testing.T) {
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	ctx := t.Context()
	pool := h.ApplicationPool()
	sessions := auth.NewStore(pool)
	oidcRoutes, connectionID := startupPatcherOIDC(t, h, sessions)
	owner := seedPatcherBrowser(t, h, connectionID, "owner")
	reader := seedPatcherBrowser(t, h, connectionID, "auditor")
	tokens, err := apitoken.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	tokens.EnableReadScopes()
	mint := func(scope apitoken.Scope) apitoken.Minted {
		t.Helper()
		grant, err := tokens.Mint(ctx, owner.Session, apitoken.MintInput{
			Name: "fixture preview", Scopes: []apitoken.Scope{scope}, ExpiresAt: time.Now().UTC().Add(time.Hour),
		})
		if err != nil {
			t.Fatal(err)
		}
		return grant
	}
	admitted, denied := mint(apitoken.AgentOperations), mint(apitoken.FleetRead)
	service, err := thirdpartypatcher.NewService(pool, nil)
	if err != nil {
		t.Fatal(err)
	}
	limits, err := thirdpartypatcher.LoadLimits()
	if err != nil {
		t.Fatal(err)
	}
	settings := runtimesettings.NewStore(pool, runtimesettings.Shipped)
	router, err := httpapi.NewRouter(httpapi.RouterConfig{
		ReleaseVersion: "patcher-fixture", Ready: patcherReady{}, OIDCSessionAuthority: true,
		BrowserSessions: sessions, OIDC: oidcRoutes,
		RuntimeSettings: &httpapi.RuntimeSettingsRoutesConfig{
			Sessions: sessions, Service: settings, ExpectedOrigin: patcherOrigin,
			Features: func(context.Context) []runtimesettings.FeatureStatus { return nil },
		},
		APITokens:         &httpapi.APITokenRoutesConfig{Sessions: sessions, Service: tokens, ExpectedOrigin: patcherOrigin},
		ThirdPartyPatcher: &httpapi.ThirdPartyPatcherRoutesConfig{Sessions: sessions, Service: service, Limits: limits, ExpectedOrigin: patcherOrigin},
	})
	if err != nil {
		t.Fatal(err)
	}
	const previewPath = patcherBase + "/app-auto-patch/preview"
	post := func(path, body, bearer string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, patcherOrigin+path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if bearer == "" {
			addPatcherBrowser(r, reader.Credentials)
		} else {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		return w
	}
	state := func() string {
		t.Helper()
		var snapshot string
		if err := h.AdminPool().QueryRow(ctx, `SELECT jsonb_build_array(
 (SELECT count(*) FROM third_party_patcher_profile_revisions),
 (SELECT count(*) FROM third_party_patcher_profile_publications),
 (SELECT count(*) FROM third_party_patcher_rollout_assignments),
 (SELECT count(*) FROM third_party_patcher_enrolment_states),
 (SELECT count(*) FROM third_party_patcher_enrolment_title_claims),
 (SELECT count(*) FROM mdm_profiles), (SELECT count(*) FROM mdm_profile_documents),
 (SELECT count(*) FROM mdm_profile_assignments), (SELECT count(*) FROM mdm_profile_deliveries),
 (SELECT count(*) FROM mdm_enterprise_application_deliveries), (SELECT count(*) FROM mdm_hosted_package_deliveries),
 (SELECT count(*) FROM mdm_package_catalogue_delivery_attempts), (SELECT count(*) FROM mdm_commands))::text`).Scan(&snapshot); err != nil {
			t.Fatal(err)
		}
		return snapshot
	}
	group, selected := seedAppAutoPatchPreviewGroup(t, h, owner.Session.UserID)
	checkTargets := func(scope *thirdpartypatcher.AppAutoPatchPreviewScope) {
		t.Helper()
		if scope == nil || scope.GroupID != group.String() || scope.Revision != 2 || scope.AsOf.IsZero() || len(scope.Macs) != len(selected) {
			t.Fatalf("scope did not contain exactly the current Mac enrolments: %+v", scope)
		}
		for _, id := range selected {
			if !slices.ContainsFunc(scope.Macs, func(mac thirdpartypatcher.AppAutoPatchPreviewTarget) bool { return mac.EnrolmentID == id.String() }) {
				t.Fatalf("scope omitted selected Mac %s: %+v", id, scope)
			}
		}
	}
	before := state()
	const valid = `{"release":"4.1.0-160","ignoreExternalDrives":true}`
	w := post(previewPath, valid, "")
	if w.Code != http.StatusOK {
		t.Fatalf("browser preview: HTTP %d, want 200", w.Code)
	}
	var got struct {
		Release              string          `json:"release"`
		InstallerSHA256      string          `json:"installerSha256"`
		ContentSHA256        string          `json:"contentSha256"`
		IgnoreExternalDrives bool            `json:"ignoreExternalDrives"`
		Scope                json.RawMessage `json:"scope"`
		Settings             json.RawMessage `json:"settings"`
		Titles               json.RawMessage `json:"titles"`
		ReplacementNotice    string          `json:"replacementNotice"`
		Approvals            []string        `json:"approvals"`
		TitlePreferences     string          `json:"titlePreferencesSha256"`
		Preferences          struct {
			Domain     string `json:"domain"`
			Identifier string `json:"identifier"`
			SHA256     string `json:"sha256"`
		} `json:"preferences"`
	}
	decoder := json.NewDecoder(w.Body)
	decoder.DisallowUnknownFields()
	previewJSON := w.Body.String()
	if err := decoder.Decode(&got); err != nil {
		t.Fatal(err)
	}
	const installerDigest = "2849312de5ef1963adbc2245355f19f05bc2883c21ea6fe92f742e964772c7fa"
	digest := regexp.MustCompile(`^[0-9a-f]{64}$`)
	if got.Release != "4.1.0-160" || got.InstallerSHA256 != installerDigest || got.TitlePreferences != "" || string(got.Scope) != "null" || string(got.Titles) != "[]" || string(got.Settings) != "{}" || !got.IgnoreExternalDrives || got.Preferences.Domain != "xyz.techitout.appAutoPatch" ||
		got.Preferences.Identifier != "com.brewmdm.third-party-patcher.app-auto-patch.preferences" ||
		!digest.MatchString(got.Preferences.SHA256) || !digest.MatchString(got.ContentSHA256) || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected preview: %+v", got)
	}
	if len(got.Approvals) != 3 || !strings.Contains(got.Approvals[1], "App Management") {
		t.Fatalf("the preview does not say what it approves on the Mac: %q", got.Approvals)
	}
	for _, warning := range []string{"App Auto-Patch 3.x, installing this release removes it", "stop it updating other titles as soon as they reach the Mac", "It can still update titles that its own settings list as required or optional"} {
		if !strings.Contains(got.ReplacementNotice, warning) {
			t.Fatalf("the preview does not say %q: %q", warning, got.ReplacementNotice)
		}
	}
	if agent := post(previewPath, valid, admitted.Secret); agent.Code != http.StatusOK || agent.Body.String() != previewJSON {
		t.Fatalf("agent preview differs from browser: HTTP %d", agent.Code)
	}
	var uses int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM api_token_audit_events
WHERE operation='use' AND actor_token_id=$1 AND request_operation=$2`, admitted.Token.ID, "POST "+previewPath).Scan(&uses); err != nil || uses != 1 {
		t.Fatalf("expected only the standard bearer-use attribution, got %d: %v", uses, err)
	}
	if withoutRead := post(previewPath, valid, denied.Secret); withoutRead.Code != http.StatusForbidden {
		t.Fatalf("credential without operations.read: HTTP %d, want 403", withoutRead.Code)
	}
	withGroup := func(id string) string {
		return strings.TrimSuffix(valid, "}") + `,"groupId":"` + id + `"}`
	}
	targeted := decodePatcherHTTP[thirdpartypatcher.AppAutoPatchPreview](t, post(previewPath, withGroup(group.String()), ""), http.StatusOK)
	checkTargets(targeted.Scope)
	if targeted.Preferences.SHA256 != got.Preferences.SHA256 {
		t.Fatal("the target group changed the proposed profile bytes")
	}
	if targeted.ContentSHA256 != got.ContentSHA256 {
		t.Fatal("the target group changed the preview content digest")
	}
	changed := decodePatcherHTTP[thirdpartypatcher.AppAutoPatchPreview](t, post(previewPath, strings.Replace(withGroup(group.String()), "true", "false", 1), ""), http.StatusOK)
	if changed.IgnoreExternalDrives || changed.Preferences.SHA256 == got.Preferences.SHA256 || changed.InstallerSHA256 != installerDigest ||
		!digest.MatchString(changed.ContentSHA256) || changed.ContentSHA256 == got.ContentSHA256 {
		t.Fatalf("settings edit did not change the previewed preferences: %+v", changed)
	}
	checkTargets(changed.Scope)
	withSettings := func(settings string) string {
		return strings.TrimSuffix(valid, "}") + `,"settings":` + settings + `}`
	}
	const chosenSettings = `{"deferralMinutes":1440,"deadlineDays":3,"notifications":false}`
	chosen := decodePatcherHTTP[thirdpartypatcher.AppAutoPatchPreview](t, post(previewPath, withSettings(chosenSettings), ""), http.StatusOK)
	if echoed, err := json.Marshal(chosen.Settings); err != nil || string(echoed) != chosenSettings || chosen.Preferences.SHA256 == got.Preferences.SHA256 || chosen.ContentSHA256 == got.ContentSHA256 {
		t.Fatalf("the chosen settings are not a new review of themselves: %s, %+v", echoed, chosen)
	}
	off := decodePatcherHTTP[thirdpartypatcher.AppAutoPatchPreview](t, post(previewPath, withSettings(`{"updateWithoutLogin":false}`), ""), http.StatusOK)
	if off.Preferences.SHA256 != got.Preferences.SHA256 || off.ContentSHA256 != got.ContentSHA256 {
		t.Fatal("leaving the scheduler off invalidated an existing review")
	}
	agent := decodePatcherHTTP[thirdpartypatcher.AppAutoPatchPreview](t, post(previewPath, withGroup(group.String()), admitted.Secret), http.StatusOK)
	checkTargets(agent.Scope)
	for _, invalid := range []struct {
		body, code string
		status     int
	}{
		{strings.Replace(valid, "4.1.0-160", "1.5.5", 1), "invalid-settings", http.StatusUnprocessableEntity},
		{`{"release":"4.1.0-160","ignoreExternalDrives":"true"}`, "invalid-request", http.StatusBadRequest},
		{`{"release":"4.1.0-160","ignoreExternalDrives":null}`, "invalid-request", http.StatusBadRequest},
		{`{"release":"4.1.0-160","ignoreExternalDrives":true,"revision":1}`, "invalid-request", http.StatusBadRequest},
		{`{"release":"4.1.0-160","ignoreExternalDrives":true,"enabled":true}`, "invalid-request", http.StatusBadRequest},
		{`{"release":"4.1.0-160","ignoreExternalDrives":true,"titles":["fixture-editor"]}`, "invalid-request", http.StatusBadRequest},
		{withSettings(`{"deferralMinutes":0}`), "invalid-settings", http.StatusUnprocessableEntity},
		{withSettings(`{"deferralMinutes":10081}`), "invalid-settings", http.StatusUnprocessableEntity},
		{withSettings(`{"deadlineDays":7}`), "invalid-settings", http.StatusUnprocessableEntity},
		{withSettings(`{"deadlineDays":1.5}`), "invalid-request", http.StatusBadRequest},
		{withSettings(`{"notifications":"off"}`), "invalid-request", http.StatusBadRequest},
		{withSettings(`{"updateWithoutLogin":"on"}`), "invalid-request", http.StatusBadRequest},
		{withSettings(`{"deadlineTimeOfDay":"15:00"}`), "invalid-request", http.StatusBadRequest},
		{withGroup("all"), "invalid-request", http.StatusBadRequest},
		{withGroup(uuid.NewString()), "not-found", http.StatusNotFound},
	} {
		for range 2 {
			refused := decodePatcherHTTP[map[string]json.RawMessage](t, post(previewPath, invalid.body, ""), invalid.status)
			if string(refused["error"]) != `"`+invalid.code+`"` || refused["preferences"] != nil || refused["scope"] != nil || refused["contentSha256"] != nil {
				t.Fatalf("unexpected refusal: %s", refused["error"])
			}
		}
	}
	// Keep operations.read but remove group authority from the same browser.
	// The preference-only path remains usable without exposing the roster.
	if err := store.WithTx(ctx, h.MigrationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		role := uuid.New()
		if _, err := tx.Exec(ctx, `INSERT INTO custom_roles(id,name,revision,created_by_user_id,created_at,updated_by_user_id,updated_at)
 VALUES($1,'Preview reader',1,$2,clock_timestamp(),$2,clock_timestamp())`, role, owner.Session.UserID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO custom_role_capabilities(role_id,capability) VALUES($1,'operations.read'),($1,'fleet.read')`, role); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE access_assignments SET role='custom',custom_role_id=$1 WHERE user_id=$2`, role, reader.Session.UserID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if bare := post(previewPath, valid, ""); bare.Code != http.StatusOK || bare.Body.String() != previewJSON {
		t.Fatalf("preference-only preview needed group authority: HTTP %d", bare.Code)
	}
	refused := decodePatcherHTTP[map[string]json.RawMessage](t, post(previewPath, withGroup(group.String()), ""), http.StatusForbidden)
	if refused["scope"] != nil || refused["preferences"] != nil || refused["contentSha256"] != nil || string(refused["error"]) != `"forbidden"` {
		t.Fatalf("group authority refusal leaked the preview: %s", refused["error"])
	}
	// A catalogue selection is a fleet read even when no group was selected.
	titleRequest := strings.TrimSuffix(valid, "}") + `,"titles":[{"itemId":"` + uuid.NewString() + `","patcherLabel":"fixture-tool"}]}`
	decodePatcherHTTP[map[string]json.RawMessage](t, post(previewPath, titleRequest, ""), http.StatusUnprocessableEntity)
	if tag, err := h.MigrationPool().Exec(ctx, `DELETE FROM custom_role_capabilities WHERE capability='fleet.read' AND role_id=(SELECT custom_role_id FROM access_assignments WHERE user_id=$1)`, reader.Session.UserID); err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("remove catalogue read from preview fixture: %v", err)
	}
	deniedTitle := decodePatcherHTTP[map[string]json.RawMessage](t, post(previewPath, titleRequest, ""), http.StatusForbidden)
	if deniedTitle["titles"] != nil || deniedTitle["preferences"] != nil || deniedTitle["contentSha256"] != nil || deniedTitle["issues"] != nil {
		t.Fatal("catalogue refusal exposed a preview or validation results")
	}
	if after := state(); after != before {
		t.Fatalf("preview changed durable patcher or MDM state: %s -> %s", before, after)
	}

	const settingKey = "mdm.appAutoPatch.rolloutOptIn"
	const settingsPath = "/api/v1/settings/runtime"
	settingRequest := func(method, path, body, bearer string, actor *auth.OIDCGeneralSessionV1) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, patcherOrigin+path, strings.NewReader(body))
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		if actor != nil {
			addPatcherBrowser(r, actor.Credentials)
		} else {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		return w
	}
	assertSetting := func(want string, revision int64) {
		t.Helper()
		view := decodePatcherHTTP[runtimesettings.OwnerView](t, settingRequest(http.MethodGet, settingsPath, "", "", &owner), http.StatusOK)
		for _, setting := range view.Settings {
			if setting.Key != settingKey {
				continue
			}
			if !view.WriteAvailable || setting.Kind != runtimesettings.KindBoolean || string(setting.Default) != "false" ||
				string(setting.Value) != want || setting.Revision != revision || setting.FollowsDefault != (revision == 0) ||
				(revision > 0 && (setting.UpdatedBy == nil || *setting.UpdatedBy != owner.Session.UserID)) {
				t.Fatalf("wrong rollout opt-in readback: %+v", setting)
			}
			return
		}
		t.Fatalf("Owner settings do not expose %q", settingKey)
	}
	const settingPath = settingsPath + "/" + settingKey
	const optIn = `{"value":true,"expectedRevision":0}`
	assertSetting("false", 0)
	if response := settingRequest(http.MethodPut, settingPath, optIn, "", &reader); response.Code != http.StatusForbidden {
		t.Fatalf("reader opt-in: HTTP %d, want 403", response.Code)
	}
	if response := settingRequest(http.MethodPut, settingPath, `{"value":"true","expectedRevision":0}`, "", &owner); response.Code != http.StatusBadRequest {
		t.Fatalf("non-boolean opt-in: HTTP %d, want 400", response.Code)
	}
	if response := settingRequest(http.MethodPut, settingPath, optIn, "", &owner); response.Code != http.StatusOK {
		t.Fatalf("Owner opt-in: HTTP %d, want 200", response.Code)
	}
	assertSetting("true", 1)
	// Even an opt-in does not turn a planned roster into assignments or make
	// a preference-only preview target Macs.
	if bare := post(previewPath, valid, ""); bare.Code != http.StatusOK || bare.Body.String() != previewJSON {
		t.Fatalf("opt-in changed the no-group preview: HTTP %d", bare.Code)
	}
	checkTargets(decodePatcherHTTP[thirdpartypatcher.AppAutoPatchPreview](t, post(previewPath, withGroup(group.String()), admitted.Secret), http.StatusOK).Scope)
	if after := state(); after != before {
		t.Fatalf("saving opt-in or previewing a group changed durable patcher or MDM state: %s -> %s", before, after)
	}
	if response := settingRequest(http.MethodPut, settingPath, `{"value":false,"expectedRevision":1}`, admitted.Secret, nil); response.Code != http.StatusOK {
		t.Fatalf("Owner credential opt-out: HTTP %d, want 200", response.Code)
	}
	if response := settingRequest(http.MethodPut, settingPath, optIn, "", &owner); response.Code != http.StatusConflict {
		t.Fatalf("stale opt-in after opt-out: HTTP %d, want 409", response.Code)
	}
	assertSetting("false", 2)
	if after := state(); after != before {
		t.Fatalf("saving opt-out or a stale retry changed durable patcher or MDM state: %s -> %s", before, after)
	}
	t.Run("ScopedConsent", func(t *testing.T) {
		const path = patcherBase + "/app-auto-patch/assignments"
		type snapshot struct {
			OptedIn     bool `json:"optedIn"`
			Assignments []struct {
				ID, Effect, PublicationPolicy, ContentSHA256 string
				DeliveryReady                                bool
				ActiveMacs                                   int
			} `json:"assignments"`
			Macs []struct{ EnrolmentID, State, RolloutState string } `json:"macs"`
		}
		read := func() snapshot {
			t.Helper()
			return decodePatcherHTTP[snapshot](t, settingRequest(http.MethodGet, path, "", "", &owner), 200)
		}
		if initial := read(); initial.OptedIn || len(initial.Assignments) != 0 {
			t.Fatal("unexpected initial consent")
		}
		write := func(body string, status int) string {
			t.Helper()
			return decodePatcherHTTP[struct {
				ID string `json:"id"`
			}](t, settingRequest(http.MethodPost, path, body, "", &owner), status).ID
		}
		target := `"targetKind":"group","targetId":"` + group.String() + `"`
		// The rollout asks this for each Mac, and must agree with the console.
		needsReview := func(want bool) {
			t.Helper()
			for _, mac := range selected {
				if err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
					got, err := service.NeedsReviewTx(ctx, tx, mac)
					if err == nil && got != want {
						t.Errorf("Mac %s needs a review = %t, want %t", mac, got, want)
					}
					return err
				}); err != nil {
					t.Fatal(err)
				}
			}
		}
		include := `{` + target + `,"effect":"include","review":` + valid + `,"contentSha256":"` + got.ContentSHA256 + `"}`
		if w := settingRequest(http.MethodPost, path, include, "", &reader); w.Code != 403 {
			t.Fatalf("reader write: %d", w.Code)
		}
		write(strings.Replace(include, "true", "false", 1), 409)
		id := write(include, 200)
		write(include, 409)
		held := read()
		if id == "" || len(held.Assignments) != 1 || held.Assignments[0].ID != id || held.Assignments[0].PublicationPolicy != "fixed" || held.Assignments[0].ContentSHA256 != got.ContentSHA256 || len(held.Macs) != 2 || held.Macs[0].State != "rollout-disabled" {
			t.Fatalf("wrong fixed consent: %+v", held)
		}
		if w := settingRequest(http.MethodPut, settingPath, `{"value":true,"expectedRevision":2}`, "", &owner); w.Code != 200 {
			t.Fatalf("enable: %d", w.Code)
		}
		replace := strings.TrimSuffix(include, "}") + `,"expectedId":"` + id + `","publicationPolicy":"follow-published"}`
		next := write(replace, 200)
		write(replace, 409)
		enrolment := `"targetKind":"enrolment","targetId":"` + selected[0].String() + `"`
		exclusion := write(`{`+enrolment+`,"effect":"exclude"}`, 200)
		resolved := read()
		if !resolved.OptedIn || len(resolved.Assignments) != 2 || len(resolved.Macs) != 2 {
			t.Fatalf("wrong scope: %+v", resolved)
		}
		states := map[string]string{}
		for _, mac := range resolved.Macs {
			states[mac.EnrolmentID] = mac.State
		}
		if states[selected[0].String()] != "excluded" || states[selected[1].String()] != "assigned" {
			t.Fatalf("wrong resolution: %v", states)
		}
		withdraw := func(scope, expected string) string {
			return `{` + scope + `,"effect":"withdraw","expectedId":"` + expected + `"}`
		}
		write(withdraw(target, id), 409)
		write(withdraw(enrolment, exclusion), 200)
		write(withdraw(target, next), 200)
		if final := read(); len(final.Assignments) != 0 || len(final.Macs) != 0 {
			t.Fatalf("still assigned: %+v", final)
		}
		var audited int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM third_party_patcher_rollout_assignments WHERE created_by_session_id=$1 AND withdrawn_by_session_id=$1 AND withdrawn_at IS NOT NULL AND publication IS NULL AND ((effect='exclude' AND publication_policy IS NULL AND reviewed_titles IS NULL) OR (effect='include' AND reviewed_titles='[]' AND encode(reviewed_content_sha256,'hex')=$2 AND encode(reviewed_installer_sha256,'hex')=$3 AND encode(reviewed_preferences_sha256,'hex')=$4))`, owner.Session.ID, got.ContentSHA256, got.InstallerSHA256, got.Preferences.SHA256).Scan(&audited); err != nil || audited != 3 {
			t.Fatalf("audit rows: %d, %v", audited, err)
		}

		// The stored review includes only title identity and mode. A replacement
		// binding must not be taken up even when following preferences.
		item := uuid.NewString()
		if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_package_catalogue_items(id,display_name,installer_identifier,publisher_team_id,target_bundle_identifier,target_version_field,created_by_user_id,created_at,delivery_route,patcher_label)
 VALUES($1,'Fixture Tool','com.example.tool.pkg','ABCDEFGHIJ','com.example.Tool','CFBundleShortVersionString',$2,clock_timestamp(),'patcher','fixture-tool')`, item, owner.Session.UserID); err != nil {
			t.Fatal(err)
		}
		draft := strings.TrimSuffix(valid, "}") + `,"titles":[{"itemId":"` + item + `","patcherLabel":"fixture-tool"}]}`
		checked := decodePatcherHTTP[thirdpartypatcher.AppAutoPatchPreview](t, post(previewPath, draft, admitted.Secret), 200)
		follow := `{` + target + `,"effect":"include","publicationPolicy":"follow-published","review":` + draft + `,"contentSha256":"` + checked.ContentSHA256 + `"}`
		write(strings.Replace(follow, checked.ContentSHA256, got.ContentSHA256, 1), 409)
		created := decodePatcherHTTP[struct{ ID string }](t, post(path, follow, admitted.Secret), 200)
		if current := read(); len(current.Macs) != 2 || current.Macs[0].State != "assigned" {
			t.Fatalf("unexpected title resolution: %+v", current)
		}
		needsReview(false)
		if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_package_catalogue_items SET patcher_label='new-tool' WHERE id=$1`, item); err != nil {
			t.Fatal(err)
		}
		write(strings.TrimSuffix(follow, "}")+`,"expectedId":"`+created.ID+`"}`, 422)
		if stale := read(); len(stale.Macs) != 2 || stale.Macs[0].State != "review-required" || stale.Macs[1].State != "review-required" {
			t.Fatalf("binding drift did not hold both Macs: %+v", stale)
		}
		needsReview(true)
		decodePatcherHTTP[struct{ ID string }](t, post(path, withdraw(target, created.ID), admitted.Secret), 200)
		var attributed bool
		if err := pool.QueryRow(ctx, `SELECT a.created_by_session_id IS NULL AND a.withdrawn_by_session_id IS NULL AND c.actor_token_id=$2 AND w.actor_token_id=$2 AND c.id<>w.id AND a.reviewed_titles=$3::jsonb
 FROM third_party_patcher_rollout_assignments a JOIN api_token_audit_events c ON c.id=a.created_by_agent_use_id JOIN api_token_audit_events w ON w.id=a.withdrawn_by_agent_use_id WHERE a.id=$1`, created.ID, admitted.Token.ID, `[{"itemId":"`+item+`","patcherLabel":"fixture-tool","targetBundleIdentifier":"com.example.tool","publisherTeamId":"ABCDEFGHIJ","install":"update"}]`).Scan(&attributed); err != nil || !attributed {
			t.Fatalf("wrong title or credential attribution: %v", err)
		}

		pinned := uuid.NewString()
		if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_package_catalogue_items(id,display_name,installer_identifier,publisher_team_id,target_bundle_identifier,target_version_field,created_by_user_id,created_at,delivery_route,patcher_label)
 VALUES($1,'Fixture Audio','com.example.audio.pkg','ABCDEFGHIJ','org.audacityteam.audacity','CFBundleShortVersionString',$2,clock_timestamp(),'patcher','audacity')`, pinned, owner.Session.UserID); err != nil {
			t.Fatal(err)
		}
		audio := strings.TrimSuffix(valid, "}") + `,"titles":[{"itemId":"` + pinned + `","patcherLabel":"audacity"}]}`
		if w := post(previewPath, audio, admitted.Secret); w.Code != 422 {
			t.Fatalf("reviewed alias accepted a different publisher: HTTP %d", w.Code)
		}
		if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_package_catalogue_items SET publisher_team_id='6ZE93BN9HZ' WHERE id=$1`, pinned); err != nil {
			t.Fatal(err)
		}
		preview := decodePatcherHTTP[thirdpartypatcher.AppAutoPatchPreview](t, post(previewPath, audio, admitted.Secret), 200)
		if preview.Preferences.SHA256 == got.Preferences.SHA256 {
			t.Fatal("reviewed source left the upstream updater enabled")
		}
		if !digest.MatchString(preview.TitlePreferencesSHA256) || preview.TitlePreferencesSHA256 == preview.Preferences.SHA256 {
			t.Fatalf("title preferences digest = %q beside %q", preview.TitlePreferencesSHA256, preview.Preferences.SHA256)
		}
		// A pre-pin follow assignment recorded the title but no definition bytes.
		legacy := uuid.NewString()
		if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO third_party_patcher_rollout_assignments(id,target_kind,group_id,effect,publication_policy,created_at,created_by_user_id,created_by_session_id,
 reviewed_release,reviewed_installer_sha256,reviewed_preferences_sha256,reviewed_content_sha256,ignore_external_drives,reviewed_titles)
 VALUES ($1,'group',$2,'include','follow-published',clock_timestamp(),$3,$4,'4.1.0-160',decode($5,'hex'),decode($6,'hex'),sha256('planning only'::bytea),true,$7)`, legacy, group, owner.Session.UserID, owner.Session.ID, got.InstallerSHA256, got.Preferences.SHA256, `[{"itemId":"`+pinned+`","patcherLabel":"audacity","targetBundleIdentifier":"org.audacityteam.audacity","publisherTeamId":"6ZE93BN9HZ","install":"update"}]`); err != nil {
			t.Fatal(err)
		}
		if stale := read(); len(stale.Macs) != 2 || stale.Macs[0].State != "review-required" || stale.Macs[1].State != "review-required" {
			t.Fatalf("planning consent followed a newly pinned definition: %+v", stale)
		}
		needsReview(true)
		write(withdraw(target, legacy), 200)
		fresh := write(`{`+target+`,"effect":"include","publicationPolicy":"follow-published","review":`+audio+`,"contentSha256":"`+preview.ContentSHA256+`"}`, 200)
		if current := read(); len(current.Macs) != 2 || current.Macs[0].State != "assigned" {
			t.Fatalf("fresh planning review did not resolve: %+v", current)
		}
		needsReview(false)
		write(withdraw(target, fresh), 200)

		t.Run("PinnedPublicationAndWithdrawal", func(t *testing.T) {
			exec := func(query string, args ...any) {
				t.Helper()
				if tag, err := h.MigrationPool().Exec(ctx, query, args...); err != nil || tag.RowsAffected() != 1 {
					t.Fatalf("fixture: %v, %v", tag, err)
				}
			}
			installer, revision := uuid.New(), uuid.New()
			exec(`INSERT INTO mdm_package_catalogue_items(id,display_name,installer_identifier,publisher_team_id,target_bundle_identifier,target_version_field,created_by_user_id,created_at)
 VALUES($1,'Fixture Installer','xyz.techitout.appAutoPatch.app','VRP7YQ5V7J','xyz.techitout.appAutoPatch','CFBundleVersion',$2,now())`, installer, owner.Session.UserID)
			exec(`INSERT INTO mdm_package_catalogue_revisions(id,item_id,revision_number,package_sha256,package_size,installer_version,target_version,signer_team_id,signer_common_name,
 signer_leaf_sha256,toc_checksum,verification_policy_version,verifier_version,verified_at,admitted_by_user_id,admitted_at,approved_by_user_id,approved_at)
 VALUES($1,$2,1,decode($4,'hex'),8314500,concat_ws('.', '4.1.0', '160'),'160','VRP7YQ5V7J','Fixture',sha256('leaf'::bytea),'sha256','fixture','fixture',now(),$3,now(),$3,now())`, revision, installer, owner.Session.UserID, installerDigest)
			var count int
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM third_party_patcher_profile_publications`).Scan(&count); err != nil || count != 0 {
				t.Fatalf("planning consent became a publication: %d, %v", count, err)
			}
			consent := write(`{`+target+`,"effect":"include","review":`+audio+`,"contentSha256":"`+preview.ContentSHA256+`"}`, 200)
			var publication int64
			if err := pool.QueryRow(ctx, `SELECT p.publication FROM third_party_patcher_profile_publications p
 JOIN third_party_patcher_rollout_assignments a ON a.reviewed_content_sha256=p.reviewed_content_sha256 AND a.reviewed_labels_sha256=p.labels_sha256
 WHERE a.id=$1 AND p.installer_revision_id=$2 AND sha256(p.preferences_profile)=decode($3,'hex') AND p.published_by_session_id=$4
 AND p.labels_sha256<>p.reviewed_content_sha256 AND NOT EXISTS (SELECT 1 FROM mdm_commands)
 AND NOT EXISTS (SELECT 1 FROM mdm_enterprise_application_deliveries)`, consent, revision, preview.Preferences.SHA256, owner.Session.ID).Scan(&publication); err != nil {
				t.Fatalf("missing locked publication before delivery: %v", err)
			}
			// Simulate an admitted delivery, not an acknowledgement or a device install.
			delivery := uuid.New()
			exec(`INSERT INTO mdm_enterprise_application_deliveries(id,enrolment_id,command_uuid,manifest_url,manifest,package_url,package_sha256,package_size,bundle_identifier,expected_version,patcher_publication,patcher_generation,patcher_assignment_id,requested_at)
 SELECT $1,e.id,gen_random_uuid()::text,'https://example.test/manifest','manifest','https://example.test/pkg',decode($3,'hex'),8314500,'xyz.techitout.appAutoPatch','160',$4,d.authentication_generation,$5,now()
 FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=$2`, delivery, selected[0], installerDigest, publication, consent)
			exec(`INSERT INTO third_party_patcher_enrolment_title_claims(id,enrolment_id,item_id,authentication_generation,epoch,publication,catalogue_release,patcher_label,install_mode,expected_target_version,state,claimed_at,installer_delivery_id)
 SELECT gen_random_uuid(),enrolment_id,$2,patcher_generation,gen_random_uuid(),patcher_publication,'4.1.0-160','audacity','update','3.7','reserved',now(),id FROM mdm_enterprise_application_deliveries WHERE id=$1`, delivery, pinned)
			write(withdraw(target, consent), 200)
			var held bool
			if err := pool.QueryRow(ctx, `SELECT state='stopping' AND stop_requested_at IS NOT NULL AND released_at IS NULL
 AND NOT EXISTS (SELECT 1 FROM mdm_commands) FROM third_party_patcher_enrolment_title_claims WHERE installer_delivery_id=$1`, delivery).Scan(&held); err != nil || !held {
				t.Fatalf("withdrawal did not retain exclusive ownership pending drain: %v", err)
			}
		})

		// Only an approved package with exactly the reviewed files makes consent
		// deliverable. A near match leaves the assignment as consent only.
		t.Run("ConsentNamesTheApprovedDefinitions", func(t *testing.T) {
			reviewed, ok := thirdpartypatcher.ReviewedDefinitions(aaprelease.Pinned(), thirdpartypatcher.AppAutoPatchTitle{PatcherLabel: "audacity",
				TargetBundleIdentifier: "org.audacityteam.audacity", PublisherTeamID: "6ZE93BN9HZ", Install: thirdpartypatcher.InstallUpdate})
			if !ok {
				t.Fatal("no reviewed definitions")
			}
			item := uuid.New()
			if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_package_catalogue_items(id,display_name,installer_identifier,publisher_team_id,target_bundle_identifier,target_version_field,created_by_user_id,created_at,delivery_route)
 VALUES($1,'Fixture Definitions','com.example.definitions.pkg','EXAMPLE001',NULL,NULL,$2,now(),'definitions')`, item, owner.Session.UserID); err != nil {
				t.Fatal(err)
			}
			approve := func(number int, firstDigest string) uuid.UUID {
				t.Helper()
				var files []map[string]any
				for i, file := range reviewed.Files {
					if i == 0 && firstDigest != "" {
						file.SHA256 = firstDigest
					}
					files = append(files, map[string]any{"path": file.Path, "size": file.Size, "sha256": file.SHA256, "uid": 0, "gid": 0, "mode": 0o755})
				}
				revision := uuid.New()
				if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_package_catalogue_revisions(id,item_id,revision_number,package_sha256,package_size,installer_version,target_version,signer_team_id,signer_common_name,
 signer_leaf_sha256,toc_checksum,verification_policy_version,verifier_version,verified_at,admitted_by_user_id,admitted_at,approved_by_user_id,approved_at,definition_files)
 VALUES($1,$2,$3,sha256(uuid_send($1)),9,'1.0',NULL,'EXAMPLE001','Fixture',sha256('leaf'::bytea),'sha256','fixture','fixture',now(),$4,now(),$4,now(),$5)`, revision, item, number, owner.Session.UserID, files); err != nil {
					t.Fatal(err)
				}
				return revision
			}
			include := `{` + target + `,"effect":"include","review":` + audio + `,"contentSha256":"` + preview.ContentSHA256 + `"}`
			approve(1, strings.Repeat("0", 64))
			near := write(include, 200)
			if current := read(); len(current.Assignments) != 1 || current.Assignments[0].DeliveryReady {
				t.Fatalf("different definition files were reported as deliverable: %+v", current.Assignments)
			}
			write(withdraw(target, near), 200)
			exact := approve(2, "")
			consent := write(include, 200)
			var bound bool
			if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM third_party_patcher_rollout_assignments a
 JOIN third_party_patcher_profile_publications p ON p.definition_revision_id=a.definition_revision_id AND p.ignore_all_sha256=a.ignore_all_sha256 AND p.labels_sha256=a.reviewed_labels_sha256
 WHERE a.id=$1 AND a.definition_revision_id=$2 AND a.ignore_all_sha256=sha256(p.preferences_profile)
  AND a.reviewed_title_preferences_sha256=sha256(p.title_preferences_profile) AND a.reviewed_title_preferences_sha256=decode($3,'hex'))`, consent, exact, preview.TitlePreferencesSHA256).Scan(&bound); err != nil || !bound {
				t.Fatalf("consent and publication do not name the approved files: %v", err)
			}
			if current := read(); len(current.Assignments) != 1 || !current.Assignments[0].DeliveryReady || current.Assignments[0].ActiveMacs != 2 || len(current.Macs) != 2 || current.Macs[0].RolloutState != "" {
				t.Fatalf("deliverable consent was not reported: %+v", current)
			}
			write(withdraw(target, consent), 200)

			// The scheduler belongs to this review, including its ignore-all
			// profile. Replaying an earlier review must not opt a Mac in.
			optIn := strings.TrimSuffix(audio, "}") + `,"settings":{"updateWithoutLogin":true}}`
			background := decodePatcherHTTP[thirdpartypatcher.AppAutoPatchPreview](t, post(previewPath, optIn, admitted.Secret), 200)
			if background.Preferences.SHA256 == preview.Preferences.SHA256 || background.TitlePreferencesSHA256 == preview.TitlePreferencesSHA256 || background.ContentSHA256 == preview.ContentSHA256 {
				t.Fatal("the scheduler did not change both profiles and the review")
			}
			scheduled := write(`{`+target+`,"effect":"include","review":`+optIn+`,"contentSha256":"`+background.ContentSHA256+`"}`, 200)
			needsReview(false)
			current := decodePatcherHTTP[thirdpartypatcher.AssignmentSnapshot](t, settingRequest(http.MethodGet, path, "", "", &owner), 200)
			if len(current.Assignments) != 1 || !current.Assignments[0].DeliveryReady {
				t.Fatalf("missing scheduler assignment: %+v", current.Assignments)
			}
			if settings, err := json.Marshal(current.Assignments[0].Settings); err != nil || string(settings) != `{"updateWithoutLogin":true}` {
				t.Fatalf("lost the scheduler setting on replay: %s, %v", settings, err)
			}
			write(withdraw(target, scheduled), 200)

			// A mixed-case bundle must survive preview, publication and replay.
			browser := uuid.NewString()
			if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_package_catalogue_items(id,display_name,installer_identifier,publisher_team_id,target_bundle_identifier,target_version_field,created_by_user_id,created_at,delivery_route,patcher_label)
 VALUES($1,'Fixture Browser','com.example.browser.pkg','EQHXZ8M8AV','com.google.Chrome','CFBundleShortVersionString',$2,clock_timestamp(),'patcher','googlechromepkg')`, browser, owner.Session.UserID); err != nil {
				t.Fatal(err)
			}
			both := strings.TrimSuffix(audio, `]}`) + `,{"itemId":"` + browser + `","patcherLabel":"googlechromepkg"}]}`
			pair := decodePatcherHTTP[thirdpartypatcher.AppAutoPatchPreview](t, post(previewPath, both, admitted.Secret), 200)
			if len(pair.Titles) != 2 || pair.Titles[1].TargetBundleIdentifier != "com.google.Chrome" || pair.TitlePreferencesSHA256 == preview.TitlePreferencesSHA256 {
				t.Fatalf("wrong two-title preview: %+v", pair)
			}
			assigned := write(`{`+target+`,"effect":"include","review":`+both+`,"contentSha256":"`+pair.ContentSHA256+`"}`, 200)
			needsReview(false)
			var raw []byte
			if err := pool.QueryRow(ctx, `SELECT p.title_preferences_profile FROM third_party_patcher_rollout_assignments a
 JOIN third_party_patcher_profile_publications p ON p.definition_revision_id=a.definition_revision_id AND p.reviewed_content_sha256=a.reviewed_content_sha256
 WHERE a.id=$1 AND a.definition_revision_id=$2 AND sha256(p.title_preferences_profile)=decode($3,'hex')`, assigned, exact, pair.TitlePreferencesSHA256).Scan(&raw); err != nil {
				t.Fatal(err)
			}
			var profile struct {
				PayloadContent []struct{ OptionalLabels []string }
			}
			if err := plist.Unmarshal(raw, &profile); err != nil || len(profile.PayloadContent) == 0 || !slices.Equal(profile.PayloadContent[0].OptionalLabels, []string{"audacity3", "googlechromepkg"}) {
				t.Fatalf("wrong published labels: %+v, %v", profile, err)
			}
			write(withdraw(target, assigned), 200)
		})

		t.Run("AssignmentsIncludeMacNames", func(t *testing.T) {
			enrolment := `"targetKind":"enrolment","targetId":"` + selected[0].String() + `"`
			direct := `{` + enrolment + `,"effect":"include","review":` + valid + `,"contentSha256":"` + got.ContentSHA256 + `"}`
			directID := write(direct, 200)
			groupID := write(include, 200)

			unnamed := decodePatcherHTTP[thirdpartypatcher.AssignmentSnapshot](t, settingRequest(http.MethodGet, path, "", "", &owner), 200)
			if len(unnamed.Assignments) != 2 || len(unnamed.Macs) != 2 {
				t.Fatalf("unexpected snapshot without names: %+v", unnamed)
			}
			for _, a := range unnamed.Assignments {
				if a.TargetKind == "enrolment" && a.Name != "" {
					t.Fatalf("unnamed direct assignment got name %q", a.Name)
				}
			}
			for _, mac := range unnamed.Macs {
				if mac.DeviceName != "" {
					t.Fatalf("unnamed scope Mac %s got name %q", mac.EnrolmentID, mac.DeviceName)
				}
			}

			seedName := func(enrolmentID uuid.UUID, name string) {
				t.Helper()
				commandID, queueID := uuid.New(), uuid.New()
				if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at)
 VALUES($1,$2,'DeviceInformation','command',clock_timestamp()+interval '1 hour')`, commandID, uuid.NewString()); err != nil {
					t.Fatal(err)
				}
				if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state,sent_at)
 VALUES($1,$2,$3,1,'acknowledged',clock_timestamp())`, queueID, enrolmentID, commandID); err != nil {
					t.Fatal(err)
				}
				if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_command_results(queue_id,enrolment_id,command_id,status,raw_payload,received_at)
 VALUES($1,$2,$3,'Acknowledged','result',clock_timestamp())`, queueID, enrolmentID, commandID); err != nil {
					t.Fatal(err)
				}
				if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_inventory_facts(enrolment_id,command_id,request_type,path,value,observed_at)
 VALUES($1,$2,'DeviceInformation','DeviceInformation/QueryResponses/DeviceName',to_jsonb($3::text),clock_timestamp())`, enrolmentID, commandID, name); err != nil {
					t.Fatal(err)
				}
			}
			wantNames := map[string]string{
				selected[0].String(): "Direct Fixture Mac",
				selected[1].String(): "Scoped Fixture Mac",
			}
			for idText, name := range wantNames {
				seedName(uuid.MustParse(idText), name)
			}

			named := decodePatcherHTTP[thirdpartypatcher.AssignmentSnapshot](t, settingRequest(http.MethodGet, path, "", "", &owner), 200)
			if len(named.Assignments) != 2 || len(named.Macs) != 2 {
				t.Fatalf("unexpected named snapshot: %+v", named)
			}
			seenDirect := false
			for _, a := range named.Assignments {
				if a.TargetKind == "enrolment" && a.TargetID == selected[0].String() {
					seenDirect = true
					if a.Name != wantNames[selected[0].String()] {
						t.Fatalf("direct Mac assignment name = %q, want %q", a.Name, wantNames[selected[0].String()])
					}
				}
				if a.TargetKind == "group" && a.Name != "Preview fixture group" {
					t.Fatalf("group assignment name = %q, want Preview fixture group", a.Name)
				}
			}
			if !seenDirect {
				t.Fatalf("missing direct Mac assignment in %+v", named.Assignments)
			}
			seenMacs := map[string]string{}
			for _, mac := range named.Macs {
				seenMacs[mac.EnrolmentID] = mac.DeviceName
			}
			for idText, wantName := range wantNames {
				if seenMacs[idText] != wantName {
					t.Fatalf("scope Mac %s deviceName = %q, want %q (all %v)", idText, seenMacs[idText], wantName, seenMacs)
				}
			}

			deviceStatus := decodePatcherHTTP[thirdpartypatcher.DeviceStatus](t, settingRequest(http.MethodGet, "/api/v1/mdm/enrolments/"+selected[0].String()+"/app-auto-patch", "", "", &owner), 200)
			if deviceStatus.DeviceName != wantNames[selected[0].String()] {
				t.Fatalf("device status deviceName = %q, want %q", deviceStatus.DeviceName, wantNames[selected[0].String()])
			}

			write(withdraw(enrolment, directID), 200)
			write(withdraw(target, groupID), 200)
		})
	})
}

// The current group contains a direct Mac enrolment, an iPad and a correlated
// Mac. A former member and an unassigned Mac both remain active but out of scope.
func seedAppAutoPatchPreviewGroup(t *testing.T, h *testdb.Harness, actor string) (uuid.UUID, []uuid.UUID) {
	t.Helper()
	ctx := t.Context()
	group, selected, correlated, former, unassigned, ipad := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	if err := store.WithTx(ctx, h.MigrationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		for _, device := range []struct {
			id              uuid.UUID
			platform, model string
			os              string
		}{
			{selected, "macos", "Mac", "macOS"}, {correlated, "macos", "Mac", "macOS"},
			{former, "macos", "Mac", "macOS"}, {unassigned, "macos", "Mac", "macOS"}, {ipad, "ios", "iPad", "iOS"},
		} {
			channel := "preview-fixture-" + device.id.String()
			if _, err := tx.Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation)
 VALUES($1,$2,$3,$4,'26.0',gen_random_uuid())`, channel, device.platform, device.model, device.os); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex)
 VALUES($1,$2,$2,'device',true,1,'topic','magic','aa')`, device.id, channel); err != nil {
				return err
			}
		}
		const groupName = "Preview fixture group"
		if _, err := tx.Exec(ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
 VALUES($1,$2,2,$3,clock_timestamp(),clock_timestamp())`, group, groupName, actor); err != nil {
			return err
		}
		for i, ids := range [][]uuid.UUID{{former}, {selected, ipad}} {
			revision := i + 1
			digest := sha256.Sum256([]byte(ids[0].String()))
			if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at,previous_revision)
 VALUES($1,$2,$3,$4,$5,clock_timestamp(),NULLIF($2::bigint-1,0))`, group, revision, groupName, digest[:], actor); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `SELECT end_device_group_memberships($1,$2,NULL,NULL)`, group, revision); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id)
 SELECT $1,$2,unnest($3::uuid[])`, group, revision, ids); err != nil {
				return err
			}
		}
		endpoint := uuid.New()
		if _, err := tx.Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix)
 VALUES($1,'Preview fixture Mac','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, endpoint, actor); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,2,$2)`, group, endpoint); err != nil {
			return err
		}
		digest := sha256.Sum256([]byte(`{}`))
		_, err := tx.Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)
 VALUES($1,$2,$3,'verified','verified','{}',$4,clock_timestamp())`, uuid.New(), "preview-fixture-"+correlated.String(), endpoint, digest[:])
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return group, []uuid.UUID{selected, correlated}
}
