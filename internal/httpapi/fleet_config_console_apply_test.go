package httpapi

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

// The person who reviewed a plan from Git applies exactly it with their own
// session, and the ledger and audit log name that one actor.
func TestConsoleAppliesTheReviewedGitPlan(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	pool := f.h.ApplicationPool()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	source := &gitGroupsSource{commit: strings.Repeat("a", 40), files: map[string]string{
		"base/groups.json": "[" + gitGroup("macs", "Macs", "arm64") + "]", "environments/preprod/groups.json": "[]", "environments/prod/groups.json": "[]",
	}}
	for key, value := range map[string]string{"fleet.git.repository": `"example/config"`, "fleet.git.environment": `"prod"`} {
		_, err := pool.Exec(f.ctx, `INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at) VALUES($1,$2::jsonb,1,$3,$4,now())`, key, value, f.owner.UserID, uuid.New())
		must(err)
	}
	as := func(session auth.Session) {
		f.router = f.composeWith(false, func(config *RouterConfig) {
			config.FleetConfig.gitTransport = source
			config.FleetConfigApply.Service.UseProfileAssignments(layercompose.NewAuthoring(pool, nil, nil))
			config.FleetConfig.Sessions = ownerWaveTwoSessionsStub{session: session}
			config.APITokens = &APITokenRoutesConfig{Sessions: ownerWaveTwoSessionsStub{session: session}, Service: f.tokens, ExpectedOrigin: "https://console.example.test"}
		})
	}
	cookie := func(fill byte, size uint64) string {
		return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{fill}, int(size))) // #nosec G115 -- small fixed test size.
	}
	sessionCookie, csrf := cookie(1, browserauth.BrowserAuthGeneralSessionTokenBytes), cookie(2, browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)
	browser := func(r *http.Request) {
		r.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: sessionCookie, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		r.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Path: "/", Secure: true, SameSite: http.SameSiteStrictMode}) // #nosec G124 -- the double-submit cookie is browser-readable.
		r.Header.Set("X-CSRF-Token", csrf)
		r.Header.Set("Origin", "https://console.example.test")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("Sec-Fetch-Mode", "cors")
	}
	// plan returns the body the console sends back: the reviewed bytes and digests.
	plan := func() (body []byte, planDigest string) {
		t.Helper()
		response := f.post("plan", f.plan.Secret, "", []byte(`{"source":"connection"}`), nil)
		var planned struct {
			Bundle map[string]json.RawMessage `json:"bundle"`
			Plan   struct {
				PlanDigest     string `json:"planDigest"`
				BundleDigest   string `json:"bundleDigest"`
				SourceRevision string `json:"sourceRevision"`
				ExpiresAt      string `json:"expiresAt"`
			} `json:"plan"`
		}
		if response.Code != http.StatusOK {
			t.Fatalf("plan=%d %s", response.Code, response.Body)
		}
		must(json.Unmarshal(response.Body.Bytes(), &planned))
		body, err := json.Marshal(map[string]any{"root": planned.Bundle["root"], "files": planned.Bundle["files"], "planDigest": planned.Plan.PlanDigest, "bundleDigest": planned.Plan.BundleDigest, "sourceRevision": planned.Plan.SourceRevision, "expiresAt": planned.Plan.ExpiresAt})
		must(err)
		return body, planned.Plan.PlanDigest
	}
	apply := func(key string, body []byte) *httptest.ResponseRecorder {
		t.Helper()
		// Not f.post: an unserved route must fail on its status, not its headers.
		request := httptest.NewRequest(http.MethodPost, "https://console.example.test/api/v1/fleet-config/git-apply", bytes.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Idempotency-Key", key)
		browser(request)
		response := httptest.NewRecorder()
		f.router.ServeHTTP(response, request)
		if response.Code == http.StatusOK && response.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("cacheable apply response")
		}
		return response
	}
	refusedUnchanged := func(response func() *httptest.ResponseRecorder, status int, code string) {
		t.Helper()
		before := f.witness("")
		requireApplyError(t, response(), status, code)
		if after := f.witness(""); after != before {
			t.Fatal("a refused apply changed stored state")
		}
	}

	as(f.owner)
	// A bundle the server did not compare is refused, however consistent its
	// digests: altered bytes and an altered commit, before and after a comparison.
	handMade := func(reviewed []byte, alter func(*fleetconfig.PlanRequest)) []byte {
		t.Helper()
		var bundle fleetconfig.PlanRequest
		must(json.Unmarshal(reviewed, &bundle))
		alter(&bundle)
		return applyBody(bundle, f.planOf(bundle))
	}
	content := func(file fleetconfig.TransportFile) []byte {
		t.Helper()
		raw, err := base64.StdEncoding.DecodeString(file.ContentBase64)
		must(err)
		return raw
	}
	alteredBytes := func(bundle *fleetconfig.PlanRequest) {
		t.Helper()
		for i, file := range bundle.Files {
			original := content(file)
			altered := bytes.Replace(original, []byte("Macs"), []byte("Maks"), 1)
			if bytes.Equal(altered, original) {
				continue
			}
			before, after := sha256.Sum256(original), sha256.Sum256(altered)
			root := bytes.Replace(content(bundle.Root), []byte(hex.EncodeToString(before[:])), []byte(hex.EncodeToString(after[:])), 1)
			bundle.Root.ContentBase64 = base64.StdEncoding.EncodeToString(root)
			bundle.Files[i].ContentBase64 = base64.StdEncoding.EncodeToString(altered)
			return
		}
		t.Fatal("no file to alter")
	}
	alteredCommit := func(bundle *fleetconfig.PlanRequest) {
		root := bytes.Replace(content(bundle.Root), []byte(source.commit), []byte(strings.Repeat("c", 40)), 1)
		bundle.Root.ContentBase64 = base64.StdEncoding.EncodeToString(root)
	}
	body, _ := plan()
	for name, alter := range map[string]func(*fleetconfig.PlanRequest){"console-apply-bytes-0001": alteredBytes, "console-apply-commit-001": alteredCommit} {
		forged := handMade(body, alter)
		refusedUnchanged(func() *httptest.ResponseRecorder { return apply(name, forged) }, http.StatusConflict, "stale-plan")
	}
	_, err := f.h.MigrationPool().Exec(f.ctx, `DELETE FROM fleet_config_git_refresh`)
	must(err)
	refusedUnchanged(func() *httptest.ResponseRecorder { return apply("console-apply-none-0001", body) }, http.StatusConflict, "stale-plan")
	body, _ = plan()
	// Another environment or branch is another comparison.
	_, err = pool.Exec(f.ctx, `UPDATE runtime_settings SET value='"preprod"'::jsonb WHERE key='fleet.git.environment'`)
	must(err)
	refusedUnchanged(func() *httptest.ResponseRecorder { return apply("console-apply-moved-001", body) }, http.StatusConflict, "stale-plan")
	_, err = pool.Exec(f.ctx, `UPDATE runtime_settings SET value='"prod"'::jsonb WHERE key='fleet.git.environment'`)
	must(err)
	// A newer comparison outdates the reviewed plan.
	outdated := body
	source.commit = strings.Repeat("d", 40)
	body, digest := plan()
	refusedUnchanged(func() *httptest.ResponseRecorder { return apply("console-apply-old-00001", outdated) }, http.StatusConflict, "stale-plan")

	for _, role := range []authz.Role{authz.Operator, authz.Auditor} {
		as(seedAPITokenBrowserSession(f.ctx, t, f.h, role))
		refusedUnchanged(func() *httptest.ResponseRecorder { return apply("console-apply-role-0001", body) }, http.StatusForbidden, "forbidden")
	}
	stale := seedAPITokenBrowserSession(f.ctx, t, f.h, authz.Admin)
	_, err = f.h.MigrationPool().Exec(f.ctx, `UPDATE sessions SET fresh_at=fresh_at-$2::interval WHERE id=$1`, stale.ID, (2 * authz.FreshnessWindow).String())
	must(err)
	as(stale)
	refusedUnchanged(func() *httptest.ResponseRecorder { return apply("console-apply-stale-0001", body) }, http.StatusForbidden, "step-up-required")

	as(f.owner)
	// A digest the person did not review is not applied.
	refusedUnchanged(func() *httptest.ResponseRecorder {
		return apply("console-apply-digest-001", bytes.Replace(body, []byte(digest), []byte(strings.Repeat("0", 64)), 1))
	}, http.StatusConflict, "stale-plan")
	// The token tool's route takes no browser, and this one no apply token.
	requireApplyError(t, f.post("apply", "", "console-apply-wrong-0001", body, browser), http.StatusForbidden, "forbidden")
	if response := f.post("git-apply", f.apply.Secret, "console-apply-wrong-0002", body, nil); response.Code != http.StatusUnauthorized && response.Code != http.StatusForbidden {
		t.Fatalf("apply token on the console route = %d %s", response.Code, response.Body)
	}

	admin := seedAPITokenBrowserSession(f.ctx, t, f.h, authz.Admin)
	as(admin)
	// Another site's request is refused.
	refusedUnchanged(func() *httptest.ResponseRecorder {
		return f.post("git-apply", "", "console-apply-site-00001", body, func(r *http.Request) {
			browser(r)
			r.Header.Set("Origin", "https://elsewhere.example.test")
			r.Header.Set("Sec-Fetch-Site", "cross-site")
		})
	}, http.StatusBadRequest, "invalid-request")
	// A Brewfile is published with an apply token, never from the console.
	brewfile := f.bundle(fleetconfig.Scope{Mode: "complete"}, applyResource{"Brewfile", "console-tools", nil})
	refusedUnchanged(func() *httptest.ResponseRecorder {
		return apply("console-apply-brewfile-1", applyBody(brewfile, fleetconfig.Plan{PlanDigest: strings.Repeat("1", 64), BundleDigest: strings.Repeat("2", 64), SourceRevision: source.commit, ExpiresAt: "2099-01-01T00:00:00.000000Z"}))
	}, http.StatusUnprocessableEntity, "unrepresentable-resource")
	response := apply("console-apply-0001", body)
	if response.Code != http.StatusOK {
		t.Fatalf("apply=%d %s", response.Code, response.Body)
	}
	var receipt map[string]any
	must(json.Unmarshal(response.Body.Bytes(), &receipt))
	if receipt["userId"] != admin.UserID || receipt["sessionId"] != admin.ID || receipt["tokenId"] != nil || receipt["tokenScope"] != nil || receipt["sourceRevision"] != source.commit || receipt["planDigest"] != digest {
		t.Fatalf("receipt=%v", receipt)
	}
	var groups, receipts, events int
	must(pool.QueryRow(f.ctx, `SELECT count(*) FROM device_groups WHERE name='Macs'`).Scan(&groups))
	must(pool.QueryRow(f.ctx, `SELECT count(*) FROM fleet_config_apply_receipts WHERE session_id=$1 AND minted_by_user_id=$2 AND token_id IS NULL AND token_scope IS NULL`, admin.ID, admin.UserID).Scan(&receipts))
	must(pool.QueryRow(f.ctx, `SELECT count(*) FROM audit_events WHERE event_type='fleet-config.resource.applied' AND actor_user_id=$1 AND data->>'actorKind'='user' AND data->>'sessionId'=$2 AND data->>'sourceRevision'=$3 AND data->>'planDigest'=$4 AND NOT data ? 'tokenId'`, admin.UserID, admin.ID, source.commit, digest).Scan(&events))
	if groups != 1 || receipts != 1 || events != 1 {
		t.Fatalf("groups=%d receipts=%d events=%d", groups, receipts, events)
	}
	if replay := apply("console-apply-0001", body); replay.Code != http.StatusOK || replay.Header().Get("Idempotency-Replayed") != "true" || !bytes.Equal(replay.Body.Bytes(), response.Body.Bytes()) {
		t.Fatalf("replay=%d %s", replay.Code, replay.Body)
	}
	refusedUnchanged(func() *httptest.ResponseRecorder { return apply("console-apply-0002", body) }, http.StatusConflict, "stale-plan")
	// A request key names one request.
	other := bytes.Replace(body, []byte(digest), []byte(strings.Repeat("0", 64)), 1)
	refusedUnchanged(func() *httptest.ResponseRecorder { return apply("console-apply-0001", other) }, http.StatusConflict, "idempotency-conflict")

	// The database holds each receipt to exactly one actor.
	for _, change := range []string{
		`UPDATE fleet_config_apply_receipts SET session_id=NULL`,
		`UPDATE fleet_config_apply_receipts SET token_id=(SELECT id FROM api_tokens LIMIT 1),token_scope='fleet-config:apply'`,
	} {
		if _, err := f.h.MigrationPool().Exec(f.ctx, change); err == nil || !strings.Contains(err.Error(), "fleet_config_apply_receipts_actor_check") {
			t.Fatalf("%s: err=%v", change, err)
		}
	}

	// An Owner's agent credential applies the same way and is named as a token.
	source.commit = strings.Repeat("b", 40)
	source.files["base/groups.json"] = "[" + gitGroup("macs", "Renamed Macs", "arm64") + "," + gitGroup("lab", "Lab", "arm64") + "]"
	as(f.owner)
	body, _ = plan()
	// A credential without the agent scope cannot use the console's route.
	planOnly := f.post("git-apply", f.plan.Secret, "console-apply-agent-no-1", body, nil)
	if planOnly.Code != http.StatusUnauthorized && planOnly.Code != http.StatusForbidden {
		t.Fatalf("a plan token applied from the console route: %d %s", planOnly.Code, planOnly.Body)
	}
	agent, err := f.tokens.Mint(f.ctx, f.owner, apitoken.MintInput{Name: "agent", Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().Add(time.Hour)})
	must(err)
	response = f.post("git-apply", agent.Secret, "console-apply-agent-0001", body, nil)
	if response.Code != http.StatusOK {
		t.Fatalf("agent apply=%d %s", response.Code, response.Body)
	}
	must(pool.QueryRow(f.ctx, `SELECT count(*) FROM fleet_config_apply_receipts WHERE token_scope='agent:operations' AND token_id IS NOT NULL AND session_id IS NULL`).Scan(&receipts))
	must(pool.QueryRow(f.ctx, `SELECT count(*) FROM audit_events WHERE event_type='fleet-config.resource.applied' AND data->>'tokenScope'='agent:operations' AND data->>'sourceRevision'=$1`, source.commit).Scan(&events))
	if receipts != 1 || events != 2 {
		t.Fatalf("agent receipts=%d events=%d", receipts, events)
	}
	// A person's apply also sets a static group's layer priority, under their
	// session.
	source.commit = strings.Repeat("e", 40)
	source.files["base/static-groups.json"] = `[{"apiVersion":"config.brewmdm.io/v2","kind":"StaticGroup","key":"studio","desiredState":"present","spec":{"name":"Studio","layerPriority":20,"serialNumbers":["EXAMPLE-WAIT-1"]}}]`
	as(admin)
	body, _ = plan()
	response = apply("console-apply-static-01", body)
	if response.Code != http.StatusOK {
		t.Fatalf("static apply=%d %s", response.Code, response.Body)
	}
	var priorities int
	must(pool.QueryRow(f.ctx, `SELECT count(*) FROM mdm_layer_group_priority_revisions WHERE priority=20 AND actor_user_id=$1 AND actor_session_id=$2 AND agent_use_id IS NULL`, admin.UserID, admin.ID).Scan(&priorities))
	if priorities != 1 {
		t.Fatal("the priority is not attributed to the person's session")
	}
}
