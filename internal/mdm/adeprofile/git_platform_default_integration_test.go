package adeprofile_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/brewfile"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adeprofile"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
)

const secondOwnerSession = 41

type gitDefaults struct{ definitions, defaults string }

func (g *gitDefaults) RoundTrip(r *http.Request) (*http.Response, error) {
	status, body := http.StatusNotFound, ""
	switch strings.TrimPrefix(r.URL.Path, "/repos/example/config/") {
	case "commits/main":
		status, body = http.StatusOK, strings.Repeat("a", 40)
	case "contents/base/groups.json", "contents/environments/preprod/groups.json", "contents/environments/prod/groups.json":
		status, body = http.StatusOK, "[]"
	case "contents/base/ade-definitions.json":
		status, body = http.StatusOK, g.definitions
	case "contents/base/platform-defaults.json":
		status, body = http.StatusOK, g.defaults
	}
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
}

// A platform defaults file names an ADE definition by its Git key. The default
// follows once Apple has published that definition, and the console then leaves
// it to Git.
func TestGitPlanSetsPlatformDefaults(t *testing.T) {
	t.Parallel()
	var tokens *apitoken.Service
	var writer *adeprofile.Service
	source := &gitDefaults{
		definitions: "[" + gitDefinition("a-office", "Office Macs", "FileVault") + "]",
		defaults:    `[{"apiVersion":"config.brewmdm.io/v2","kind":"PlatformDefault","key":"mac-default","desiredState":"present","spec":{"platform":"macos","definition":"a-office"}}]`,
	}
	c := newConsoleWithRoutes(t, func(c *console, config *httpapi.RouterConfig) {
		var err error
		if tokens, err = apitoken.NewService(c.h.ApplicationPool()); err != nil {
			t.Fatal(err)
		}
		config.APITokens = &httpapi.APITokenRoutesConfig{Sessions: auth.NewStore(c.h.ApplicationPool()), Service: tokens, ExpectedOrigin: consoleOrigin}
		writer = config.ADEProfiles.Service.(*adeprofile.Service)
		reader, err := fleetconfig.NewService(c.h.ApplicationPool(), fleetconfig.Limits{MaximumTargets: 100})
		if err != nil {
			t.Fatal(err)
		}
		config.FleetConfig = &httpapi.FleetConfigRoutesConfig{Tokens: tokens, Sessions: auth.NewStore(c.h.ApplicationPool()), Service: reader, ExpectedOrigin: consoleOrigin}
		config.FleetConfig.UseGitTransport(source)
	})
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ctx, pool := t.Context(), c.h.ApplicationPool()
	c.seed(`UPDATE sessions SET fresh_at=clock_timestamp() WHERE user_id=$1`, c.owner)
	mint, err := json.Marshal(map[string]any{"name": "fleet apply", "scopes": []apitoken.Scope{apitoken.FleetConfigApply}, "expiresAt": time.Now().UTC().Add(time.Hour).Format(time.RFC3339)})
	must(err)
	secret := decode[apitoken.Minted](c, c.request(ownerSession, http.MethodPost, "/api/v1/access/api-tokens", string(mint)), http.StatusCreated).Secret
	c.seed(`UPDATE brewmdm_instance_identity SET public_origin=$1 WHERE singleton`, consoleOrigin)
	c.saveContact("fleet.git.repository", json.RawMessage(`"example/config"`), 0)
	c.saveContact("fleet.git.environment", json.RawMessage(`"preprod"`), 0)

	limits := fleetconfig.Limits{MaximumTargets: 100}
	planner, err := fleetconfig.NewService(pool, limits)
	must(err)
	display, err := adminapi.LimitsV1()
	must(err)
	material := sha256.Sum256([]byte("Git platform default fixture"))
	keys, err := policy.NewStaticWrappingKeyProvider(1, material[:])
	must(err)
	appender := audit.NewPostgresAppender()
	applier, err := fleetconfig.NewApplyService(pool, limits, tokens,
		groups.NewService(pool, groups.Limits{PageItems: 50, CursorUTF8Bytes: 1024, ResponseBytes: 1 << 20, NameUTF8Bytes: display.DeviceGroupNameUTF8Bytes, DescriptionUTF8Bytes: display.DeviceGroupDescriptionUTF8Bytes, MaximumTargets: 100}),
		brewfile.NewService(pool, nil), policy.NewService(pool, keys, appender), appender)
	must(err)
	applier.UseADEDefinitions(writer)

	person := func(cookie byte) auth.Session {
		t.Helper()
		session, err := auth.NewStore(pool).AuthorizeSession(ctx,
			marker(cookie, int(browserauth.BrowserAuthGeneralSessionTokenBytes)),
			marker(cookie+1, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)), auth.GeneralSession)
		must(err)
		return session
	}
	owner, admin := person(ownerSession), person(adminSession)
	c.seed(`UPDATE sessions SET fresh_at=clock_timestamp() WHERE user_id=$1`, admin.UserID)
	adminSecret := decode[apitoken.Minted](c, c.request(adminSession, http.MethodPost, "/api/v1/access/api-tokens", string(mint)), http.StatusCreated).Secret

	planToken := func(cookie byte) string {
		t.Helper()
		body, err := json.Marshal(map[string]any{"name": "fleet plan", "scopes": []apitoken.Scope{apitoken.FleetConfigPlan}, "expiresAt": time.Now().UTC().Add(time.Hour).Format(time.RFC3339)})
		must(err)
		return decode[apitoken.Minted](c, c.request(cookie, http.MethodPost, "/api/v1/access/api-tokens", string(body)), http.StatusCreated).Secret
	}
	routePlan := func(token string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, consoleOrigin+"/api/v1/fleet-config/plan", strings.NewReader(`{"source":"connection"}`))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		c.router.ServeHTTP(response, request)
		return response
	}
	plan := func(want string) fleetconfig.GitPlan {
		t.Helper()
		planned, err := planner.PlanGitConnection(ctx, &owner, source, nil)
		must(err)
		var got []string
		for _, entry := range planned.Plan.Entries {
			got = append(got, entry.Key+"="+entry.Action)
		}
		for _, note := range planned.ADEDefinitions {
			got = append(got, note.Key+":"+note.State)
		}
		if strings.Join(got, " ") != want {
			t.Fatalf("plan = %v, want %q", got, want)
		}
		return planned
	}
	applied := 0
	applyWith := func(token string, planned fleetconfig.GitPlan) error {
		applied++
		_, err := applier.Apply(ctx, token, fmt.Sprintf("git-default-apply-%04d", applied), fleetconfig.ApplyRequest{
			Bundle: planned.Bundle, PlanDigest: planned.Plan.PlanDigest, BundleDigest: planned.Plan.BundleDigest, SourceRevision: planned.Plan.SourceRevision, ExpiresAt: planned.Plan.ExpiresAt})
		return err
	}
	apply := func(planned fleetconfig.GitPlan) {
		t.Helper()
		must(applyWith(secret, planned))
	}
	defaults := func() int {
		t.Helper()
		var n int
		must(pool.QueryRow(ctx, `SELECT count(*) FROM mdm_ade_profile_defaults`).Scan(&n))
		return n
	}
	console := func(person auth.Session, planned fleetconfig.GitPlan) error {
		applied++
		_, err := applier.ApplyConsole(ctx, person, fmt.Sprintf("git-default-apply-%04d", applied), fleetconfig.ApplyRequest{
			Bundle: planned.Bundle, PlanDigest: planned.Plan.PlanDigest, BundleDigest: planned.Plan.BundleDigest, SourceRevision: planned.Plan.SourceRevision, ExpiresAt: planned.Plan.ExpiresAt})
		return err
	}
	// Losing administrative authority blocks both an existing token and its issuer's session.
	const formerSession = byte(0x71)
	formerID := c.user(formerSession, "admin")
	former := person(formerSession)
	c.seed(`UPDATE sessions SET fresh_at=clock_timestamp() WHERE user_id=$1`, formerID)
	formerSecret := decode[apitoken.Minted](c, c.request(formerSession, http.MethodPost, "/api/v1/access/api-tokens", string(mint)), http.StatusCreated).Secret
	c.seed(`UPDATE access_assignments SET role='operator' WHERE user_id=$1`, formerID)
	refuseFormer := func(planned fleetconfig.GitPlan) {
		t.Helper()
		if err := applyWith(formerSecret, planned); !errors.Is(err, apitoken.ErrUnauthorized) && !errors.Is(err, apitoken.ErrForbidden) {
			t.Fatalf("demoted issuer's token apply = %v", err)
		}
		if err := console(former, planned); !errors.Is(err, fleetconfig.ErrForbidden) {
			t.Fatalf("demoted issuer's console apply = %v", err)
		}
	}

	apply(plan("a-office=create mac-default:default-waiting"))
	c.run(true)
	// Admins may plan the same defaults in the console and by token.
	planned := plan("a-office=noop mac-default=adopt")
	if _, err := planner.PlanGitConnection(ctx, &admin, source, nil); err != nil {
		t.Fatalf("Admin plan of a platform default = %v", err)
	}
	if refuseFormer(planned); defaults() != 0 {
		t.Fatalf("a refused apply left %d defaults", defaults())
	}

	// The plan route names the person who issued its token.
	if response := routePlan(planToken(ownerSession)); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "mac-default") {
		t.Fatalf("plan with an Owner's token = %d %s", response.Code, response.Body)
	}
	if response := routePlan(planToken(adminSession)); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "mac-default") {
		t.Fatalf("plan with an Admin's token = %d %s", response.Code, response.Body)
	}

	// Adoption of an existing default also rechecks the issuer.
	ownership := func() string {
		t.Helper()
		var state string
		must(pool.QueryRow(ctx, `SELECT coalesce((SELECT o.state FROM fleet_config_resource_keys k
JOIN fleet_config_resource_ownership o USING(resource_key) WHERE k.resource_class='platform_default'),'')`).Scan(&state))
		return state
	}
	published := decode[struct {
		Profiles []struct {
			ID string `json:"id"`
		} `json:"profiles"`
	}](c, c.request(ownerSession, http.MethodGet, "/api/v1/mdm/ade-profiles", ""), http.StatusOK).Profiles
	if len(published) != 1 {
		t.Fatalf("published profiles = %+v", published)
	}
	decode[adeprofile.DefaultSelection](c, c.request(ownerSession, http.MethodPost, "/api/v1/mdm/ade-profile-defaults/macos", `{"profileId":"`+published[0].ID+`"}`), http.StatusOK)
	inForce := plan("a-office=noop mac-default=adopt")
	if refuseFormer(inForce); ownership() != "" {
		t.Fatalf("ownership after a refused adoption = %q", ownership())
	}

	// The reviewed plan is stale once another profile is the default, even one
	// with the same name.
	choose := func(profile string) {
		t.Helper()
		c.seed(`INSERT INTO mdm_ade_profiles SELECT (jsonb_populate_record(p, jsonb_build_object('profile_uuid',$1::text))).*
FROM mdm_ade_profiles p WHERE p.profile_uuid NOT LIKE 'SYNTHETIC-COPY-%' LIMIT 1 ON CONFLICT DO NOTHING`, profile)
		c.seed(`INSERT INTO mdm_ade_profile_defaults(server_id,platform,profile_uuid) VALUES($1,'macos',$2)
ON CONFLICT(server_id,platform) DO UPDATE SET profile_uuid=EXCLUDED.profile_uuid`, fixtureServer, profile)
	}
	choose("SYNTHETIC-COPY-1")
	reviewed := plan("a-office=noop mac-default=adopt")
	choose("SYNTHETIC-COPY-2")
	wantStale := func(reviewed fleetconfig.GitPlan, what string) {
		t.Helper()
		var stale fleetconfig.Error
		if err := applyWith(secret, reviewed); !errors.As(err, &stale) || stale.Code != "stale-plan" {
			t.Fatalf("apply after %s = %v, want stale-plan", what, err)
		}
	}
	wantStale(reviewed, "the default changed")

	// It is stale too once the definition has published another profile, even
	// one that reads the same.
	reviewed = plan("a-office=noop mac-default=adopt")
	choose("SYNTHETIC-COPY-3")
	choose("SYNTHETIC-COPY-2")
	change := uuid.New()
	c.seed(`INSERT INTO mdm_ade_profile_changes SELECT (jsonb_populate_record(c, jsonb_build_object('id',$1::text,'profile_uuid','SYNTHETIC-COPY-3'))).*
FROM mdm_ade_profile_changes c JOIN fleet_config_ade_definitions d ON d.change_id=c.id`, change.String())
	c.seed(`UPDATE fleet_config_ade_definitions SET change_id=$1`, change)
	wantStale(reviewed, "the published profile changed")

	must(applyWith(adminSecret, plan("a-office=noop mac-default=adopt")))
	// The audit event of the change names the apply token that made it.
	var named int
	must(pool.QueryRow(ctx, `SELECT count(*) FROM audit_events e JOIN api_agent_domain_events d ON d.event_id=e.id
JOIN api_token_audit_events u ON u.id=d.use_event_id JOIN api_token_scopes s ON s.token_id=u.subject_token_id AND s.scope=$1
WHERE e.data->>'kind'='default-set'`, apitoken.FleetConfigApply).Scan(&named))
	if named != 1 {
		t.Fatalf("%d default changes name an apply token, want 1", named)
	}
	plan("a-office=noop mac-default=noop")

	// Git owns the default now. An Admin may correct drift.
	choose("SYNTHETIC-COPY-1")
	drifted := plan("a-office=noop mac-default=update")
	refuseFormer(drifted)
	inUse := func() string {
		t.Helper()
		var profile string
		must(pool.QueryRow(ctx, `SELECT profile_uuid FROM mdm_ade_profile_defaults WHERE platform='macos'`).Scan(&profile))
		return profile
	}
	if inUse() != "SYNTHETIC-COPY-1" {
		t.Fatalf("a refused apply changed the default to %s", inUse())
	}
	must(console(admin, drifted))
	if inUse() != "SYNTHETIC-COPY-3" {
		t.Fatalf("default after the Admin's console apply = %s", inUse())
	}

	// Only an active administrator can resume a suspended default.
	var resource string
	must(pool.QueryRow(ctx, `SELECT resource_id::text FROM fleet_config_resource_keys WHERE resource_class='platform_default'`).Scan(&resource))
	_, err = codeownership.NewService(pool).Suspend(ctx, codeownership.SuspendInput{UserID: owner.UserID, SessionID: owner.ID, Class: "platform_default", ResourceID: resource, Reason: "fixture"})
	must(err)
	suspended := plan("a-office=noop mac-default=noop")
	if refuseFormer(suspended); ownership() != "suspended" {
		t.Fatalf("ownership after a refused apply = %q", ownership())
	}
	if _, err := planner.PlanGitConnection(ctx, &admin, source, nil); err != nil {
		t.Fatalf("Admin plan over a suspension = %v", err)
	}
	must(console(admin, plan("a-office=noop mac-default=noop")))
	if ownership() != "code-owned" {
		t.Fatalf("ownership after an Admin's apply = %q", ownership())
	}

	// An unchanged apply ends the suspension too. A console change must not land
	// between its reading of the default and its taking of ownership.
	suspend := func() fleetconfig.GitPlan {
		t.Helper()
		_, err := codeownership.NewService(pool).Suspend(ctx, codeownership.SuspendInput{UserID: owner.UserID, SessionID: owner.ID, Class: "platform_default", ResourceID: resource, Reason: "fixture"})
		must(err)
		return plan("a-office=noop mac-default=noop")
	}
	waiting := func(count int, done func() bool) {
		t.Helper()
		for deadline := time.Now().Add(20 * time.Second); !done(); time.Sleep(20 * time.Millisecond) {
			var n int
			must(pool.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock'`).Scan(&n))
			if n >= count {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%d sessions wait for a lock, want %d", n, count)
			}
		}
	}
	// Another Owner changes the default while the apply is under way. The apply
	// holds its own issuer's row, so that person would wait anyway.
	c.user(secondOwnerSession, "owner")
	c.seed(`UPDATE sessions SET fresh_at=clock_timestamp()`)
	planned = suspend()
	held, err := pool.Begin(ctx)
	must(err)
	defer func() { _ = held.Rollback(context.Background()) }()
	_, err = held.Exec(ctx, `SELECT FROM policy_state FOR UPDATE`)
	must(err)
	results := make(chan error, 1)
	go func() { results <- applyWith(secret, planned) }()
	waiting(1, func() bool { return len(results) == 1 })
	cleared := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		cleared <- c.request(secondOwnerSession, http.MethodPost, "/api/v1/mdm/ade-profile-defaults/macos", `{"profileId":null}`)
	}()
	waiting(2, func() bool { return len(cleared) == 1 })
	must(held.Rollback(ctx))
	must(<-results)
	if response := <-cleared; response.Code != http.StatusConflict || defaults() != 1 || ownership() != "code-owned" {
		t.Fatalf("console clear during an apply = %d with %d defaults and ownership %q, want 409, one and code-owned", response.Code, defaults(), ownership())
	}
	// The person who applies makes the change. It waits for the apply too, and
	// neither ends in a deadlock.
	planned = suspend()
	lease, err := pool.Begin(ctx)
	must(err)
	defer func() { _ = lease.Rollback(context.Background()) }()
	_, err = lease.Exec(ctx, `SELECT singleton FROM group_protected_target_lease WHERE singleton FOR UPDATE`)
	must(err)
	go func() { results <- applyWith(secret, planned) }()
	waiting(1, func() bool { return len(results) == 1 })
	go func() {
		cleared <- c.request(ownerSession, http.MethodPost, "/api/v1/mdm/ade-profile-defaults/macos", `{"profileId":null}`)
	}()
	waiting(2, func() bool { return len(cleared) == 1 })
	must(lease.Rollback(ctx))
	if err := <-results; err != nil {
		t.Fatalf("apply during a console clear by the same person = %v", err)
	}
	if response := <-cleared; response.Code != http.StatusConflict || defaults() != 1 || ownership() != "code-owned" {
		t.Fatalf("console clear during the same person's apply = %d with %d defaults and ownership %q, want 409, one and code-owned", response.Code, defaults(), ownership())
	}
	// The console's change is already under way when the apply starts.
	planned = suspend()
	saving, err := pool.Begin(ctx)
	must(err)
	defer func() { _ = saving.Rollback(context.Background()) }()
	_, err = saving.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('brewmdm.ade-default/macos', 0))`)
	must(err)
	_, err = saving.Exec(ctx, `DELETE FROM mdm_ade_profile_defaults WHERE platform='macos'`)
	must(err)
	go func() { results <- applyWith(secret, planned) }()
	waiting(1, func() bool { return len(results) == 1 })
	must(saving.Commit(ctx))
	var conflict fleetconfig.Error
	if err := <-results; !errors.As(err, &conflict) || conflict.Code != "apply-conflict" || ownership() != "suspended" {
		t.Fatalf("apply during a console change = %v with ownership %q, want apply-conflict and suspended", err, ownership())
	}
	apply(plan("a-office=noop mac-default=update"))

	// Decoded here, not as adeprofile.Page, to read the wire form the console reads.
	type listed struct {
		Profiles []struct {
			IsDefault        bool `json:"isDefault"`
			DefaultOwnership *struct {
				State       string `json:"state"`
				ResourceKey string `json:"resourceKey"`
			} `json:"defaultOwnership"`
		} `json:"profiles"`
	}
	chosen := false
	for _, profile := range decode[listed](c, c.request(ownerSession, http.MethodGet, "/api/v1/mdm/ade-profiles", ""), http.StatusOK).Profiles {
		if profile.IsDefault {
			chosen = true
			if profile.DefaultOwnership == nil || profile.DefaultOwnership.State != "code-owned" || profile.DefaultOwnership.ResourceKey != "mac-default" {
				t.Fatalf("default ownership = %+v", profile.DefaultOwnership)
			}
		}
	}
	if !chosen {
		t.Fatal("no default ADE profile after apply")
	}
	refused := c.request(ownerSession, http.MethodPost, "/api/v1/mdm/ade-profile-defaults/macos", `{"profileId":null}`)
	if refused.Code != http.StatusConflict || !strings.Contains(refused.Body.String(), `"error":"code-owned"`) {
		t.Fatalf("console clear of a Git default = %d %s", refused.Code, refused.Body)
	}
}
