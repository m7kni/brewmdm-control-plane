package adeprofile_test

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/brewfile"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adeprofile"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
)

// gitDefinitions serves one repository whose ADE file changes between plans.
type gitDefinitions struct{ definitions []string }

func (g *gitDefinitions) RoundTrip(r *http.Request) (*http.Response, error) {
	status, body := http.StatusOK, "[]"
	switch strings.TrimPrefix(r.URL.Path, "/repos/example/config/") {
	case "commits/main":
		body = strings.Repeat("a", 40)
	case "contents/base/ade-definitions.json":
		body = "[" + strings.Join(g.definitions, ",") + "]"
	case "contents/base/profile-assignments.json":
		status = http.StatusNotFound
	}
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
}

func gitDefinition(key, name, pane string) string {
	return fmt.Sprintf(`{"apiVersion":"config.brewmdm.io/v2","kind":"ADEDefinition","key":%q,"desiredState":"present","spec":{"profileName":%q,"platform":"macos","osMajor":27,"osMinor":0,"isMandatory":true,"isSupervised":true,"isMdmRemovable":false,"awaitDeviceConfigured":true,"skipSetupItems":["Siri",%q]}}`, key, name, pane)
}

// A reviewed plan queues one definition, Apple's answer arrives later, and each
// later plan reports that answer instead of assuming the apply published it.
func TestGitPlanPublishesADEDefinitions(t *testing.T) {
	t.Parallel()
	var tokens *apitoken.Service
	var writer *adeprofile.Service
	c := newConsoleWithRoutes(t, func(c *console, config *httpapi.RouterConfig) {
		var err error
		if tokens, err = apitoken.NewService(c.h.ApplicationPool()); err != nil {
			t.Fatal(err)
		}
		config.APITokens = &httpapi.APITokenRoutesConfig{Sessions: auth.NewStore(c.h.ApplicationPool()), Service: tokens, ExpectedOrigin: consoleOrigin}
		writer = config.ADEProfiles.Service.(*adeprofile.Service)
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
	material := sha256.Sum256([]byte("Git ADE definition fixture"))
	keys, err := policy.NewStaticWrappingKeyProvider(1, material[:])
	must(err)
	appender := audit.NewPostgresAppender()
	applier, err := fleetconfig.NewApplyService(pool, limits, tokens,
		groups.NewService(pool, groups.Limits{PageItems: 50, CursorUTF8Bytes: 1024, ResponseBytes: 1 << 20, NameUTF8Bytes: display.DeviceGroupNameUTF8Bytes, DescriptionUTF8Bytes: display.DeviceGroupDescriptionUTF8Bytes, MaximumTargets: 100}),
		brewfile.NewService(pool, nil), policy.NewService(pool, keys, appender), appender)
	must(err)
	applier.UseADEDefinitions(writer)

	source := &gitDefinitions{}
	plan := func(actions, states string) fleetconfig.GitPlan {
		t.Helper()
		planned, err := planner.PlanGitConnection(ctx, nil, source, nil)
		must(err)
		var gotActions, gotStates []string
		for _, entry := range planned.Plan.Entries {
			gotActions = append(gotActions, entry.Key+"="+entry.Action)
		}
		for _, definition := range planned.ADEDefinitions {
			gotStates = append(gotStates, strings.TrimSuffix(definition.Key+"="+definition.State+":"+definition.Cause, ":"))
		}
		if strings.Join(gotActions, " ") != actions || strings.Join(gotStates, " ") != states {
			t.Fatalf("plan = %v %v, want %q %q", gotActions, gotStates, actions, states)
		}
		return planned
	}
	applied := 0
	apply := func(planned fleetconfig.GitPlan) error {
		applied++
		_, err := applier.Apply(ctx, secret, fmt.Sprintf("git-definition-apply-%04d", applied), fleetconfig.ApplyRequest{
			Bundle: planned.Bundle, PlanDigest: planned.Plan.PlanDigest, BundleDigest: planned.Plan.BundleDigest, SourceRevision: planned.Plan.SourceRevision, ExpiresAt: planned.Plan.ExpiresAt})
		return err
	}
	count := func(query string) int {
		t.Helper()
		var n int
		must(pool.QueryRow(ctx, query).Scan(&n))
		return n
	}

	office, lab := gitDefinition("a-office", "Office Macs", "FileVault"), gitDefinition("b-lab", "Lab Macs", "FileVault")
	source.definitions = []string{office, lab}
	first := plan("a-office=create", "b-lab=waiting")
	if n := count(`SELECT count(*) FROM mdm_ade_profile_changes`); n != 0 {
		t.Fatalf("planning queued %d changes", n)
	}
	must(apply(first))
	if len(c.apple.defined) != 0 {
		t.Fatal("apply called Apple inside its transaction")
	}
	plan("a-office=noop", "b-lab=waiting a-office=publishing")
	c.run(true)
	if len(c.apple.defined) != 1 || c.apple.defined[0]["profile_name"] != "Office Macs" || !strings.HasPrefix(fmt.Sprint(c.apple.defined[0]["url"]), deviceOrigin) {
		t.Fatalf("Apple received %v", c.apple.defined)
	}
	var stale fleetconfig.Error
	if err := apply(first); !errors.As(err, &stale) || stale.Code != "stale-plan" {
		t.Fatalf("second apply of one plan = %v, want stale-plan", err)
	}

	// Apple refuses the second definition: it stays a change to make.
	c.apple.failProfile = http.StatusBadRequest
	must(apply(plan("a-office=noop b-lab=create", "")))
	c.run(true)
	plan("a-office=noop b-lab=update", "b-lab=failed:rejected")
	c.apple.failProfile, c.apple.nextProfile = 0, "PROFILE-TWO"
	must(apply(plan("a-office=noop b-lab=update", "b-lab=failed:rejected")))
	c.run(true)
	plan("a-office=noop b-lab=noop", "")

	// A refused change to a published profile leaves the published one in force.
	source.definitions[0] = gitDefinition("a-office", "Office Macs", "Privacy")
	c.apple.failProfile = http.StatusBadRequest
	must(apply(plan("a-office=update b-lab=noop", "")))
	c.run(true)
	plan("a-office=update b-lab=noop", "a-office=failed:rejected")
	source.definitions[0] = office
	plan("a-office=noop b-lab=noop", "")
	source.definitions[0] = gitDefinition("a-office", "Office Macs", "Privacy")
	c.apple.failProfile, c.apple.nextProfile = 0, "PROFILE-THREE"
	must(apply(plan("a-office=update b-lab=noop", "a-office=failed:rejected")))
	c.run(true)
	plan("a-office=noop b-lab=noop", "")
	if profiles := c.list().Profiles; len(profiles) != 3 {
		t.Fatalf("a change rewrote or removed an earlier profile: %+v", profiles)
	}

	// A console change queued after review wins the one place Apple allows.
	source.definitions = append(source.definitions, gitDefinition("c-kiosk", "Kiosk Macs", "FileVault"))
	reviewed := plan("a-office=noop b-lab=noop c-kiosk=create", "")
	decode[adeprofile.Change](c, c.request(ownerSession, http.MethodPost, "/api/v1/mdm/ade-profiles", definition(uuid.New(), nil)), http.StatusAccepted)
	var refusal fleetconfig.GitReferenceRefusal
	if err := apply(reviewed); !errors.As(err, &refusal) || !strings.Contains(refusal.Error(), "one at a time") {
		t.Fatalf("apply beside a console change = %v", err)
	}
	plan("a-office=noop b-lab=noop", "c-kiosk=waiting")

	if n := count(`SELECT count(*) FROM fleet_config_resource_ownership o JOIN fleet_config_resource_keys k USING(resource_key) WHERE k.resource_class='ade_definition' AND o.state='code-owned'`); n != 2 {
		t.Fatalf("%d definitions are owned by Git, want 2", n)
	}
	if n := count(`SELECT count(*) FROM audit_events WHERE event_type='fleet-config.resource.applied' AND data->>'kind'='ADEDefinition'`); n != 5 {
		t.Fatalf("audited %d definition changes, want 5", n)
	}

	// An Admin applies definitions from Git too. Apple is called only while the
	// minter may still apply, and the console writer stays the Owner's.
	c.apple.nextProfile = "PROFILE-CONSOLE"
	c.run(true)
	c.seed(`UPDATE access_assignments SET role='admin' WHERE user_id=$1`, c.owner)
	if refused := c.request(ownerSession, http.MethodPost, "/api/v1/mdm/ade-profiles", definition(uuid.New(), nil)); refused.Code != http.StatusForbidden {
		t.Fatalf("Admin console definition = %d, want 403", refused.Code)
	}
	if err := apply(plan("a-office=noop b-lab=noop c-kiosk=create", "")); err != nil {
		t.Fatalf("Admin apply of an ADE definition = %v", err)
	}
	c.seed(`UPDATE access_assignments SET role='operator' WHERE user_id=$1`, c.owner)
	defined := len(c.apple.defined)
	c.run(true)
	if len(c.apple.defined) != defined {
		t.Fatal("Apple was called for an administrator who may no longer apply")
	}
	c.seed(`UPDATE access_assignments SET role='admin' WHERE user_id=$1`, c.owner)
	c.apple.nextProfile = "PROFILE-KIOSK"
	must(apply(plan("a-office=noop b-lab=noop c-kiosk=update", "c-kiosk=failed:authority-lost")))
	c.run(true)
	plan("a-office=noop b-lab=noop c-kiosk=noop", "")
}
