package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetclient"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

func gitSetting(key, setting, value string) string {
	return `{"apiVersion":"config.brewmdm.io/v2","kind":"Setting","key":"` + key + `","desiredState":"present","spec":{"setting":"` + setting + `","value":` + value + `}}`
}

// The saved connection, the real plan, apply and settings routes and the CLI's
// client: a settings file in Git changes the console's settings, and the console
// then leaves them to Git.
func TestGitConnectionPlanSetsConsoleSettings(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	pool := f.h.ApplicationPool()
	source := &gitGroupsSource{commit: strings.Repeat("a", 40), files: map[string]string{
		"base/groups.json":                 "[]",
		"environments/preprod/groups.json": "[]",
		"environments/prod/groups.json":    "[]",
		"base/settings.json": "[" + gitSetting("local-writes", "homebrew.allowLocalWrites", "false") + "," +
			gitSetting("organisation-name", "organisation.displayName", `"Base Example"`) + "]",
		"environments/prod/settings.json": "[" + gitSetting("organisation-name", "organisation.displayName", `"Production Example"`) + "]",
	}}
	// The comparison page's layout requires these two in every directory.
	for _, dir := range []string{"base", "environments/preprod", "environments/prod"} {
		source.files[dir+"/ade-definitions.json"], source.files[dir+"/profile-assignments.json"] = "[]", "[]"
	}
	for key, value := range map[string]string{"fleet.git.repository": `"example/config"`, "fleet.git.environment": `"prod"`} {
		if _, err := pool.Exec(f.ctx, `INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at) VALUES($1,$2::jsonb,1,$3,$4,now())`, key, value, f.owner.UserID, uuid.New()); err != nil {
			t.Fatal(err)
		}
	}
	router := f.composeWith(false, func(config *RouterConfig) {
		config.FleetConfig.gitTransport = source
		config.BrowserOrigin, config.BrowserSessions = "https://console.example.test", auth.NewStore(pool)
		config.RuntimeSettings = &RuntimeSettingsRoutesConfig{
			Sessions: ownerWaveTwoSessionsStub{session: f.owner}, Service: runtimesettings.NewStore(pool, runtimesettings.Shipped),
			Features: func(context.Context) []runtimesettings.FeatureStatus { return nil }, ExpectedOrigin: "https://console.example.test",
		}
	})
	server := httptest.NewTLSServer(router)
	t.Cleanup(server.Close)
	client := func(token string) *fleetclient.Client {
		t.Helper()
		c, err := fleetclient.New(server.URL, token, server.Client().Transport)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	planner, applier := client(f.plan.Secret), client(f.apply.Secret)
	console := func(method, suffix, body string, want int) string {
		t.Helper()
		request := httptest.NewRequest(method, "/api/v1/settings/runtime"+suffix, strings.NewReader(body))
		addOwnerWaveTwoCredentials(request)
		if method != http.MethodGet {
			request.Header.Set("Origin", "https://console.example.test")
			request.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != want {
			t.Fatalf("%s %s = %d %s, want %d", method, suffix, response.Code, response.Body, want)
		}
		return response.Body.String()
	}
	type setting struct {
		Key       string                  `json:"key"`
		Value     json.RawMessage         `json:"value"`
		Revision  int64                   `json:"revision"`
		Ownership *codeownership.Metadata `json:"ownership"`
	}
	read := func(key string) setting {
		t.Helper()
		var view struct {
			Settings []setting `json:"settings"`
		}
		if err := json.Unmarshal([]byte(console(http.MethodGet, "", "", http.StatusOK)), &view); err != nil {
			t.Fatal(err)
		}
		for _, row := range view.Settings {
			if row.Key == key {
				return row
			}
		}
		t.Fatalf("setting %s is not listed", key)
		return setting{}
	}
	count := func(query string) int {
		t.Helper()
		var n int
		if err := pool.QueryRow(f.ctx, query).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// The comparison page reads both files and says what differs here.
	compare := func(want map[string]string) {
		t.Helper()
		response := f.withRouter(router).post("plan", f.plan.Secret, "", []byte(`{"repository":"example/config","ref":"main","environment":"prod","layout":"portable"}`), nil)
		var view struct {
			Resources []struct{ Key, Kind, Action string } `json:"resources"`
		}
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &view) != nil {
			t.Fatalf("comparison = %d %s", response.Code, response.Body)
		}
		got := map[string]string{}
		for _, row := range view.Resources {
			got[row.Kind+" "+row.Key] = row.Action
		}
		if !maps.Equal(got, want) {
			t.Fatalf("comparison = %v, want %v", got, want)
		}
	}
	source.files["base/platform-defaults.json"] = `[{"apiVersion":"config.brewmdm.io/v2","kind":"PlatformDefault","key":"mac-default","desiredState":"present","spec":{"platform":"macos","definition":"a-office"}}]`
	compare(map[string]string{"Setting local-writes": "update", "Setting organisation-name": "update", "PlatformDefault mac-default": "update"})
	delete(source.files, "base/platform-defaults.json")

	// An untouched setting, saved in the console.
	console(http.MethodPut, "/organisation.helpDeskName", `{"value":"Console desk","expectedRevision":0}`, http.StatusOK)

	first, err := planner.PlanGit(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	entries := first.Plan.Entries
	if len(entries) != 2 || entries[0].Kind != "Setting" || entries[0].Key != "local-writes" || entries[1].Key != "organisation-name" {
		t.Fatalf("plan = %+v", entries)
	}
	// Each entry shows the value here now and the value Git asks for.
	if !strings.Contains(string(entries[0].Before), `"value":true`) || !strings.Contains(string(entries[0].After), `"value":false`) ||
		!strings.Contains(string(entries[1].After), `"value":"Production Example"`) {
		t.Fatalf("plan values: %s -> %s, %s", entries[0].Before, entries[0].After, entries[1].After)
	}
	if read("homebrew.allowLocalWrites").Revision != 0 {
		t.Fatal("planning wrote a setting")
	}
	if _, err := applier.Apply(f.ctx, first, first.Plan.PlanDigest, "git-settings-apply-0001"); err != nil {
		t.Fatal(err)
	}
	owned := read("homebrew.allowLocalWrites")
	if string(owned.Value) != "false" || owned.Revision != 1 || owned.Ownership == nil || owned.Ownership.State != "code-owned" || owned.Ownership.Drift != "in-sync" || owned.Ownership.ResourceKey != "local-writes" {
		t.Fatalf("applied setting = %+v %+v", owned, owned.Ownership)
	}
	if string(read("organisation.displayName").Value) != `"Production Example"` {
		t.Fatal("the environment's value was not applied")
	}
	if untouched := read("organisation.helpDeskName"); string(untouched.Value) != `"Console desk"` || untouched.Revision != 1 || untouched.Ownership != nil {
		t.Fatalf("a setting that is not in Git changed: %+v", untouched)
	}
	refusal := console(http.MethodPut, "/homebrew.allowLocalWrites", `{"value":true,"expectedRevision":1}`, http.StatusConflict)
	if !strings.Contains(refusal, `"error":"code-owned"`) || !strings.Contains(refusal, `"resourceKey":"local-writes"`) {
		t.Fatalf("console write = %s", refusal)
	}
	console(http.MethodPut, "/homebrew.allowLocalWrites", `{"expectedRevision":1,"reset":true}`, http.StatusConflict)
	history := console(http.MethodGet, "/homebrew.allowLocalWrites/history", "", http.StatusOK)
	if !strings.Contains(history, `"before":true`) || !strings.Contains(history, `"after":false`) || !strings.Contains(history, f.owner.UserID) {
		t.Fatalf("history = %s", history)
	}
	if n := count(`SELECT count(*) FROM audit_events WHERE event_type='settings.runtime.changed' AND data->>'key' IN ('homebrew.allowLocalWrites','organisation.displayName')`); n != 2 {
		t.Fatalf("%d settings changes audited, want 2", n)
	}
	if n := count(`SELECT count(*) FROM audit_events WHERE event_type='fleet-config.resource.applied' AND data->>'kind'='Setting'`); n != 2 {
		t.Fatalf("%d applied settings audited, want 2", n)
	}

	second, err := planner.PlanGit(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range second.Plan.Entries {
		if entry.Action != "noop" {
			t.Fatalf("second plan = %+v", second.Plan.Entries)
		}
	}

	compare(map[string]string{"Setting local-writes": "noop", "Setting organisation-name": "noop"})

	// A file that names a saved connection, the repository connection or a key
	// nobody has is refused, and the reason names the key.
	good := source.files["base/settings.json"]
	for _, name := range []string{"mail.connection", "packages.storage", "fleet.git.credential", "fleet.git.proposal", "fleet.git.webhook", "fleet.git.repository", "fleet.git.environment", "no.such.setting", "mdm.appleBusiness.binding"} {
		source.files["base/settings.json"] = "[" + gitSetting("refused", name, `"x"`) + "]"
		response := f.withRouter(router).post("plan", f.plan.Secret, "", []byte(`{"source":"connection"}`), nil)
		if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), name) {
			t.Fatalf("plan naming %s = %d %s", name, response.Code, response.Body)
		}
		if name == "mdm.appleBusiness.binding" && !strings.Contains(response.Body.String(), `Settings \u003e Setup`) {
			t.Fatalf("the refusal does not say where to set it: %s", response.Body)
		}
	}
	// The console's checks apply to the value, and to a pair that must stay in order.
	for name, value := range map[string]string{"homebrew.allowLocalWrites": `"yes"`, "compliance.evidenceMaximumAgeSeconds": "999999999"} {
		source.files["base/settings.json"] = "[" + gitSetting("refused", name, value) + "]"
		response := f.withRouter(router).post("plan", f.plan.Secret, "", []byte(`{"source":"connection"}`), nil)
		if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), name) {
			t.Fatalf("plan setting %s to %s = %d %s", name, value, response.Code, response.Body)
		}
	}
	// Git sets only admitted settings. One that decides who is trusted, or who
	// gets in, is refused even with a value the console would take.
	for name, value := range map[string]string{ // #nosec G101 -- setting names with synthetic values, not credentials.
		"mdm.push.signingEndpoint":        `"https://signer.example.test/sign"`,
		"sessions.idleTimeoutSeconds":     "900",
		"apiTokens.ignoredProxyCookies":   `["CF_Authorization"]`,
		"packages.approvedPublisherTeams": `["ABCDE12345"]`,
		"mdm.managementApp.bundleId":      `"com.example.companion"`,
		"mdm.managementApp.appStoreId":    `"123456789"`,
		"mdm.accountDriven.mac":           `"BYOD"`,
		"mdm.accountDriven.iphone":        `"BYOD"`,
		"mdm.accountDriven.ipad":          `"ADDE"`,
	} {
		source.files["base/settings.json"] = "[" + gitSetting("refused", name, value) + "]"
		response := f.withRouter(router).post("plan", f.plan.Secret, "", []byte(`{"source":"connection"}`), nil)
		if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), name) {
			t.Errorf("plan naming %s = %d, want refused", name, response.Code)
		}
	}
	source.files["base/settings.json"] = good

	// A suspension hands the setting back to the console until an active Owner
	// or Admin credential applies again. A demoted issuer's apply must fail.
	admin := seedAPITokenBrowserSession(f.ctx, t, f.h, authz.Admin)
	minted, err := f.tokens.Mint(f.ctx, admin, apitoken.MintInput{Name: "admin apply", Scopes: []apitoken.Scope{apitoken.FleetConfigApply}, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := codeownership.NewService(pool).Suspend(f.ctx, codeownership.SuspendInput{UserID: f.owner.UserID, SessionID: f.owner.ID, Class: runtimesettings.SettingResourceClass,
		ResourceID: runtimesettings.SettingResourceID("homebrew.allowLocalWrites").String(), Reason: "fixture"}); err != nil {
		t.Fatal(err)
	}
	third, err := planner.PlanGit(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client(minted.Secret).Apply(f.ctx, third, third.Plan.PlanDigest, "git-settings-apply-0002"); err != nil {
		t.Fatalf("Admin apply over a suspended setting = %v, want success", err)
	}
	if state := read("homebrew.allowLocalWrites").Ownership.State; state != "code-owned" {
		t.Fatalf("ownership after an Admin's apply = %q", state)
	}
	if _, err := codeownership.NewService(pool).Suspend(f.ctx, codeownership.SuspendInput{UserID: admin.UserID, SessionID: admin.ID, Class: runtimesettings.SettingResourceClass,
		ResourceID: runtimesettings.SettingResourceID("homebrew.allowLocalWrites").String(), Reason: "fixture"}); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(f.ctx, `UPDATE access_assignments SET role='operator' WHERE user_id=$1`, admin.UserID); err != nil {
		t.Fatal(err)
	}
	thirdDemoted, err := planner.PlanGit(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, err = client(minted.Secret).Apply(f.ctx, thirdDemoted, thirdDemoted.Plan.PlanDigest, "git-settings-apply-0002b")
	var refused fleetclient.APIError
	if !errors.As(err, &refused) || refused.Status != http.StatusForbidden || read("homebrew.allowLocalWrites").Ownership.State != "suspended" {
		t.Fatalf("demoted issuer apply over a suspended setting = %v, want 403 and still suspended", err)
	}
	if _, err := applier.Apply(f.ctx, thirdDemoted, thirdDemoted.Plan.PlanDigest, "git-settings-apply-0003"); err != nil {
		t.Fatal(err)
	}
	if state := read("homebrew.allowLocalWrites").Ownership.State; state != "code-owned" {
		t.Fatalf("ownership after an Owner's apply = %q", state)
	}

	// A console save that is under way when an unchanged apply starts must not
	// become a value that Git owns.
	if _, err := codeownership.NewService(pool).Suspend(f.ctx, codeownership.SuspendInput{UserID: f.owner.UserID, SessionID: f.owner.ID, Class: runtimesettings.SettingResourceClass,
		ResourceID: runtimesettings.SettingResourceID("homebrew.allowLocalWrites").String(), Reason: "fixture"}); err != nil {
		t.Fatal(err)
	}
	fourth, err := planner.PlanGit(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	saving, err := pool.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = saving.Rollback(context.Background()) }()
	for _, statement := range []string{
		`SELECT pg_advisory_xact_lock(hashtextextended('brewmdm.runtime-settings/homebrew.allowLocalWrites', 0))`,
		`UPDATE runtime_settings SET value='true',revision=revision+1 WHERE key='homebrew.allowLocalWrites'`,
	} {
		if _, err := saving.Exec(f.ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	result := make(chan error, 1)
	go func() {
		_, err := applier.Apply(f.ctx, fourth, fourth.Plan.PlanDigest, "git-settings-apply-0004")
		result <- err
	}()
	for deadline := time.Now().Add(20 * time.Second); len(result) == 0; time.Sleep(20 * time.Millisecond) {
		if count(`SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock'`) > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the apply neither finished nor waited for the console")
		}
	}
	if err := saving.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-result; !errors.As(err, &refused) || refused.Code != "apply-conflict" || read("homebrew.allowLocalWrites").Ownership.State != "suspended" {
		t.Fatalf("apply during a console save = %v, want apply-conflict and still suspended", err)
	}
}

// The write an apply uses checks the setting and the person who issued the
// credential itself, whatever a plan said.
func TestGitSettingsWriteChecksSettingAndIssuer(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	operator := seedAPITokenBrowserSession(f.ctx, t, f.h, authz.Operator)
	write := func(user, key, value string) error {
		t.Helper()
		tx, err := f.h.ApplicationPool().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(f.ctx) }()
		return runtimesettings.ApplyGit(f.ctx, tx, runtimesettings.GitActor{User: uuid.MustParse(user), Use: uuid.New()}, key, json.RawMessage(value))
	}
	if err := write(operator.UserID, "homebrew.allowLocalWrites", "false"); !errors.Is(err, runtimesettings.ErrForbidden) {
		t.Fatalf("an Operator's write = %v, want forbidden", err)
	}
	if err := write(f.owner.UserID, "mdm.push.signingEndpoint", `"https://signer.example.test/sign"`); !errors.Is(err, runtimesettings.ErrUnknownSetting) {
		t.Fatalf("a write of a setting Git may not set = %v", err)
	}
}

// withRouter posts to a composition of the test's own.
func (f *fleetApplyFixture) withRouter(router http.Handler) *fleetApplyFixture {
	f.router = router
	return f
}
