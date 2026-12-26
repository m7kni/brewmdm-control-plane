package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetclient"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
)

// gitGroupsSource serves one repository whose branch can move between plans.
type gitGroupsSource struct {
	commit string
	files  map[string]string
}

func (g *gitGroupsSource) RoundTrip(r *http.Request) (*http.Response, error) {
	reply := func(status int, body string) (*http.Response, error) {
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
	}
	if r.URL.Host != "api.github.com" || r.Header.Get("Authorization") != "" {
		return reply(http.StatusForbidden, "")
	}
	path := strings.TrimPrefix(r.URL.Path, "/repos/example/config/")
	if path == "commits/main" {
		return reply(http.StatusOK, g.commit)
	}
	body, ok := g.files[strings.TrimPrefix(path, "contents/")]
	if !ok || r.URL.RawQuery != "ref="+g.commit {
		return reply(http.StatusNotFound, "")
	}
	return reply(http.StatusOK, body)
}

func gitGroup(key, name, architecture string) string {
	return `{"apiVersion":"config.brewmdm.io/v2","kind":"DynamicGroup","key":"` + key + `","desiredState":"present","spec":{"name":"` + name + `","rule":{"predicate":{"fact":"architecture","op":"equals","value":"` + architecture + `"}}}}`
}

// The saved connection, the real plan and apply routes and the CLI's client:
// what an administrator reviewed is what apply writes, or nothing.
func TestGitConnectionPlanAppliesOnlyTheReviewedEnvironment(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	pool := f.h.ApplicationPool()
	source := &gitGroupsSource{commit: strings.Repeat("a", 40), files: map[string]string{
		"base/groups.json":                 "[" + gitGroup("macs", "Macs", "arm64") + "," + gitGroup("shared", "Shared", "arm64") + "]",
		"environments/preprod/groups.json": "[" + gitGroup("macs", "Preprod Macs", "arm64") + "]",
		"environments/prod/groups.json":    "[" + gitGroup("macs", "Prod Macs", "x86_64") + "]",
	}}
	server := httptest.NewTLSServer(f.composeWith(false, func(config *RouterConfig) { config.FleetConfig.gitTransport = source }))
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
	refused := func(err error, status int, code string) {
		t.Helper()
		var failure fleetclient.APIError
		if !errors.As(err, &failure) || failure.Status != status || failure.Code != code {
			t.Fatalf("err=%v, want %d %s", err, status, code)
		}
	}
	names := func() map[string]bool {
		t.Helper()
		rows, err := pool.Query(f.ctx, `SELECT name FROM device_groups`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		found := map[string]bool{}
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				t.Fatal(err)
			}
			found[name] = true
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return found
	}

	_, err := planner.PlanGit(f.ctx)
	refused(err, http.StatusUnprocessableEntity, "unrepresentable-resource")
	for key, value := range map[string]string{"fleet.git.repository": `"example/config"`, "fleet.git.environment": `"prod"`} {
		if _, err := pool.Exec(f.ctx, `INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at) VALUES($1,$2::jsonb,1,$3,$4,now())`, key, value, f.owner.UserID, uuid.New()); err != nil {
			t.Fatal(err)
		}
	}

	// A console group with a desired name is reported at review, before apply.
	taken := f.consoleGroup("prod macs")
	raw, _ := json.Marshal(map[string]string{"source": "connection"})
	f.router = server.Config.Handler
	response := f.post("plan", f.plan.Secret, "", raw, nil)
	// It is a static group, so a dynamic group in Git cannot adopt it.
	if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), "Group macs: another group here already has this name") || strings.Contains(response.Body.String(), "adoptable") {
		t.Fatalf("name collision = %d %s", response.Code, response.Body)
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE device_groups SET name='Console group' WHERE id=$1`, taken); err != nil {
		t.Fatal(err)
	}

	first, err := planner.PlanGit(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if first.Plan.SourceRevision != source.commit || len(first.Plan.Entries) != 2 || first.Plan.Entries[0].Action != "create" || first.Plan.Entries[1].Action != "create" {
		t.Fatalf("plan = %+v", first.Plan)
	}
	if found := names(); len(found) != 1 {
		t.Fatalf("planning wrote groups: %v", found)
	}
	// The branch moves after review. Apply writes the reviewed bytes, not the ref.
	reviewed := source.commit
	source.commit = strings.Repeat("b", 40)
	source.files["environments/prod/groups.json"] = "[" + gitGroup("macs", "Prod Macs v2", "x86_64") + "]"
	receipt, err := applier.Apply(f.ctx, first, first.Plan.PlanDigest, "git-plan-apply-0001")
	if err != nil {
		t.Fatal(err)
	}
	if found := names(); receipt.SourceRevision != reviewed || len(found) != 3 || !found["Prod Macs"] || !found["Shared"] || !found["Console group"] {
		t.Fatalf("receipt=%+v groups=%v", receipt, found)
	}
	var owned int
	if err := pool.QueryRow(f.ctx, `SELECT count(*) FROM fleet_config_resource_ownership`).Scan(&owned); err != nil || owned != 2 {
		t.Fatalf("owned=%d err=%v", owned, err)
	}

	// Two plans from the new commit: the second is stale once the first applies.
	second, err := planner.PlanGit(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if second.Plan.SourceRevision != source.commit || second.Plan.Entries[0].Key != "macs" || second.Plan.Entries[0].Action != "update" || second.Plan.Entries[1].Action != "noop" {
		t.Fatalf("second plan = %+v", second.Plan)
	}
	if _, err := applier.Apply(f.ctx, second, second.Plan.PlanDigest, "git-plan-apply-0002"); err != nil {
		t.Fatal(err)
	}
	_, err = applier.Apply(f.ctx, second, second.Plan.PlanDigest, "git-plan-apply-0003")
	refused(err, http.StatusConflict, "stale-plan")
	if found := names(); len(found) != 3 || !found["Prod Macs v2"] {
		t.Fatalf("groups after stale apply = %v", found)
	}
}

// Two installations read one repository. On each, an Admin sees how preprod and
// prod differ, and applies only that installation's own environment.
func TestAdminDrivesPreprodAndProdFromOneRepository(t *testing.T) {
	t.Parallel()
	source := &gitGroupsSource{commit: strings.Repeat("a", 40), files: map[string]string{
		"base/groups.json":                 "[" + gitGroup("macs", "Macs", "arm64") + "," + gitGroup("shared", "Shared", "arm64") + "]",
		"environments/preprod/groups.json": "[" + gitGroup("macs", "Preprod Macs", "arm64") + "," + gitGroup("trial", "Trial", "arm64") + "]",
		"environments/prod/groups.json":    "[" + gitGroup("macs", "Prod Macs", "x86_64") + "]",
	}}
	for environment, want := range map[string]string{"preprod": "Preprod Macs,Shared,Trial", "prod": "Prod Macs,Shared"} {
		f := newFleetApplyFixture(t)
		pool := f.h.ApplicationPool()
		f.router = f.composeWith(false, func(config *RouterConfig) { config.FleetConfig.gitTransport = source })
		for key, value := range map[string]string{"fleet.git.repository": `"example/config"`, "fleet.git.environment": `"` + environment + `"`} {
			if _, err := pool.Exec(f.ctx, `INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at) VALUES($1,$2::jsonb,1,$3,$4,now())`, key, value, f.owner.UserID, uuid.New()); err != nil {
				t.Fatal(err)
			}
		}
		admin := seedAPITokenBrowserSession(f.ctx, t, f.h, authz.Admin)
		secrets := map[apitoken.Scope]string{}
		for _, scope := range []apitoken.Scope{apitoken.FleetConfigPlan, apitoken.FleetConfigApply} {
			minted, err := f.tokens.Mint(f.ctx, admin, apitoken.MintInput{Name: "admin", Scopes: []apitoken.Scope{scope}, ExpiresAt: time.Now().Add(time.Hour)})
			if err != nil {
				t.Fatalf("Admin mint of %s = %v", scope, err)
			}
			secrets[scope] = minted.Secret
		}

		response := f.post("plan", secrets[apitoken.FleetConfigPlan], "", []byte(`{"source":"connection"}`), nil)
		var planned struct {
			Bundle struct {
				Root  json.RawMessage `json:"root"`
				Files json.RawMessage `json:"files"`
			} `json:"bundle"`
			Plan struct {
				PlanDigest     string `json:"planDigest"`
				BundleDigest   string `json:"bundleDigest"`
				SourceRevision string `json:"sourceRevision"`
				ExpiresAt      string `json:"expiresAt"`
			} `json:"plan"`
			EnvironmentDifferences []struct {
				Kind    string `json:"kind"`
				Key     string `json:"key"`
				Preprod []byte `json:"preprod"`
				Prod    []byte `json:"prod"`
			} `json:"environmentDifferences"`
		}
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &planned) != nil {
			t.Fatalf("%s plan = %d %s", environment, response.Code, response.Body)
		}
		// The inherited group is the same in both, so it is not a difference.
		differences := planned.EnvironmentDifferences
		if len(differences) != 2 || differences[0].Key != "macs" || differences[0].Kind != "DynamicGroup" ||
			!strings.Contains(string(differences[0].Preprod), `"Preprod Macs"`) || !strings.Contains(string(differences[0].Prod), `"Prod Macs"`) ||
			differences[1].Key != "trial" || !strings.Contains(string(differences[1].Preprod), `"Trial"`) || differences[1].Prod != nil {
			t.Fatalf("%s differences = %+v", environment, differences)
		}

		body, err := json.Marshal(map[string]any{"root": planned.Bundle.Root, "files": planned.Bundle.Files, "planDigest": planned.Plan.PlanDigest,
			"bundleDigest": planned.Plan.BundleDigest, "sourceRevision": planned.Plan.SourceRevision, "expiresAt": planned.Plan.ExpiresAt})
		if err != nil {
			t.Fatal(err)
		}
		// Authority is the Admin's current role, not the token's history.
		role := func(role authz.Role) {
			t.Helper()
			if _, err := pool.Exec(f.ctx, `UPDATE access_assignments SET role=$2 WHERE user_id=$1`, admin.UserID, string(role)); err != nil {
				t.Fatal(err)
			}
		}
		role(authz.Operator)
		if response := f.post("apply", secrets[apitoken.FleetConfigApply], "admin-git-apply-0001", body, nil); response.Code != http.StatusForbidden {
			t.Fatalf("%s apply after demotion to Operator = %d %s", environment, response.Code, response.Body)
		}
		role(authz.Admin)
		if response := f.post("apply", secrets[apitoken.FleetConfigApply], "admin-git-apply-0001", body, nil); response.Code != http.StatusOK {
			t.Fatalf("%s Admin apply = %d %s", environment, response.Code, response.Body)
		}
		var names string
		if err := pool.QueryRow(f.ctx, `SELECT string_agg(name,',' ORDER BY name) FROM device_groups`).Scan(&names); err != nil || names != want {
			t.Fatalf("%s groups = %q %v, want %q", environment, names, err, want)
		}
	}
}

// Existing groups come under Git only when the administrator names their keys,
// and only the exact groups that were reviewed.
func TestGitConnectionPlanAdoptsOnlyChosenExistingGroups(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	pool := f.h.ApplicationPool()
	setRule := func(id, architecture string) {
		t.Helper()
		var rule groups.Rule
		if err := json.Unmarshal([]byte(`{"predicate":{"fact":"architecture","op":"equals","value":"`+architecture+`"}}`), &rule); err != nil {
			t.Fatal(err)
		}
		if err := f.groups.SetRule(f.ctx, groups.SetRuleInput{UserID: f.owner.UserID, SessionID: f.owner.ID, GroupID: id, Rule: rule}); err != nil {
			t.Fatal(err)
		}
	}
	macs, shared := f.consoleGroup("macs"), f.consoleGroup("Shared")
	setRule(macs, "x86_64")
	setRule(shared, "arm64")
	source := &gitGroupsSource{commit: strings.Repeat("a", 40), files: map[string]string{
		"base/groups.json":                 "[" + gitGroup("macs", "Macs", "arm64") + "," + gitGroup("shared", "Shared", "arm64") + "]",
		"environments/preprod/groups.json": "[]",
		"environments/prod/groups.json":    "[]",
	}}
	for key, value := range map[string]string{"fleet.git.repository": `"example/config"`, "fleet.git.environment": `"preprod"`} {
		if _, err := pool.Exec(f.ctx, `INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at) VALUES($1,$2::jsonb,1,$3,$4,now())`, key, value, f.owner.UserID, uuid.New()); err != nil {
			t.Fatal(err)
		}
	}
	server := httptest.NewTLSServer(f.composeWith(false, func(config *RouterConfig) { config.FleetConfig.gitTransport = source }))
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
	refused := func(err error, code, adoptable string) {
		t.Helper()
		var failure fleetclient.APIError
		if !errors.As(err, &failure) || failure.Code != code || failure.AdoptableKeys != adoptable {
			t.Fatalf("err=%v, want %s adoptable=%q", err, code, adoptable)
		}
		if adoptable != "" && !strings.Contains(failure.Cause, "Adopt it") {
			t.Fatalf("the client lost the server's reason: %v", err)
		}
	}
	count := func(query string) int {
		t.Helper()
		var n int
		if err := pool.QueryRow(f.ctx, query).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// Nothing is adopted by name alone, and choosing one leaves the other refused.
	_, err := planner.PlanGit(f.ctx)
	refused(err, "unrepresentable-resource", "macs,shared")
	_, err = planner.PlanGit(f.ctx, "macs")
	refused(err, "unrepresentable-resource", "shared")
	_, err = planner.PlanGit(f.ctx, "macs", "elsewhere")
	refused(err, "unrepresentable-resource", "")

	reviewed, err := planner.PlanGit(f.ctx, "macs", "shared")
	if err != nil {
		t.Fatal(err)
	}
	entries := reviewed.Plan.Entries
	if len(entries) != 2 || entries[0].Key != "macs" || entries[0].Action != "adopt" || entries[1].Action != "adopt" ||
		!strings.Contains(string(entries[0].Before), "x86_64") || !strings.Contains(string(entries[0].After), "arm64") {
		t.Fatalf("plan = %+v", entries)
	}
	if n := count(`SELECT count(*) FROM fleet_config_resource_keys`); n != 0 {
		t.Fatalf("planning bound %d groups", n)
	}

	// The group changes after review.
	setRule(shared, "x86_64")
	_, err = applier.Apply(f.ctx, reviewed, reviewed.Plan.PlanDigest, "git-adopt-apply-0001")
	refused(err, "stale-plan", "")
	setRule(shared, "arm64")

	// A replacement with the same name and rule is not the group that was reviewed.
	reviewed, err = planner.PlanGit(f.ctx, "macs", "shared")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.groups.Delete(f.ctx, f.owner.UserID, f.owner.ID, shared); err != nil {
		t.Fatal(err)
	}
	created, err := f.groups.Create(f.ctx, groups.CreateInput{UserID: f.owner.UserID, SessionID: f.owner.ID, Name: "Shared", IdempotencyDigest: digestOf("replace shared"), RequestFingerprint: digestOf("replace shared request")})
	if err != nil {
		t.Fatal(err)
	}
	shared = created.Group.ID
	setRule(shared, "arm64")
	_, err = applier.Apply(f.ctx, reviewed, reviewed.Plan.PlanDigest, "git-adopt-apply-0002")
	refused(err, "stale-plan", "")
	if n := count(`SELECT count(*) FROM fleet_config_resource_keys`); n != 0 {
		t.Fatalf("a stale adoption bound %d groups", n)
	}

	reviewed, err = planner.PlanGit(f.ctx, "macs", "shared")
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := applier.Apply(f.ctx, reviewed, reviewed.Plan.PlanDigest, "git-adopt-apply-0003")
	if err != nil {
		t.Fatal(err)
	}
	if len(receipt.Mutations) != 2 || receipt.Mutations[0].Action != "adopt" || receipt.Mutations[1].Action != "adopt" {
		t.Fatalf("receipt = %+v", receipt)
	}
	for key, id := range map[string]string{"macs": macs, "shared": shared} {
		var bound, rule string
		if err := pool.QueryRow(f.ctx, `SELECT k.resource_id::text,r.rule::text FROM fleet_config_resource_keys k JOIN fleet_config_resource_ownership o USING(resource_key) JOIN device_group_rules r ON r.group_id=k.resource_id WHERE k.resource_key=$1 AND o.state='code-owned'`, key).Scan(&bound, &rule); err != nil {
			t.Fatal(err)
		}
		if bound != id || !strings.Contains(rule, "arm64") {
			t.Fatalf("%s bound to %s with %s, want %s", key, bound, rule, id)
		}
	}
	if n := count(`SELECT count(*) FROM device_groups`); n != 2 {
		t.Fatalf("adoption left %d groups, want the original two", n)
	}
	if n := count(`SELECT count(*) FROM audit_events WHERE event_type='fleet-config.resource.applied' AND data->>'action'='adopt'`); n != 2 {
		t.Fatalf("audited %d adoptions", n)
	}

	// Once bound, the groups plan as ordinary Git groups and cannot be adopted again.
	next, err := planner.PlanGit(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range next.Plan.Entries {
		if entry.Action != "noop" {
			t.Fatalf("after adoption = %+v", entry)
		}
	}
	_, err = planner.PlanGit(f.ctx, "macs")
	refused(err, "unrepresentable-resource", "")
	_, err = applier.Apply(f.ctx, reviewed, reviewed.Plan.PlanDigest, "git-adopt-apply-0004")
	refused(err, "stale-plan", "")
}
