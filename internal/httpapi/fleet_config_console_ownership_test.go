package httpapi

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/micromdm/plist"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetclient"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

// consoleGitFixture is a saved Git connection and a person who reviews its plan
// and applies it from the console.
type consoleGitFixture struct {
	f      *fleetApplyFixture
	source *gitGroupsSource
}

func newConsoleGitFixture(t *testing.T, f *fleetApplyFixture, person auth.Session, console *layercompose.Authoring) consoleGitFixture {
	t.Helper()
	source := &gitGroupsSource{commit: strings.Repeat("a", 40), files: map[string]string{
		"base/groups.json": "[]", "environments/preprod/groups.json": "[]", "environments/prod/groups.json": "[]",
	}}
	for key, value := range map[string]string{"fleet.git.repository": `"example/config"`, "fleet.git.environment": `"preprod"`} {
		if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at) VALUES($1,$2::jsonb,1,$3,$4,now())`, key, value, f.owner.UserID, uuid.New()); err != nil {
			t.Fatal(err)
		}
	}
	f.router = f.composeWith(false, func(config *RouterConfig) {
		config.FleetConfig.gitTransport = source
		config.FleetConfig.Sessions = ownerWaveTwoSessionsStub{session: person}
		config.APITokens = &APITokenRoutesConfig{Sessions: ownerWaveTwoSessionsStub{session: person}, Service: f.tokens, ExpectedOrigin: "https://console.example.test"}
		if console != nil {
			config.FleetConfigApply.Service.UseProfileAssignments(console)
		}
	})
	return consoleGitFixture{f: f, source: source}
}

// plan prepares the saved repository's plan and returns what apply takes.
func (c consoleGitFixture) plan(t *testing.T) []byte {
	t.Helper()
	response := c.f.post("plan", c.f.plan.Secret, "", []byte(`{"source":"connection"}`), nil)
	if response.Code != http.StatusOK {
		t.Fatalf("plan=%d %s", response.Code, response.Body)
	}
	var reviewed struct {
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
	}
	if err := json.Unmarshal(response.Body.Bytes(), &reviewed); err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{"root": reviewed.Bundle.Root, "files": reviewed.Bundle.Files, "planDigest": reviewed.Plan.PlanDigest, "bundleDigest": reviewed.Plan.BundleDigest, "sourceRevision": reviewed.Plan.SourceRevision, "expiresAt": reviewed.Plan.ExpiresAt})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// request is the console's apply, safe to serve from any goroutine.
func (c consoleGitFixture) request(key string, body []byte) *http.Request {
	encode := func(fill byte, size uint64) string {
		return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{fill}, int(size))) // #nosec G115 -- small fixed protocol sizes.
	}
	session, csrf := encode(1, browserauth.BrowserAuthGeneralSessionTokenBytes), encode(2, browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)
	r := httptest.NewRequest(http.MethodPost, "https://console.example.test/api/v1/fleet-config/git-apply", bytes.NewReader(body))
	r.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: session, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	r.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Path: "/", Secure: true, SameSite: http.SameSiteStrictMode}) // #nosec G124 -- the double-submit cookie is browser-readable.
	for name, value := range map[string]string{"Content-Type": "application/json", "Idempotency-Key": key, "X-CSRF-Token": csrf, "Origin": "https://console.example.test", "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "cors"} {
		r.Header.Set(name, value)
	}
	return r
}

func (c consoleGitFixture) apply(key string, body []byte) *httptest.ResponseRecorder {
	response := httptest.NewRecorder()
	c.f.router.ServeHTTP(response, c.request(key, body))
	return response
}

// A person's apply owns what it wrote and names the person: every reader of
// ownership still works.
func TestConsoleApplyOwnershipNamesThePerson(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	pool := f.h.ApplicationPool()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	admin := seedAPITokenBrowserSession(f.ctx, t, f.h, authz.Admin)
	_, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE users SET display_name='Example Admin',display_name_source='scim',display_name_updated_at=now() WHERE id=$1`, admin.UserID)
	must(err)
	validator, err := profiles.NewValidator(1 << 20)
	must(err)
	library, err := profiles.NewService(profiles.NewPostgresStore(pool, audit.NewPostgresAppender()), validator)
	must(err)
	console := layercompose.NewAuthoring(pool, validator, nil)
	const identifier = "com.example.git-studio-wifi"
	profile, err := plist.Marshal(map[string]any{
		"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": identifier,
		"PayloadUUID": uuid.NewString(), "PayloadDisplayName": "Studio Wi-Fi",
		"PayloadContent": []any{map[string]any{
			"PayloadType": "com.apple.wifi.managed", "PayloadVersion": 1, "PayloadIdentifier": identifier + ".payload",
			"PayloadUUID": uuid.NewString(), "SSID_STR": "Studio", "EncryptionType": "None",
		}},
	})
	must(err)
	_, err = library.Import(f.ctx, f.owner, profile, "git-console-own-import-01")
	must(err)
	sum := sha256.Sum256(profile)
	c := newConsoleGitFixture(t, f, admin, console)
	studio := func(name string) {
		c.source.files["base/static-groups.json"] = fmt.Sprintf(`[{"apiVersion":"config.brewmdm.io/v2","kind":"StaticGroup","key":"studio","desiredState":"present","spec":{"name":%q,"layerPriority":20,"serialNumbers":["EXAMPLE-WAIT-1"]}}]`, name)
	}
	studio("Studio")
	c.source.files["base/profile-assignments.json"] = fmt.Sprintf(`[{"apiVersion":"config.brewmdm.io/v2","kind":"ProfileAssignment","key":"studio-wifi","desiredState":"present","spec":{"groupKey":"studio","payloadIdentifier":%q,"revision":1,"contentDigest":%q}}]`, identifier, hex.EncodeToString(sum[:]))
	response := c.apply("console-own-apply-0001", c.plan(t))
	if response.Code != http.StatusOK {
		t.Fatalf("apply=%d %s", response.Code, response.Body)
	}

	// A new plan reads every ownership.
	again := c.plan(t)
	var group uuid.UUID
	must(pool.QueryRow(f.ctx, `SELECT resource_id FROM fleet_config_resource_keys WHERE resource_key='studio' AND resource_class='group'`).Scan(&group))
	named := func(where string, ownership *codeownership.Metadata) {
		t.Helper()
		if ownership == nil || ownership.State != "code-owned" {
			t.Fatalf("%s ownership = %+v", where, ownership)
		}
		raw, err := json.Marshal(ownership)
		must(err)
		for _, want := range []string{`"userId":"` + admin.UserID + `"`, `"userName":"Example Admin"`} {
			if !strings.Contains(string(raw), want) || strings.Contains(string(raw), `"tokenId"`) {
				t.Fatalf("%s ownership = %s, want the person", where, raw)
			}
		}
	}
	detail, err := f.groups.Read(f.ctx, f.owner.UserID, f.owner.ID, group.String())
	must(err)
	named("group detail", detail.Group.Ownership)
	page, err := f.groups.List(f.ctx, groups.ListInput{UserID: f.owner.UserID, SessionID: f.owner.ID})
	must(err)
	if len(page.Items) != 1 {
		t.Fatalf("groups = %+v", page.Items)
	}
	named("group list", page.Items[0].Ownership)
	assignments, err := console.ListGroupAssignments(f.ctx, f.owner, "", 10)
	must(err)
	if len(assignments.Items) != 1 {
		t.Fatalf("assignments = %+v", assignments.Items)
	}
	named("assignment list", assignments.Items[0].Ownership)

	// A browser edit of the owned group is refused as code-owned.
	_, err = f.groups.ReviseAt(f.ctx, groups.ReviseInput{UserID: f.owner.UserID, SessionID: f.owner.ID, GroupID: group.String(), Name: "Studio", EndpointIDs: []string{}, EnrolmentIDs: []string{}, IdempotencyDigest: digestOf("own edit"), RequestFingerprint: digestOf("own edit fingerprint")}, 1)
	var conflict *codeownership.Conflict
	if !errors.As(err, &conflict) || conflict.ResourceKey != "studio" {
		t.Fatalf("a browser edit of an owned group: %v", err)
	}
	if response := c.apply("console-own-apply-0002", again); response.Code != http.StatusOK {
		t.Fatalf("second apply=%d %s", response.Code, response.Body)
	}

	// An apply token still applies over a person's ownership, and is then named.
	server := httptest.NewTLSServer(f.router)
	t.Cleanup(server.Close)
	planner, err := fleetclient.New(server.URL, f.plan.Secret, server.Client().Transport)
	must(err)
	applier, err := fleetclient.New(server.URL, f.apply.Secret, server.Client().Transport)
	must(err)
	studio("Studio Two")
	reviewed, err := planner.PlanGit(f.ctx)
	must(err)
	_, err = applier.Apply(f.ctx, reviewed, reviewed.Plan.PlanDigest, "console-own-token-0001")
	must(err)
	detail, err = f.groups.Read(f.ctx, f.owner.UserID, f.owner.ID, group.String())
	must(err)
	if ownership := detail.Group.Ownership; ownership == nil || ownership.TokenID != f.apply.Token.ID {
		t.Fatalf("ownership after a token apply = %+v", ownership)
	}

	_, err = codeownership.NewService(pool).Suspend(f.ctx, codeownership.SuspendInput{UserID: f.owner.UserID, SessionID: f.owner.ID, Class: "profile_assignment", ResourceID: assignments.Items[0].AssignmentID.String(), Reason: "Studio emergency"})
	must(err)
	_, err = codeownership.NewService(pool).Suspend(f.ctx, codeownership.SuspendInput{UserID: f.owner.UserID, SessionID: f.owner.ID, Class: "group", ResourceID: group.String(), Reason: "Studio emergency"})
	must(err)
}

// The connection that counts is the one saved when the apply commits: a save
// cannot slip between reading it and applying.
func TestConsoleApplyHoldsTheGitConnection(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	pool := f.h.ApplicationPool()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	c := newConsoleGitFixture(t, f, f.owner, nil)
	// Another person saves. TestConsoleSaveWaitsForTheSamePersonsApply covers a
	// save by the applier.
	saver := seedAPITokenBrowserSession(f.ctx, t, f.h, authz.Admin)
	c.source.files["base/groups.json"] = "[" + gitGroup("macs", "Macs", "arm64") + "]"
	body := c.plan(t)
	settings := runtimesettings.NewStore(pool, runtimesettings.Shipped)
	until := func(what string, done func() bool) {
		t.Helper()
		for deadline := time.Now().Add(time.Minute); !done(); time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("timed out waiting for " + what)
			}
		}
	}
	waiting := func(query string) bool {
		var n int
		must(f.h.AdminPool().QueryRow(f.ctx, query).Scan(&n))
		return n > 0
	}

	// Stall the apply after it has started, on the group writer lease.
	lease, err := f.h.MigrationPool().BeginTx(f.ctx, pgx.TxOptions{})
	must(err)
	t.Cleanup(func() { _ = lease.Rollback(f.ctx) })
	_, err = lease.Exec(f.ctx, `SELECT singleton FROM group_protected_target_lease WHERE singleton FOR UPDATE`)
	must(err)
	applied := make(chan *httptest.ResponseRecorder, 1)
	go func() { applied <- c.apply("console-held-apply-01", body) }()
	until("the apply", func() bool {
		return waiting(`SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND query LIKE '%group_protected_target_lease%' AND pid<>pg_backend_pid()`)
	})
	saved := make(chan error, 1)
	go func() {
		_, err := settings.Update(f.ctx, saver, "fleet.git.environment", json.RawMessage(`"prod"`), 1)
		saved <- err
	}()
	var saveErr error
	early := false
	until("the save to finish or wait", func() bool {
		select {
		case saveErr = <-saved:
			early = true
			return true
		default:
			return waiting(`SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND NOT granted AND database=(SELECT oid FROM pg_database WHERE datname=current_database())`)
		}
	})
	must(lease.Rollback(f.ctx))
	response := <-applied
	if early {
		must(saveErr)
		requireApplyError(t, response, http.StatusConflict, "stale-plan")
		return
	}
	must(<-saved)
	if response.Code != http.StatusOK {
		t.Fatalf("apply before the save=%d %s", response.Code, response.Body)
	}

	// A save that is under way when the apply starts is seen by it.
	c.source.files["base/groups.json"] = "[" + gitGroup("macs", "Renamed Macs", "arm64") + "]"
	body = c.plan(t)
	row, err := f.h.MigrationPool().BeginTx(f.ctx, pgx.TxOptions{})
	must(err)
	t.Cleanup(func() { _ = row.Rollback(f.ctx) })
	_, err = row.Exec(f.ctx, `SELECT 1 FROM runtime_settings WHERE key='fleet.git.environment' FOR UPDATE`)
	must(err)
	go func() {
		_, err := settings.Update(f.ctx, saver, "fleet.git.environment", json.RawMessage(`"preprod"`), 2)
		saved <- err
	}()
	until("the save", func() bool {
		return waiting(`SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND query LIKE '%FROM runtime_settings WHERE key = $1 FOR UPDATE%' AND pid<>pg_backend_pid()`)
	})
	go func() { applied <- c.apply("console-held-apply-02", body) }()
	until("the apply to wait for the save", func() bool {
		return waiting(`SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND NOT granted AND database=(SELECT oid FROM pg_database WHERE datname=current_database())`)
	})
	must(row.Rollback(f.ctx))
	must(<-saved)
	requireApplyError(t, <-applied, http.StatusConflict, "stale-plan")
}
