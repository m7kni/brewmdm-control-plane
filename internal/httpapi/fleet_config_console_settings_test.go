package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

// A person who applies a settings plan in the console is recorded with their
// session, and holds no more right over a suspended setting than their role has.
func TestConsoleApplySetsSettingsAsThePerson(t *testing.T) {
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
	c := newConsoleGitFixture(t, f, admin, nil)
	c.source.files["base/settings.json"] = "[" + gitSetting("local-writes", "homebrew.allowLocalWrites", "false") + "]"
	apply := func(person auth.Session, key string) *httptest.ResponseRecorder {
		t.Helper()
		f.router = f.composeWith(false, func(config *RouterConfig) {
			config.FleetConfig.gitTransport = c.source
			config.FleetConfig.Sessions = ownerWaveTwoSessionsStub{session: person}
			config.APITokens = &APITokenRoutesConfig{Sessions: ownerWaveTwoSessionsStub{session: person}, Service: f.tokens, ExpectedOrigin: "https://console.example.test"}
		})
		return c.apply(key, c.plan(t))
	}
	state := func() string {
		t.Helper()
		var state string
		must(pool.QueryRow(f.ctx, `SELECT state FROM fleet_config_resource_ownership WHERE resource_key='local-writes'`).Scan(&state))
		return state
	}

	if response := apply(admin, "console-settings-0001"); response.Code != http.StatusOK {
		t.Fatalf("Admin's console apply = %d %s", response.Code, response.Body)
	}
	var user, session, use, audited *string
	must(pool.QueryRow(f.ctx, `SELECT updated_by_user_id::text,updated_by_session_id::text,agent_use_id::text,
 (SELECT data->>'sessionId' FROM audit_events WHERE event_type='settings.runtime.changed' AND actor_user_id=s.updated_by_user_id AND data->>'key'=s.key)
FROM runtime_settings s WHERE key='homebrew.allowLocalWrites' AND value='false'`).Scan(&user, &session, &use, &audited))
	if user == nil || *user != admin.UserID || session == nil || *session != admin.ID || use != nil || audited == nil || *audited != admin.ID {
		t.Fatalf("setting saved by user %v, session %v and use %v, audited with session %v", user, session, use, audited)
	}

	_, err := codeownership.NewService(pool).Suspend(f.ctx, codeownership.SuspendInput{UserID: f.owner.UserID, SessionID: f.owner.ID, Class: runtimesettings.SettingResourceClass,
		ResourceID: runtimesettings.SettingResourceID("homebrew.allowLocalWrites").String(), Reason: "fixture"})
	must(err)
	operator := seedAPITokenBrowserSession(f.ctx, t, f.h, authz.Operator)
	if response := apply(operator, "console-settings-0002"); response.Code != http.StatusForbidden || state() != "suspended" {
		t.Fatalf("Operator's console apply over a suspended setting = %d %s with ownership %q", response.Code, response.Body, state())
	}
	if response := apply(admin, "console-settings-0003"); response.Code != http.StatusOK || state() != "code-owned" {
		t.Fatalf("Admin's console apply over a suspended setting = %d %s with ownership %q", response.Code, response.Body, state())
	}
	_, err = codeownership.NewService(pool).Suspend(f.ctx, codeownership.SuspendInput{UserID: admin.UserID, SessionID: admin.ID, Class: runtimesettings.SettingResourceClass,
		ResourceID: runtimesettings.SettingResourceID("homebrew.allowLocalWrites").String(), Reason: "fixture"})
	must(err)
	if response := apply(f.owner, "console-settings-0004"); response.Code != http.StatusOK || state() != "code-owned" {
		t.Fatalf("Owner's console apply = %d %s with ownership %q", response.Code, response.Body, state())
	}
}

// A person who saves a setting while their own apply of it runs waits for the
// apply, and is then told that Git owns the setting. Neither ends in a deadlock.
func TestConsoleSaveWaitsForTheSamePersonsApply(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	c := newConsoleGitFixture(t, f, f.owner, nil)
	c.source.files["base/settings.json"] = "[" + gitSetting("local-writes", "homebrew.allowLocalWrites", "false") + "]"
	body := c.plan(t)
	settings := runtimesettings.NewStore(f.h.ApplicationPool(), runtimesettings.Shipped)
	waits := func(what, query string) {
		t.Helper()
		for deadline := time.Now().Add(time.Minute); ; time.Sleep(20 * time.Millisecond) {
			var n int
			must(f.h.AdminPool().QueryRow(f.ctx, query).Scan(&n))
			if n > 0 {
				return
			}
			if time.Now().After(deadline) {
				t.Fatal("timed out waiting for " + what)
			}
		}
	}

	// Stall the apply where it holds the setting and has not yet read its actor.
	lease, err := f.h.MigrationPool().Begin(f.ctx)
	must(err)
	t.Cleanup(func() { _ = lease.Rollback(f.ctx) })
	_, err = lease.Exec(f.ctx, `SELECT singleton FROM group_protected_target_lease WHERE singleton FOR UPDATE`)
	must(err)
	applied, saved := make(chan *httptest.ResponseRecorder, 1), make(chan error, 1)
	go func() { applied <- c.apply("console-same-person-01", body) }()
	waits("the apply", `SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND query LIKE '%group_protected_target_lease%' AND pid<>pg_backend_pid()`)
	go func() {
		_, err := settings.Update(f.ctx, f.owner, "homebrew.allowLocalWrites", json.RawMessage(`true`), 0)
		saved <- err
	}()
	waits("the save", `SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND NOT granted AND database=(SELECT oid FROM pg_database WHERE datname=current_database())`)
	must(lease.Rollback(f.ctx))

	response, saveErr := <-applied, <-saved
	if response.Code != http.StatusOK {
		t.Errorf("apply during a save by the same person = %d %s", response.Code, response.Body)
	}
	var owned *codeownership.Conflict
	if !errors.As(saveErr, &owned) || owned.Code != "code-owned" {
		t.Errorf("save during an apply by the same person = %v, want code-owned", saveErr)
	}
}

// Exactly one of a session and a credential use can apply a setting.
func TestGitSettingNeedsOneActor(t *testing.T) {
	t.Parallel()
	for _, by := range []runtimesettings.GitActor{{}, {User: uuid.New()}, {User: uuid.New(), Session: uuid.New(), Use: uuid.New()}} {
		if err := runtimesettings.ApplyGit(t.Context(), nil, by, "homebrew.allowLocalWrites", []byte("false")); err != runtimesettings.ErrForbidden { //nolint:errorlint // the sentinel itself is returned.
			t.Fatalf("apply by %+v = %v", by, err)
		}
	}
}
