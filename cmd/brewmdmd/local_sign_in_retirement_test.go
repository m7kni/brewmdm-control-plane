package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/compliance"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
	"github.com/m7kni/brewmdm-control-plane/internal/ownerread"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// localSignInSchemas are the schemas right before and right after the retired
// sign-in tables go. The step is found by what it does, not by its number.
func localSignInSchemas(t *testing.T) (before, after appschema.Source) {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(source.Steps, func(step appschema.Step) bool {
		return bytes.Contains(step.SQL, []byte("DROP TABLE public.nonproduction_oidc_seed;"))
	})
	if index < 0 {
		t.Fatal("missing local sign-in retirement migration")
	}
	after = source
	if index+1 < len(source.Steps) {
		after = fingerprinttest.SnapshotSource(t, source, index+1)
	}
	return fingerprinttest.SnapshotSource(t, source, index), after
}

// #1670 AC2, #1671 AC3: a populated database from the release before the drop is
// upgraded in place, and a backup taken before the upgrade is restored and then
// upgraded. Both keep every row outside the retired tables and go on serving the
// same sessions, credential, report contact and send quota. The restored backup is
// also the only way back: the older schema accepts it and refuses the upgraded one.
func TestLocalSignInRetirementUpgradeAndRestore(t *testing.T) {
	_, _, _ = commandTelemetryCollector(t)
	ctx := t.Context()
	must := func(t *testing.T, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	idp := newFixtureIdentityProvider(t)
	client := idp.server.Client()
	emergency := map[string]any{oidcOnlyClaim: true, "email": oidcOnlyContact, "email_verified": true}
	idp.claims = map[string]map[string]any{oidcOnlySubject: emergency}
	values := servingEnvironment(idp.server.URL)
	values["BREWMDM_DEPLOYMENT_ENVIRONMENT"] = "development"
	values["BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY_VERSION"] = "1"
	values["BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY"] = recoveryFixtureKey(0x23)
	for key, value := range values {
		t.Setenv(key, value)
	}
	process, err := config.LoadOperational(environmentLookup(values))
	must(t, err)
	mailQuota, err := config.LoadMailQuotaKey(environmentLookup(values))
	must(t, err)

	// The release before the drop: device custody, an ordinary Owner, a past
	// invitation run and a spent mail quota, all under an applied binding.
	predecessor, retired := localSignInSchemas(t)
	h := testdb.StartWithSchema(t, predecessor)
	fixture := fingerprinttest.SeedCustodyAndBindings(ctx, t, h)
	ordinary := seedOrdinaryOIDCOwner(ctx, t, h, idp)
	seedOIDCOnlyPast(ctx, t, h, oidcOnlyEnvironment(idp.server.URL))
	trustConfig, err := config.LoadOIDCStartupTrust(environmentLookup(values))
	must(t, err)
	trust, err := oidc.NewStartupTrust(trustConfig)
	must(t, err)
	_, err = oidc.PreflightStartupBinding(ctx, h.ApplicationPool(), trust, client)
	must(t, err)
	_, err = oidc.ApplyStartupBinding(ctx, h.ApplicationPool(), trust, audit.NewPostgresAppender())
	must(t, err)
	must(t, appschema.BindPublicOrigin(ctx, h.MigrationPool(), process.PublicOrigin))
	must(t, preflightInstanceKeys(ctx, h.ApplicationPool(), process, mailQuota, true))

	limits, err := adminapi.LimitsV1()
	must(t, err)
	start := func(t *testing.T, harness *testdb.Harness) (oidcOnlyProcess, *firstOwnerConsole) {
		t.Helper()
		pool := harness.ApplicationPool()
		started, err := startOIDCOnly(ctx, t, harness, oidcOnlyEnvironment(idp.server.URL), client, func(routes *httpapi.RouterConfig, deps oidcOnlyDependencies) {
			tokens, err := newServingAPITokenService(pool)
			must(t, err)
			routes.APITokens = &httpapi.APITokenRoutesConfig{Sessions: routes.BrowserSessions, Service: tokens, ExpectedOrigin: firstOwnerOrigin}
			routes.OwnerWaveTwo = &httpapi.OwnerWaveTwoRoutesConfig{
				Sessions: routes.BrowserSessions, Reads: ownerread.NewService(pool, limits.PageItems, limits.ResponseBytes),
				Activation: policy.NewService(pool, nil, deps.appender), Compliance: compliance.NewService(pool, deps.appender),
				ExpectedOrigin: firstOwnerOrigin, CursorUTF8Bytes: limits.CursorUTF8Bytes, ResponseBytes: limits.ResponseBytes,
			}
		})
		must(t, err)
		return started, &firstOwnerConsole{t: t, idp: idp, handler: started.handler}
	}
	first, console := start(t, h)
	member, reserved := console.signIn(ordinaryOIDCOwnerSubject), console.signIn(oidcOnlySubject)
	assertOIDCOnlyReportMail(ctx, t, h, first, 2)
	console.confirmIdentityProvider(member, ordinaryOIDCOwnerSubject)
	expires := time.Now().UTC().Add(time.Hour).Truncate(time.Second).Format(time.RFC3339)
	var minted apitoken.Minted
	mint := console.browserRequest(member, http.MethodPost, "/api/v1/access/api-tokens",
		`{"name":"fixture operations reader","scopes":["agent:operations"],"expiresAt":"`+expires+`"}`)
	if mint.Code != http.StatusCreated || json.Unmarshal(mint.Body.Bytes(), &minted) != nil || minted.Secret == "" {
		t.Fatalf("mint credential = %d", mint.Code)
	}
	readDevices := func(console *firstOwnerConsole, secret string) (int, string) {
		request := httptest.NewRequest(http.MethodGet, firstOwnerOrigin+"/api/v1/devices", nil).WithContext(ctx)
		request.Header.Set("Authorization", "Bearer "+secret)
		response := console.record(request)
		// The rest of the page is the time it was evaluated.
		items, _, _ := strings.Cut(response.Body.String(), `"livenessEvaluation"`)
		return response.Code, items
	}
	status, devices := readDevices(console, minted.Secret)
	if status != http.StatusOK || !strings.Contains(devices, `"items":[{`) || !strings.Contains(devices, fixture.EndpointID.String()) {
		t.Fatalf("devices before the upgrade = %d %s, want the retained endpoint %s", status, devices, fixture.EndpointID)
	}

	backup := h.RestoredCopy(t)
	saved := recoveryRowDigests(t, h)
	if !maps.Equal(saved, recoveryRowDigests(t, backup)) {
		t.Fatal("the restored backup differs from its source")
	}
	// The release before the drop runs on its own backup.
	must(t, appschema.Apply(ctx, backup.MigrationPool(), predecessor))

	for _, arm := range []struct {
		name    string
		harness *testdb.Harness
	}{{"in place", h}, {"restored backup", backup}} {
		t.Run(arm.name, func(t *testing.T) {
			useRecoveryFixtureDatabase(t, arm.harness)
			before, sessions := recoveryRowDigests(t, arm.harness), keptSessions(t, arm.harness)
			var out bytes.Buffer
			if err := run(ctx, []string{"recovery-check"}, &out); err == nil || err.Error() != "recovery check requires this release's schema marker" || out.Len() != 0 {
				t.Fatalf("recovery check before the upgrade = %v, want the schema marker refusal", err)
			}
			must(t, appschema.Apply(ctx, arm.harness.MigrationPool(), retired))
			assertOnlyRetiredTablesWent(t, before, recoveryRowDigests(t, arm.harness))
			upgrade := process
			upgrade.MigrationDatabaseURL = os.Getenv("BREWMDM_MIGRATION_DATABASE_URL")
			must(t, prepareSchemaWithAssetKeys(ctx, upgrade, mailQuota, nil))
			after := recoveryRowDigests(t, arm.harness)
			if keptSessions(t, arm.harness) != sessions {
				t.Error("the upgrade changed a session")
			}
			must(t, run(ctx, []string{"recovery-check"}, &out))
			if !maps.Equal(after, recoveryRowDigests(t, arm.harness)) {
				t.Error("recovery check changed the upgraded database")
			}
			// The release before the drop refuses the upgraded database.
			if err := appschema.Apply(ctx, arm.harness.MigrationPool(), predecessor); !errors.Is(err, appschema.ErrSchemaMismatch) {
				t.Errorf("older schema on the upgraded database = %v, want a mismatch", err)
			}

			process, console := start(t, arm.harness)
			for subject, account := range map[string]consoleAccount{ordinaryOIDCOwnerSubject: member, oidcOnlySubject: reserved} {
				var session struct {
					UserID uuid.UUID `json:"userId"`
					Role   string    `json:"role"`
				}
				if status := console.call(account, http.MethodGet, "/api/v1/session", "", &session); status != http.StatusOK || session.Role != "owner" || (session.UserID == ordinary) != (subject == ordinaryOIDCOwnerSubject) {
					t.Errorf("%s: session after the upgrade = %d, role %q", subject, status, session.Role)
				}
			}
			if status, got := readDevices(console, minted.Secret); status != http.StatusOK || got != devices {
				t.Errorf("devices after the upgrade = %d %s, want %s", status, got, devices)
			}
			if status, _ := readDevices(console, minted.Secret+"x"); status != http.StatusUnauthorized {
				t.Errorf("devices with a wrong credential = %d, want 401", status)
			}

			// The provider stops sending the emergency claim: the sign-in gets no
			// session and the reserved Owner's earlier one ends. The ordinary Owner
			// is untouched. Once the claim is repaired the reserved Owner signs in.
			t.Cleanup(func() { idp.claims[oidcOnlySubject] = emergency })
			idp.claims[oidcOnlySubject] = map[string]any{"email": oidcOnlyContact, "email_verified": true}
			sessionRows := func() (count int) {
				must(t, arm.harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM sessions`).Scan(&count))
				return count
			}
			kept := sessionRows()
			for _, cookie := range console.signInCallback(oidcOnlySubject).Result().Cookies() {
				if cookie.Name == reserved.session.Name && cookie.Value != "" {
					t.Error("emergency sign-in without its claim set a session")
				}
			}
			if got := sessionRows(); got != kept {
				t.Errorf("emergency sign-in without its claim: %d stored sessions, want %d", got, kept)
			}
			for name, want := range map[string]struct {
				account       consoleAccount
				authenticated bool
			}{"reserved": {reserved, false}, "ordinary": {member, true}} {
				var view struct {
					Authenticated bool `json:"authenticated"`
				}
				if status := console.call(want.account, http.MethodGet, "/api/v1/session", "", &view); status != http.StatusOK || view.Authenticated != want.authenticated {
					t.Errorf("%s Owner session after the missing claim = %d, authenticated %t, want %t", name, status, view.Authenticated, want.authenticated)
				}
			}
			idp.claims[oidcOnlySubject] = emergency
			repaired := console.signIn(oidcOnlySubject)
			var session struct {
				UserID uuid.UUID `json:"userId"`
			}
			if status := console.call(repaired, http.MethodGet, "/api/v1/session", "", &session); status != http.StatusOK || session.UserID == uuid.Nil || session.UserID == ordinary {
				t.Errorf("emergency session after the claim repair = %d", status)
			}

			assertOIDCOnlyReportMail(ctx, t, arm.harness, process, 3)
			assertOIDCOnlyMaintenance(ctx, t, arm.harness, console, member, process)
		})
	}
}

// assertOnlyRetiredTablesWent compares every table by its rows. Sessions lose a
// column and the schema records move on; their callers compare those.
func assertOnlyRetiredTablesWent(t *testing.T, before, after map[string]string) {
	t.Helper()
	changed := map[string]bool{"public.sessions": true, "public.brewmdm_schema_state": true, "public.brewmdm_schema_migrations": true}
	populated, dropped := 0, 0
	for table, want := range before {
		got, present := after[table]
		switch {
		case !present:
			dropped++
			if !strings.HasPrefix(want, "0:") {
				t.Errorf("%s went with rows in it", table)
			}
		case !changed[table] && got != want:
			t.Errorf("%s changed: %s, want %s", table, got, want)
		case !strings.HasPrefix(want, "0:"):
			populated++
		}
	}
	for table := range after {
		if _, known := before[table]; !known {
			t.Errorf("%s is new", table)
		}
	}
	if dropped != 24 || populated < 20 {
		t.Errorf("%d tables went and %d populated tables were compared, want 24 and at least 20", dropped, populated)
	}
}

// keptSessions is every session without the column that goes.
func keptSessions(t *testing.T, h *testdb.Harness) string {
	t.Helper()
	var rows string
	if err := h.AdminPool().QueryRow(t.Context(), `SELECT coalesce(jsonb_agg(to_jsonb(s)-'fresh_credential_id' ORDER BY id),'[]')::text FROM sessions s`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	return rows
}
