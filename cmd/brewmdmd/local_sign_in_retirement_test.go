package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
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
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/compliance"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
	"github.com/m7kni/brewmdm-control-plane/internal/ownerread"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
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
	pool := h.ApplicationPool()
	trustConfig, err := config.LoadOIDCStartupTrust(environmentLookup(values))
	must(t, err)
	trust, err := oidc.NewStartupTrust(trustConfig)
	must(t, err)
	_, err = oidc.InitializeStartupBinding(ctx, pool, trust, client, audit.NewPostgresAppender())
	must(t, err)
	must(t, appschema.BindPublicOrigin(ctx, h.MigrationPool(), process.PublicOrigin))
	must(t, preflightInstanceKeys(ctx, pool, process, mailQuota, true))

	// Persist the predecessor's sign-in state rather than asking current
	// serving code to resolve authority on a schema with roles on users.
	ordinary, _, member := seedPreRetirementOwner(ctx, t, h, ordinaryOIDCOwnerSubject)
	protected, identity, reserved := seedPreRetirementOwner(ctx, t, h, oidcOnlySubject)
	bearer := seedPreRetirementCredential(ctx, t, h, ordinary)
	seedOIDCOnlyPast(ctx, t, h, oidcOnlyEnvironment(idp.server.URL))
	contacts := oidcOnlyFixtureDependencies(ctx, t, h, oidcOnlyEnvironment(idp.server.URL), client).identities
	contact := uuid.New()
	address := []byte(oidcOnlyContact)
	index, err := contacts.EmailBlindIndex(ctx, address)
	must(t, err)
	sealed, err := contacts.SealEmailIdentity(ctx, contact.String(), address)
	must(t, err)
	_, err = pool.Exec(ctx, `INSERT INTO user_email_identities (id,user_id,blind_index_version,blind_index,nonce,ciphertext,tag,state,source,oidc_identity_id)
		VALUES ($1,$2,1,$3,$4,$5,$6,'verified','oidc',$7)`, contact, protected, index[:], sealed.Nonce, sealed.Ciphertext, sealed.Tag, identity)
	must(t, err)
	pendingReport := enqueueOIDCOnlyReport(ctx, t, h)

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
	readDevices := func(console *firstOwnerConsole, secret string) (int, string) {
		request := httptest.NewRequest(http.MethodGet, firstOwnerOrigin+"/api/v1/devices", nil).WithContext(ctx)
		request.Header.Set("Authorization", "Bearer "+secret)
		response := console.record(request)
		// The rest of the page is the time it was evaluated.
		items, _, _ := strings.Cut(response.Body.String(), `"livenessEvaluation"`)
		return response.Code, items
	}
	var wantDeviceID, wantDeviceName string
	must(t, pool.QueryRow(ctx, `SELECT id::text,name FROM managed_endpoints WHERE id=$1 AND status='active'`, fixture.EndpointID).Scan(&wantDeviceID, &wantDeviceName))
	var upgradedDevices string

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
			for subject, want := range map[string]struct {
				account consoleAccount
				userID  uuid.UUID
			}{ordinaryOIDCOwnerSubject: {member, ordinary}, oidcOnlySubject: {reserved, protected}} {
				var session struct {
					UserID uuid.UUID `json:"userId"`
					Role   string    `json:"role"`
				}
				if status := console.call(want.account, http.MethodGet, "/api/v1/session", "", &session); status != http.StatusOK || session.Role != "owner" || session.UserID != want.userID {
					t.Errorf("%s: session after the upgrade = %d, role %q", subject, status, session.Role)
				}
			}
			status, devices := readDevices(console, bearer)
			if status != http.StatusOK || !strings.Contains(devices, `"items":[{`) || !strings.Contains(devices, wantDeviceID) || !strings.Contains(devices, wantDeviceName) {
				t.Fatalf("devices after the upgrade = %d %s, want the retained endpoint %s", status, devices, wantDeviceID)
			}
			if arm.harness == h {
				upgradedDevices = devices
				console.confirmIdentityProvider(member, ordinaryOIDCOwnerSubject)
				expires := time.Now().UTC().Add(time.Hour).Truncate(time.Second).Format(time.RFC3339)
				var minted apitoken.Minted
				mint := console.browserRequest(member, http.MethodPost, "/api/v1/access/api-tokens",
					`{"name":"fixture operations reader","scopes":["agent:operations"],"expiresAt":"`+expires+`"}`)
				if mint.Code != http.StatusCreated || json.Unmarshal(mint.Body.Bytes(), &minted) != nil || minted.Secret == "" {
					t.Fatalf("mint credential after the upgrade = %d", mint.Code)
				}
			} else if devices != upgradedDevices {
				t.Errorf("devices after restore and upgrade = %s, want %s", devices, upgradedDevices)
			}
			if status, _ := readDevices(console, bearer+"x"); status != http.StatusUnauthorized {
				t.Errorf("devices with a wrong credential = %d, want 401", status)
			}
			assertOIDCOnlyReportDelivery(ctx, t, arm.harness, process, pendingReport, 2)
			process.mail.messages = nil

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
			if status := console.call(repaired, http.MethodGet, "/api/v1/session", "", &session); status != http.StatusOK || session.UserID != protected {
				t.Errorf("emergency session after the claim repair = %d", status)
			}

			assertOIDCOnlyReportMail(ctx, t, arm.harness, process, 3)
			assertOIDCOnlyMaintenance(ctx, t, arm.harness, console, member, process)
		})
	}
}

// seedPreRetirementOwner stores the role, bound identity and session as the
// predecessor did. The reserved identity uses the historical emergency writer.
func seedPreRetirementOwner(ctx context.Context, t *testing.T, h *testdb.Harness, subject string) (uuid.UUID, uuid.UUID, consoleAccount) {
	t.Helper()
	userID, identityID := uuid.New(), uuid.New()
	credentials, err := auth.NewSessionCredentials(auth.GeneralSession, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	token, csrf := auth.SessionCredentialDigests(credentials.SessionToken, credentials.CSRFToken)
	if err := store.WithTx(ctx, h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		var source any
		if subject == oidcOnlySubject {
			source = "emergency"
			if _, err := tx.Exec(ctx, `SELECT set_config('brewmdm.oidc_emergency_writer','on',true)`); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO users (id,role,state,role_source) VALUES ($1,'owner','active',$2)`, userID, source); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO oidc_identities (id,connection_id,issuer,subject,user_id)
			SELECT $1,id,issuer,$2,$3 FROM oidc_connections WHERE state='active'`, identityID, subject, userID); err != nil {
			return err
		}
		if subject == oidcOnlySubject {
			if _, err := tx.Exec(ctx, `UPDATE oidc_emergency_selectors SET protected_user_id=$1,protected_identity_id=$2,updated_at=transaction_timestamp() WHERE singleton`, userID, identityID); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `WITH signed_in AS (
			INSERT INTO sessions (user_id,scope,oidc_identity_id,token_digest,csrf_digest,fresh_at,created_at,last_seen_at,idle_expires_at,absolute_expires_at)
			VALUES ($1,'general',$2,$3,$4,transaction_timestamp()-interval '1 hour',transaction_timestamp(),transaction_timestamp(),transaction_timestamp()+interval '30 minutes',transaction_timestamp()+interval '12 hours')
			RETURNING id,user_id,created_at
		) INSERT INTO auth_user_sign_in_summaries (user_id,session_id,signed_in_at,method)
		SELECT user_id,id,created_at,'sso' FROM signed_in`, userID, identityID, token[:], csrf[:])
		return err
	}); err != nil {
		t.Fatalf("seed predecessor Owner and session: %v", err)
	}
	cookies, err := http.ParseCookie("__Host-brewmdm-session=" + base64.RawURLEncoding.EncodeToString(credentials.SessionToken) +
		"; __Host-brewmdm-csrf=" + base64.RawURLEncoding.EncodeToString(credentials.CSRFToken))
	if err != nil || len(cookies) != 2 {
		t.Fatal("invalid predecessor request cookies")
	}
	return userID, identityID, consoleAccount{session: cookies[0], csrf: cookies[1]}
}

func seedPreRetirementCredential(ctx context.Context, t *testing.T, h *testdb.Harness, owner uuid.UUID) string {
	t.Helper()
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(append([]byte("brewmdm.api-token.v1\x00"), raw[:]...))
	if _, err := h.ApplicationPool().Exec(ctx, `WITH credential AS (
		INSERT INTO api_tokens (id,name,token_digest,created_by_user_id,created_at,expires_at)
		VALUES ($1,'fixture operations reader',$2,$3,transaction_timestamp(),transaction_timestamp()+interval '1 hour') RETURNING id
	), granted AS (
		INSERT INTO api_token_scopes (token_id,scope) SELECT id,$4 FROM credential RETURNING token_id,scope
	) INSERT INTO api_token_audit_events (id,operation,actor_kind,actor_user_id,subject_token_id,scopes,occurred_at)
	SELECT gen_random_uuid(),'mint','browser-user',$3,token_id,ARRAY[scope],transaction_timestamp() FROM granted`, uuid.New(), digest[:], owner, string(apitoken.AgentOperations)); err != nil {
		t.Fatalf("seed predecessor API credential: %v", err)
	}
	return "bmdm_" + base64.RawURLEncoding.EncodeToString(raw[:])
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
