package fleetbrewfilesuite

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/access"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/scim"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
)

// SCIM deprovisioning is containment, like an access Disable: it revokes the
// deprovisioned user's API tokens in its own transaction, attributed to the
// SCIM bearer credential, and a later SCIM reactivation does not restore them.
// Every assertion goes through the mounted SCIM routes and the bearer boundary
// the fleet-config routes mount.

type scimDeprovisionFixture struct {
	*minterLifecycleFixture
	router       http.Handler
	bearer       string
	credentialID string
	scimID       string
	minted       []apitoken.Minted
	survivor     apitoken.Minted
}

type scimDeprovisionSessions struct{}

func (scimDeprovisionSessions) AuthorizeReportRequest(*http.Request, authz.Capability) (auth.Session, error) {
	return auth.Session{ID: uuid.NewString(), UserID: uuid.NewString(), Scope: authz.GeneralSession}, nil
}

// newSCIMDeprovisionFixture mints export, plan and apply tokens as the minter
// while it is an Owner, then makes the minter a SCIM-managed Operator by direct
// write. No product path leaves an Operator holding a fleet-config token
// today (minting needs Owner or Admin; demotion and Disable revoke), so the fixture
// stands in for a token that outlived its minter's Owner role; SCIM refuses to
// deprovision an Owner. Use is then refused 403 by the live minter-role check
// until deprovisioning revokes the token, after which it is refused 401.
func newSCIMDeprovisionFixture(t *testing.T) *scimDeprovisionFixture {
	t.Helper()
	f := &scimDeprovisionFixture{minterLifecycleFixture: newMinterLifecycleFixture(t)}
	f.minted = []apitoken.Minted{
		f.mint(f.minter, "scim-export", apitoken.FleetConfigExport),
		f.mint(f.minter, "scim-plan", apitoken.FleetConfigPlan),
		f.mint(f.minter, "scim-apply", apitoken.FleetConfigApply),
	}
	f.survivor = f.mint(f.bystand, "scim-bystander-plan", apitoken.FleetConfigPlan)
	pool := f.h.ApplicationPool()
	if _, err := pool.Exec(f.ctx, `UPDATE access_assignments SET role='operator',current_role_event_id=NULL WHERE user_id=$1`, f.minter.UserID); err != nil {
		t.Fatal(err)
	}
	// SCIM correlates by the provider subject, which the requests below name.
	oidc, scimID := testdb.EnsureIdentity(f.ctx, t, pool, f.minter.UserID), uuid.New()
	if _, err := pool.Exec(f.ctx, `UPDATE oidc_identities SET subject='minter-subject' WHERE id=$1`, oidc); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(f.ctx, `INSERT INTO scim_identities (id,external_id,user_name,user_id,oidc_identity_id,oidc_issuer,oidc_subject,active,created_at,updated_at) SELECT $1,subject,'minter@example.test',user_id,id,issuer,subject,true,clock_timestamp(),clock_timestamp() FROM oidc_identities WHERE id=$2`, scimID, oidc); err != nil {
		t.Fatal(err)
	}
	service, err := scim.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	if f.bearer, err = service.RotateBearer(f.ctx, f.actor); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(f.ctx, `SELECT id::text FROM scim_bearer_credentials WHERE state='active'`).Scan(&f.credentialID); err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := httpapi.MountSCIMRoutes(router, &httpapi.SCIMRoutesConfig{Service: service, Sessions: scimDeprovisionSessions{}, ExpectedOrigin: "https://console.example.test"}); err != nil {
		t.Fatal(err)
	}
	f.router, f.scimID = router, scimID.String()
	return f
}

func (f *scimDeprovisionFixture) scim(method, body string) int {
	request := httptest.NewRequest(method, "/scim/v2/Users/"+f.scimID, strings.NewReader(body))
	if body != "" {
		request.Header.Set("Content-Type", "application/scim+json")
	}
	request.Header.Set("Authorization", "Bearer "+f.bearer)
	response := httptest.NewRecorder()
	f.router.ServeHTTP(response, request)
	return response.Code
}

const (
	scimDeactivatePut   = `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"externalId":"minter-subject","userName":"minter@example.test","active":false}`
	scimReactivatePut   = `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"externalId":"minter-subject","userName":"minter@example.test","active":true}`
	scimDeactivatePatch = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"Replace","path":"active","value":false}]}`
)

// expectUse checks the export and plan bearer routes and apply preflight.
func (f *scimDeprovisionFixture) expectUse(label string, want int) {
	f.t.Helper()
	f.expectStatus(label, apitoken.FleetConfigExport, f.minted[0].Secret, want)
	f.expectStatus(label, apitoken.FleetConfigPlan, f.minted[1].Secret, want)
	wantApply := apitoken.ErrForbidden
	if want == http.StatusUnauthorized {
		wantApply = apitoken.ErrUnauthorized
	}
	if err := f.tokens.PreflightApply(f.ctx, f.minted[2].Secret); !errors.Is(err, wantApply) {
		f.t.Fatalf("%s apply preflight=%v, want %v", label, err, wantApply)
	}
}

// expectSCIMRevocation checks each token row and its one revoke audit row:
// revoked by the SCIM credential and no user, of exactly the token's scopes.
func (f *scimDeprovisionFixture) expectSCIMRevocation() {
	f.t.Helper()
	for _, minted := range f.minted {
		var revoked, byUser bool
		var byCredential string
		var revokes, scimRevokes int
		var scopesMatch bool
		if err := f.h.ApplicationPool().QueryRow(f.ctx, `
			SELECT token.revoked_at IS NOT NULL, token.revoked_by_user_id IS NOT NULL, COALESCE(token.revoked_by_scim_credential_id::text,''),
				(SELECT count(*) FROM api_token_audit_events WHERE subject_token_id=token.id AND operation='revoke'),
				(SELECT count(*) FROM api_token_audit_events WHERE subject_token_id=token.id AND operation='revoke' AND actor_kind='scim-credential' AND actor_scim_credential_id=$2 AND actor_user_id IS NULL AND actor_token_id IS NULL),
				(SELECT bool_and(event.scopes = ARRAY(SELECT scope FROM api_token_scopes WHERE token_id=token.id ORDER BY scope)) FROM api_token_audit_events AS event WHERE event.subject_token_id=token.id AND event.operation='revoke')
			FROM api_tokens AS token WHERE token.id=$1`, minted.Token.ID, f.credentialID).Scan(&revoked, &byUser, &byCredential, &revokes, &scimRevokes, &scopesMatch); err != nil {
			f.t.Fatal(err)
		}
		if !revoked || byUser || byCredential != f.credentialID || revokes != 1 || scimRevokes != 1 || !scopesMatch {
			f.t.Fatalf("token %s revoked=%t byUser=%t byCredential=%q revokes=%d scimRevokes=%d scopesMatch=%t, want one SCIM-credential revoke", minted.Token.ID, revoked, byUser, byCredential, revokes, scimRevokes, scopesMatch)
		}
	}
	f.expectNotRevoked(f.survivor)
}

func TestSCIMDeprovisioningRevokesMinterTokens(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, method, body string
		want               int
	}{
		{"delete", http.MethodDelete, "", http.StatusNoContent},
		{"patch active false", http.MethodPatch, scimDeactivatePatch, http.StatusOK},
		{"put active false", http.MethodPut, scimDeactivatePut, http.StatusNoContent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSCIMDeprovisionFixture(t)
			f.expectUse("before deprovisioning", http.StatusForbidden)

			if got := f.scim(tc.method, tc.body); got != tc.want {
				t.Fatalf("SCIM %s status=%d, want %d", tc.method, got, tc.want)
			}
			f.expectUse("after deprovisioning", http.StatusUnauthorized)
			f.expectSCIMRevocation()
			f.expectStatus("bystander plan", apitoken.FleetConfigPlan, f.survivor.Secret, http.StatusNoContent)

			// Neither SCIM reactivation nor a restored Owner role revives them.
			if got := f.scim(http.MethodPut, scimReactivatePut); got != http.StatusOK {
				t.Fatalf("SCIM reactivation status=%d", got)
			}
			if err := rolefixture.Set(f.ctx, f.h.ApplicationPool(), rolefixture.RoleSpec{UserID: uuid.MustParse(f.minter.UserID), Role: "owner", Source: "local"}); err != nil {
				t.Fatal(err)
			}
			var restored bool
			if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT EXISTS (SELECT FROM users u JOIN access_assignments a ON a.user_id=u.id WHERE u.id=$1 AND u.state='active' AND a.role='owner')`, f.minter.UserID).Scan(&restored); err != nil || !restored {
				t.Fatalf("restore active Owner: %v", err)
			}
			f.expectUse("after reactivation", http.StatusUnauthorized)
			f.expectSCIMRevocation()
			f.expectNoTokenMaterial(append(f.minted, f.survivor)...)
		})
	}
}

// The revocation runs inside the deprovisioning transaction. A trigger on the
// deprovisioning's own SCIM audit row, its last write, records through a
// non-transactional sequence how many minter tokens that transaction has
// already revoked, then fails it: every revocation must roll back with the
// disable.
func TestSCIMDeprovisioningRevokesInItsOwnTransaction(t *testing.T) {
	t.Parallel()
	f := newSCIMDeprovisionFixture(t)
	if _, err := f.h.MigrationPool().Exec(f.ctx, `
		CREATE SEQUENCE scim_revocation_probe MINVALUE 0 START 0;
		GRANT USAGE, SELECT, UPDATE ON SEQUENCE scim_revocation_probe TO brewmdm_app;
		CREATE FUNCTION fail_scim_deactivation() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			PERFORM setval('scim_revocation_probe', (SELECT count(*) FROM api_tokens AS token JOIN scim_identities AS identity ON identity.user_id=token.created_by_user_id WHERE identity.id::text=NEW.subject_id AND token.revoked_at IS NOT NULL), true);
			RAISE EXCEPTION 'injected deprovisioning failure';
		END
		$$;
		CREATE TRIGGER fail_scim_deactivation BEFORE INSERT ON scim_provisioning_audit_events
		FOR EACH ROW WHEN (NEW.operation = 'user.deactivate') EXECUTE FUNCTION fail_scim_deactivation()`); err != nil {
		t.Fatal(err)
	}
	if got := f.scim(http.MethodDelete, ""); got != http.StatusServiceUnavailable {
		t.Fatalf("failed deprovisioning status=%d, want 503", got)
	}
	var revokedInside int
	if err := f.h.AdminPool().QueryRow(f.ctx, `SELECT last_value FROM scim_revocation_probe`).Scan(&revokedInside); err != nil {
		t.Fatal(err)
	}
	if revokedInside != len(f.minted) {
		t.Fatalf("tokens revoked inside the failed deprovisioning=%d, want %d", revokedInside, len(f.minted))
	}
	var state string
	var active bool
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT u.state,s.active FROM users u JOIN scim_identities s ON s.user_id=u.id WHERE u.id=$1`, f.minter.UserID).Scan(&state, &active); err != nil {
		t.Fatal(err)
	}
	if state != "active" || !active {
		t.Fatalf("after the failed deprovisioning user=%s scim active=%t, want both rolled back", state, active)
	}
	for _, minted := range f.minted {
		f.expectNotRevoked(minted)
	}
	f.expectUse("after failed deprovisioning", http.StatusForbidden)

	if _, err := f.h.MigrationPool().Exec(f.ctx, `DROP TRIGGER fail_scim_deactivation ON scim_provisioning_audit_events`); err != nil {
		t.Fatal(err)
	}
	if got := f.scim(http.MethodDelete, ""); got != http.StatusNoContent {
		t.Fatalf("deprovisioning status=%d", got)
	}
	f.expectSCIMRevocation()

	// An Owner revoking an already SCIM-revoked token keeps its one revoker.
	if err := f.tokens.Revoke(f.ctx, f.actor, f.minted[0].Token.ID); err != nil {
		t.Fatalf("owner revoke of a SCIM-revoked token: %v", err)
	}
	var byUser bool
	var byCredential string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT revoked_by_user_id IS NOT NULL,COALESCE(revoked_by_scim_credential_id::text,'') FROM api_tokens WHERE id=$1`, f.minted[0].Token.ID).Scan(&byUser, &byCredential); err != nil {
		t.Fatal(err)
	}
	if byUser || byCredential != f.credentialID {
		t.Fatalf("after owner re-revoke byUser=%t byCredential=%q, want the SCIM credential alone", byUser, byCredential)
	}
	f.expectSCIMRevocation() // A no-op owner revoke must not append a second revoker event.
}

// Deprovisioning locks the minter's tokens straight after the SCIM identity
// and before the OIDC identity and user, the order apply revalidation (token,
// then minter FOR SHARE) and the access lifecycle (tokens, then users) take.
// The trigger pauses deprovisioning at its user write; a concurrent apply
// revalidation or access Disable must then queue behind its token lock. With
// the token lock taken late, either would hold the token while deprovisioning
// waits for it, and Postgres would abort one side with 40P01.
func TestSCIMDeprovisioningLocksTokensBeforeUser(t *testing.T) {
	t.Parallel()
	const pauseKey = 358001
	for _, tc := range []struct {
		name  string
		start func(f *scimDeprovisionFixture, admitted apitoken.Actor) (<-chan error, func())
		check func(t *testing.T, err error)
	}{
		{
			name: "apply revalidation",
			start: func(f *scimDeprovisionFixture, admitted apitoken.Actor) (<-chan error, func()) {
				result := make(chan error, 1)
				tx, err := f.h.ApplicationPool().Begin(f.ctx)
				if err != nil {
					f.t.Fatal(err)
				}
				go func() { result <- f.tokens.RevalidateApplyInTx(f.ctx, tx, f.minted[2].Secret, admitted) }()
				return result, func() { _ = tx.Rollback(f.ctx) }
			},
			check: func(t *testing.T, err error) {
				if !errors.Is(err, apitoken.ErrUnauthorized) {
					t.Fatalf("apply revalidation beside deprovisioning=%v, want unauthorized", err)
				}
			},
		},
		{
			name: "access disable",
			start: func(f *scimDeprovisionFixture, _ apitoken.Actor) (<-chan error, func()) {
				result := make(chan error, 1)
				go func() { result <- f.access.ChangeLifecycle(f.ctx, f.actor, f.minter.UserID, "disable") }()
				return result, func() {}
			},
			check: func(t *testing.T, err error) {
				if !errors.Is(err, access.ErrConflict) {
					t.Fatalf("access disable beside deprovisioning=%v, want conflict (already disabled)", err)
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSCIMDeprovisionFixture(t)
			if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE access_assignments SET role='owner',current_role_event_id=NULL WHERE user_id=$1`, f.minter.UserID); err != nil {
				t.Fatal(err)
			}
			admitted, err := f.tokens.AdmitApply(f.ctx, f.minted[2].Secret)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE access_assignments SET role='operator',current_role_event_id=NULL WHERE user_id=$1`, f.minter.UserID); err != nil {
				t.Fatal(err)
			}
			if _, err := f.h.MigrationPool().Exec(f.ctx, `
				CREATE FUNCTION pause_scim_deprovisioning() RETURNS trigger LANGUAGE plpgsql AS $$
				BEGIN
					PERFORM pg_advisory_xact_lock_shared(358001);
					RETURN NEW;
				END
				$$;
				CREATE TRIGGER pause_scim_deprovisioning BEFORE UPDATE ON users
				FOR EACH ROW WHEN (OLD.state IS DISTINCT FROM NEW.state) EXECUTE FUNCTION pause_scim_deprovisioning()`); err != nil {
				t.Fatal(err)
			}
			gate, err := f.h.AdminPool().Acquire(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer gate.Release()
			if _, err := gate.Exec(f.ctx, `SELECT pg_advisory_lock($1)`, pauseKey); err != nil {
				t.Fatal(err)
			}
			deprovisioned := make(chan int, 1)
			go func() { deprovisioned <- f.scim(http.MethodDelete, "") }()
			ticker := time.NewTicker(5 * time.Millisecond)
			defer ticker.Stop()
			for paused := false; !paused; {
				var count int
				if err := f.h.AdminPool().QueryRow(f.ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event='advisory'`).Scan(&count); err != nil {
					t.Fatal(err)
				}
				paused = count > 0
				if !paused {
					select {
					case code := <-deprovisioned:
						t.Fatalf("deprovisioning finished before pausing: %d", code)
					case <-ticker.C:
					case <-f.ctx.Done():
						t.Fatal(f.ctx.Err())
					}
				}
			}

			result, cleanup := tc.start(f, admitted)
			defer cleanup()
			// Deprovisioning takes the Owner invariant lock before the tokens
			// (#1667), so an access Disable queues on that outer lock; apply
			// revalidation never takes it and queues on the token lock.
			wait := waitForLockWaiter[error]
			if tc.name == "access disable" {
				wait = waitForOwnerLockWaiter[error]
			}
			wait(t, f.minterLifecycleFixture, result, tc.name, f.minted[0].Token.ID, f.minted[1].Token.ID, f.minted[2].Token.ID)
			if _, err := gate.Exec(f.ctx, `SELECT pg_advisory_unlock($1)`, pauseKey); err != nil {
				t.Fatal(err)
			}

			select {
			case code := <-deprovisioned:
				if code != http.StatusNoContent {
					t.Fatalf("deprovisioning beside %s status=%d, want 204 without a deadlock", tc.name, code)
				}
			case <-f.ctx.Done():
				t.Fatal(f.ctx.Err())
			}
			select {
			case err := <-result:
				tc.check(t, err)
			case <-f.ctx.Done():
				t.Fatal(f.ctx.Err())
			}
			f.expectSCIMRevocation()
		})
	}
}
