package apitoken_test

import (
	"context"
	"crypto/rand"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// API token custody under OIDC session authority: a human's mint needs an
// elevated session; revocation needs the signed-in session. A bearer call is
// decided from the database alone on its token, scope, expiry, revocation and
// current OIDC-backed minter.

type oidcCustody struct {
	t           *testing.T
	pool, admin *pgxpool.Pool
	connection  uuid.UUID
}

type oidcMinter struct {
	user, identity uuid.UUID
	session        auth.Session
}

func startOIDCCustody(t *testing.T) *oidcCustody {
	t.Helper()
	h := startAdmissionHarness(t)
	c := &oidcCustody{t: t, pool: h.ApplicationPool(), admin: h.AdminPool(), connection: uuid.New()}
	c.exec(`INSERT INTO oidc_connections (id,issuer,client_id,client_secret_reference,client_secret_version_locator,token_endpoint_auth_method,redirect_uri,discovery_document_uri,discovery_document_digest,authorization_endpoint,token_endpoint,jwks_uri,config_revision,config_digest,trust_digest) VALUES ($1,'https://issuer.example.test','client','secret://oidc/test','version/1','client_secret_basic','https://console.example.test/callback','https://issuer.example.test/discovery',sha256('d'),'https://issuer.example.test/authorize','https://issuer.example.test/token','https://issuer.example.test/jwks',1,sha256('c'),sha256('t'))`, c.connection)
	return c
}

func (c *oidcCustody) exec(query string, args ...any) {
	c.t.Helper()
	if _, err := c.pool.Exec(context.Background(), query, args...); err != nil {
		c.t.Fatalf("%v: %s", err, query)
	}
}

func (c *oidcCustody) count(query string, args ...any) (n int) {
	c.t.Helper()
	if err := c.pool.QueryRow(context.Background(), query, args...).Scan(&n); err != nil {
		c.t.Fatalf("%v: %s", err, query)
	}
	return n
}

// minter is a signed-in OIDC user whose proof is age old.
func (c *oidcCustody) minter(role authz.Role, age time.Duration) oidcMinter {
	c.t.Helper()
	ctx := context.Background()
	m := oidcMinter{user: uuid.New(), identity: uuid.New()}
	c.exec(`INSERT INTO users(id) VALUES($1)`, m.user)
	c.exec(`INSERT INTO access_assignments(user_id,role,limited) VALUES($1,$2,false)`, m.user, string(role))
	c.exec(`INSERT INTO oidc_identities(id,connection_id,issuer,subject,user_id) VALUES($1,$2,'https://issuer.example.test',$3,$4)`, m.identity, c.connection, m.user.String(), m.user)
	var minted auth.OIDCGeneralSessionV1
	if err := storepkg.WithTx(ctx, c.pool, pgx.TxOptions{}, func(tx pgx.Tx) (err error) {
		minted, err = auth.MintOIDCGeneralSessionV1(ctx, tx, m.user, m.identity, rand.Reader)
		return err
	}); err != nil {
		c.t.Fatal(err)
	}
	m.session = minted.Session
	c.age(m, age)
	return m
}

func (c *oidcCustody) age(m oidcMinter, age time.Duration) {
	c.t.Helper()
	c.exec(`UPDATE sessions SET fresh_at = clock_timestamp() - make_interval(secs => $2) WHERE id = $1`, m.session.ID, age.Seconds())
}

func custodyInput(scope apitoken.Scope) apitoken.MintInput {
	return apitoken.MintInput{Name: "custody-" + uuid.NewString(), Scopes: []apitoken.Scope{scope}, ExpiresAt: time.Now().UTC().Add(time.Hour)}
}

func TestOIDCMintNeedsElevationAndRevocationNeedsLiveAuthority(t *testing.T) {
	t.Parallel()
	c := startOIDCCustody(t)
	service := newAdmissionService(t, c.pool, 100)
	const aged = 30 * time.Minute
	ctx := context.Background()
	owner := c.minter(authz.Owner, aged)
	admin := c.minter(authz.Admin, aged)
	operator := c.minter(authz.Operator, aged)
	endedOwner := c.minter(authz.Owner, aged)
	c.exec(`UPDATE sessions SET revoked_at = clock_timestamp() WHERE id = $1`, endedOwner.session.ID)
	const revokerName = "Fixture revoker"
	c.exec(`UPDATE users SET display_name=$2,display_name_source='owner-maintained',display_name_updated_at=clock_timestamp(),display_name_updated_by_user_id=$3 WHERE id=$1`, admin.user, revokerName, owner.user)
	var planID string
	for _, scope := range []apitoken.Scope{apitoken.FleetConfigExport, apitoken.FleetConfigPlan, apitoken.FleetConfigApply, apitoken.AgentOperations} {
		c.age(owner, aged)
		signal := auth.WithStepUpSignal(ctx)
		if _, err := service.Mint(signal, owner.session, custodyInput(scope)); !errors.Is(err, apitoken.ErrForbidden) || !auth.StepUpRequired(signal) {
			t.Fatalf("aged mint of %s = %v marked=%t, want a step-up refusal", scope, err, auth.StepUpRequired(signal))
		}
		c.age(owner, 0)
		minted, err := service.Mint(ctx, owner.session, custodyInput(scope))
		if err != nil || minted.Token.CreatedByUserID != owner.user.String() || minted.Secret == "" {
			t.Fatalf("elevated mint of %s = %#v %v", scope, minted.Token, err)
		}
		if c.count(`SELECT count(*) FROM api_token_audit_events WHERE operation='mint' AND actor_kind='browser-user' AND actor_user_id=$1 AND subject_token_id=$2`, owner.user, minted.Token.ID) != 1 {
			t.Fatalf("mint of %s is not attributed to its human", scope)
		}
		refuse := func(name string, actor oidcMinter) {
			t.Helper()
			signal := auth.WithStepUpSignal(ctx)
			if err := service.Revoke(signal, actor.session, minted.Token.ID); !errors.Is(err, apitoken.ErrForbidden) || auth.StepUpRequired(signal) {
				t.Errorf("%s revocation of %s = %v marked=%t, want a plain refusal", name, scope, err, auth.StepUpRequired(signal))
			}
			if c.count(`SELECT count(*) FROM api_tokens WHERE id=$1 AND revoked_at IS NULL`, minted.Token.ID) != 1 ||
				c.count(`SELECT count(*) FROM api_token_audit_events WHERE operation='revoke' AND subject_token_id=$1`, minted.Token.ID) != 0 {
				t.Fatalf("refused revocation of %s changed the token or wrote an audit event", scope)
			}
		}
		refuse("operator", operator)
		refuse("signed-out Owner", endedOwner)
		// Issue #89 (07-credential-lifecycle.md): both Owners and Admins may
		// manage agent credentials as well as fleet configuration tokens.
		revoker := owner
		if scope == apitoken.FleetConfigPlan {
			revoker = admin
			planID = minted.Token.ID
		}
		c.age(revoker, aged)
		signal = auth.WithStepUpSignal(ctx)
		if err := service.Revoke(signal, revoker.session, minted.Token.ID); err != nil || auth.StepUpRequired(signal) {
			t.Errorf("aged revocation of %s = %v marked=%t, want revocation without a prompt", scope, err, auth.StepUpRequired(signal))
			continue
		}
		if c.count(`SELECT count(*) FROM api_tokens WHERE id=$1 AND revoked_at IS NOT NULL AND revoked_by_user_id=$2`, minted.Token.ID, revoker.user) != 1 ||
			c.count(`SELECT count(*) FROM api_token_audit_events WHERE operation='revoke' AND actor_kind='browser-user' AND actor_user_id=$1 AND subject_token_id=$2`, revoker.user, minted.Token.ID) != 1 {
			t.Fatalf("revocation of %s is not attributed to its human", scope)
		}
	}
	c.age(owner, 0)
	t.Run("human list names the revoker and the agent sees the same list", func(t *testing.T) {
		credential := mintAdmission(ctx, t, service, owner.session, apitoken.AgentOperations)
		listed, err := service.List(ctx, owner.session)
		if err != nil {
			t.Fatal(err)
		}
		index := slices.IndexFunc(listed, func(token apitoken.Token) bool { return token.ID == planID })
		if index < 0 {
			t.Fatal("owner list omitted the revoked plan token")
		}
		plan := listed[index]
		if plan.RevokedAt == nil || plan.RevokedByUserID == nil || *plan.RevokedByUserID != admin.user.String() ||
			plan.RevokedByName == nil || *plan.RevokedByName != revokerName {
			t.Fatal("owner list did not identify the revoking Admin by name and ID")
		}

		actor, err := service.AdmitAgent(ctx, credential.Secret, "GET /api/v1/access/api-tokens")
		if err != nil {
			t.Fatal(err)
		}
		agent := auth.Session{UserID: actor.MintedByUserID, AgentGrant: &auth.AgentGrant{
			TokenID: uuid.MustParse(actor.TokenID), UseID: actor.UseID, Capability: authz.AccessRead,
		}}
		seen, err := service.List(ctx, agent)
		if err != nil {
			t.Fatal(err)
		}
		if listed, err = service.List(ctx, owner.session); err != nil {
			t.Fatal(err)
		}
		for i := range listed {
			if listed[i].ID == credential.Token.ID {
				listed[i].LastUsedAt = nil
			}
		}
		for i := range seen {
			if seen[i].ID == credential.Token.ID {
				seen[i].LastUsedAt = nil
			}
		}
		if !reflect.DeepEqual(seen, listed) {
			t.Fatal("agent list differs from its Owner's")
		}
	})
	// A role that may not is refused without a prompt, elevated or not, and a
	// credential that was never admitted mints nothing.
	for _, age := range []time.Duration{0, aged} {
		c.age(operator, age)
		signal := auth.WithStepUpSignal(ctx)
		if _, err := service.Mint(signal, operator.session, custodyInput(apitoken.AgentOperations)); !errors.Is(err, apitoken.ErrForbidden) || auth.StepUpRequired(signal) {
			t.Fatalf("operator mint aged %s = %v marked=%t", age, err, auth.StepUpRequired(signal))
		}
	}
	grant := auth.Session{UserID: owner.user.String(), AgentGrant: &auth.AgentGrant{TokenID: uuid.New(), UseID: uuid.New(), Capability: authz.AccessMutate}}
	if _, err := service.Mint(context.Background(), grant, custodyInput(apitoken.AgentOperations)); !errors.Is(err, apitoken.ErrForbidden) {
		t.Fatalf("mint by a machine credential = %v", err)
	}
}

// Rotation follows the mint gate for its own minter only. Under OIDC session
// authority an aged proof is asked to step up and changes nothing; the elevated
// rotation is written and attributed to the human in the same transaction, and
// the replacement runs without a browser once the minter signs out. Another
// Owner, or the minter after losing the role, is refused without a prompt.
func TestOIDCRotationNeedsTheMintersElevationAndNamesTheActor(t *testing.T) {
	t.Parallel()
	c := startOIDCCustody(t)
	service := newAdmissionService(t, c.pool, 100)
	const aged = 30 * time.Minute
	ctx := context.Background()
	use := map[apitoken.Scope]func(string) (string, error){
		apitoken.FleetConfigPlan: func(secret string) (string, error) {
			actor, err := service.AdmitFleetRead(ctx, secret, apitoken.FleetConfigPlan)
			return actor.MintedByUserID, err
		},
		apitoken.AgentOperations: func(secret string) (string, error) {
			actor, err := service.AdmitAgent(ctx, secret, "GET /api/v1/dashboard")
			return actor.MintedByUserID, err
		},
	}
	for _, scope := range []apitoken.Scope{apitoken.FleetConfigPlan, apitoken.AgentOperations} {
		owner := c.minter(authz.Owner, 0)
		other := c.minter(authz.Owner, 0)
		minted, err := service.Mint(ctx, owner.session, custodyInput(scope))
		if err != nil {
			t.Fatalf("mint of %s: %v", scope, err)
		}
		var expiresAt time.Time
		if err := c.pool.QueryRow(context.Background(), `SELECT expires_at FROM api_tokens WHERE id=$1`, minted.Token.ID).Scan(&expiresAt); err != nil {
			t.Fatal(err)
		}
		refuse := func(name string, actor oidcMinter, prompt bool) {
			t.Helper()
			signal := auth.WithStepUpSignal(ctx)
			if _, err := service.Rotate(signal, actor.session, minted.Token.ID); !errors.Is(err, apitoken.ErrForbidden) || auth.StepUpRequired(signal) != prompt {
				t.Fatalf("%s rotation of %s = %v marked=%t, want ErrForbidden marked=%t", name, scope, err, auth.StepUpRequired(signal), prompt)
			}
			if c.count(`SELECT count(*) FROM api_tokens WHERE created_by_user_id=$1`, owner.user) != 1 ||
				c.count(`SELECT count(*) FROM api_tokens WHERE id=$1 AND revoked_at IS NULL AND expires_at=$2`, minted.Token.ID, expiresAt) != 1 ||
				c.count(`SELECT count(*) FROM api_token_audit_events WHERE operation='rotate' AND subject_token_id=$1`, minted.Token.ID) != 0 {
				t.Fatalf("%s rotation of %s minted, shortened or audited", name, scope)
			}
		}
		c.age(owner, aged)
		refuse("aged minter", owner, true)
		refuse("another elevated Owner", other, false)

		c.age(owner, 0)
		rotated, err := service.Rotate(ctx, owner.session, minted.Token.ID)
		if err != nil || rotated.Secret == "" || rotated.Secret == minted.Secret || rotated.Token.ID == minted.Token.ID ||
			rotated.Token.CreatedByUserID != owner.user.String() || !slices.Equal(rotated.Token.Scopes, minted.Token.Scopes) || rotated.PreviousExpiresAt.After(expiresAt) {
			t.Fatalf("elevated rotation of %s = token %#v previous expiry %s, %v", scope, rotated.Token, rotated.PreviousExpiresAt, err)
		}
		if c.count(`SELECT count(*) FROM api_token_audit_events WHERE operation='rotate' AND actor_kind='browser-user' AND actor_user_id=$1 AND subject_token_id=$2`, owner.user, minted.Token.ID) != 1 ||
			c.count(`SELECT count(*) FROM api_tokens WHERE id=$1 AND revoked_at IS NULL AND expires_at<=$2`, minted.Token.ID, expiresAt) != 1 {
			t.Fatalf("rotation of %s is not attributed to its human or lost the old token's overlap", scope)
		}
		if _, err := service.Rotate(ctx, owner.session, minted.Token.ID); !errors.Is(err, apitoken.ErrNotRotatable) {
			t.Fatalf("second rotation of %s = %v, want ErrNotRotatable", scope, err)
		}

		// The replacement is a bearer credential: it runs on the minter's
		// current authority after the browser session has ended.
		c.exec(`UPDATE sessions SET revoked_at = clock_timestamp() WHERE id = $1`, owner.session.ID)
		if minter, err := use[scope](rotated.Secret); err != nil || minter != owner.user.String() {
			t.Fatalf("bearer use of the rotated %s = %q %v", scope, minter, err)
		}

		demoted := c.minter(authz.Owner, 0)
		replacement, err := service.Mint(ctx, demoted.session, custodyInput(scope))
		if err != nil {
			t.Fatalf("mint of %s: %v", scope, err)
		}
		c.exec(`UPDATE access_assignments SET role = 'operator' WHERE user_id = $1`, demoted.user)
		signal := auth.WithStepUpSignal(ctx)
		if _, err := service.Rotate(signal, demoted.session, replacement.Token.ID); !errors.Is(err, apitoken.ErrForbidden) || auth.StepUpRequired(signal) {
			t.Fatalf("demoted minter rotation of %s = %v marked=%t, want a plain refusal", scope, err, auth.StepUpRequired(signal))
		}
		if c.count(`SELECT count(*) FROM api_token_audit_events WHERE operation='rotate' AND subject_token_id=$1`, replacement.Token.ID) != 0 {
			t.Fatalf("demoted minter rotation of %s wrote an audit event", scope)
		}
	}
}

// Every bearer entry runs for an OIDC-backed minter whose own browser session
// has ended, and stops with the minter, scope, expiry or revocation. A token
// issued by a local-only user, accepted before the cutover, is not.
func TestOIDCBearerUseNeedsNoBrowserAndFollowsItsMinter(t *testing.T) {
	t.Parallel()
	c := startOIDCCustody(t)
	service := newAdmissionService(t, c.pool, 1000)
	ctx := context.Background()
	for _, entry := range admissionEntries() {
		t.Run(entry.name, func(t *testing.T) {
			mint := func() (oidcMinter, apitoken.Minted) {
				t.Helper()
				owner := c.minter(authz.Owner, 0)
				minted, err := service.Mint(ctx, owner.session, custodyInput(entry.scope))
				if err != nil {
					t.Fatalf("mint: %v", err)
				}
				// The minter has signed out: nothing human is live any more.
				c.exec(`UPDATE sessions SET revoked_at = clock_timestamp() WHERE id = $1`, owner.session.ID)
				if err := entry.use(ctx, service, c.pool, minted.Secret); err != nil {
					t.Fatalf("bearer use: %v", err)
				}
				return owner, minted
			}
			for name, withdraw := range map[string]func(oidcMinter, apitoken.Minted){
				"revoked token": func(_ oidcMinter, m apitoken.Minted) {
					c.exec(`UPDATE api_tokens SET revoked_at = clock_timestamp(), revoked_by_user_id = created_by_user_id WHERE id = $1`, m.Token.ID)
				},
				"expired token": func(_ oidcMinter, m apitoken.Minted) {
					c.exec(`UPDATE api_tokens SET created_at = created_at - interval '2 hours', expires_at = clock_timestamp() - interval '1 hour' WHERE id = $1`, m.Token.ID)
				},
				"lost scope": func(_ oidcMinter, m apitoken.Minted) {
					tag, err := c.admin.Exec(ctx, `UPDATE api_token_scopes SET scope = CASE WHEN scope = 'fleet-config:export' THEN 'fleet-config:plan' ELSE 'fleet-config:export' END WHERE token_id = $1`, m.Token.ID)
					if err != nil || tag.RowsAffected() != 1 {
						t.Fatalf("withdraw scope: changed %d rows, want 1: %v", tag.RowsAffected(), err)
					}
				},
				"demoted minter": func(o oidcMinter, _ apitoken.Minted) {
					c.exec(`UPDATE access_assignments SET role = 'auditor' WHERE user_id = $1`, o.user)
				},
				"disabled minter": func(o oidcMinter, _ apitoken.Minted) {
					c.exec(`UPDATE users SET state = 'disabled', disabled_at = clock_timestamp() WHERE id = $1`, o.user)
				},
				"ended identity": func(o oidcMinter, _ apitoken.Minted) {
					c.exec(`UPDATE oidc_identities SET state = 'disabled', disabled_at = clock_timestamp() WHERE id = $1`, o.identity)
				},
			} {
				owner, minted := mint()
				withdraw(owner, minted)
				if err := entry.use(ctx, service, c.pool, minted.Secret); !errors.Is(err, apitoken.ErrForbidden) && !errors.Is(err, apitoken.ErrUnauthorized) {
					t.Errorf("%s: bearer use = %v, want refused", name, err)
				}
			}
		})
	}
}

func TestFleetConfigurationFollowsLiveAdministrativeAssignment(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	c := startOIDCCustody(t)
	service := newAdmissionService(t, c.pool, 1000)
	for _, entry := range admissionEntries() {
		t.Run(entry.name, func(t *testing.T) {
			issuer := c.minter(authz.Admin, 0)
			c.exec(`INSERT INTO access_assignments(user_id,role,limited) VALUES($1,'operator',true)`, issuer.user)
			minted, err := service.Mint(ctx, issuer.session, custodyInput(entry.scope))
			if err != nil || minted.Token.CreatedByUserID != issuer.user.String() {
				t.Fatalf("Admin mint: %+v, %v", minted.Token, err)
			}
			if err := entry.use(ctx, service, c.pool, minted.Secret); err != nil {
				t.Fatalf("Admin use: %v", err)
			}
			c.exec(`DELETE FROM access_assignments WHERE user_id=$1 AND role='admin'`, issuer.user)
			if err := entry.use(ctx, service, c.pool, minted.Secret); !errors.Is(err, apitoken.ErrForbidden) {
				t.Fatalf("only limited Operator remains: %v, want ErrForbidden", err)
			}
		})
	}
}

// The business transaction rechecks the exact admitted use: authority lost
// between admission and the effect refuses the effect, for a delegated agent
// call and for an apply alike.
func TestOIDCAdmittedUseIsRecheckedInTheBusinessTransaction(t *testing.T) {
	t.Parallel()
	c := startOIDCCustody(t)
	service := newAdmissionService(t, c.pool, 1000)
	ctx := context.Background()
	withdrawals := map[string]string{
		"identity":                 `UPDATE oidc_identities SET state = 'disabled', disabled_at = clock_timestamp() WHERE user_id = $1`,
		"user":                     `UPDATE users SET state = 'disabled', disabled_at = clock_timestamp() WHERE id = $1`,
		"role":                     `UPDATE access_assignments SET role = 'operator' WHERE user_id = $1`,
		"last assignment":          `DELETE FROM access_assignments WHERE user_id=$1`,
		"mixed assignment sources": `INSERT INTO access_assignments(user_id,role,limited,role_source) VALUES($1,'operator',true,'scim')`,
		"token":                    `UPDATE api_tokens SET revoked_at = clock_timestamp(), revoked_by_user_id = $1 WHERE created_by_user_id = $1`,
	}
	inTx := func(run func(pgx.Tx) error) error {
		return storepkg.WithTx(ctx, c.pool, pgx.TxOptions{}, run)
	}
	for name, withdraw := range withdrawals {
		for _, scope := range []apitoken.Scope{apitoken.AgentOperations, apitoken.FleetConfigApply} {
			owner := c.minter(authz.Owner, 0)
			minted, err := service.Mint(ctx, owner.session, custodyInput(scope))
			if err != nil {
				t.Fatal(err)
			}
			var recheck func(pgx.Tx) error
			if scope == apitoken.AgentOperations {
				actor, err := service.AdmitAgent(ctx, minted.Secret, "GET /api/v1/dashboard")
				if err != nil {
					t.Fatal(err)
				}
				if actor.MintedByUserID != owner.user.String() || actor.TokenID != minted.Token.ID {
					t.Fatalf("agent use attributed to token %s user %s", actor.TokenID, actor.MintedByUserID)
				}
				session := auth.Session{UserID: actor.MintedByUserID, AgentGrant: &auth.AgentGrant{TokenID: uuid.MustParse(actor.TokenID), UseID: actor.UseID, Capability: authz.FleetRead}}
				recheck = func(tx pgx.Tx) error { return auth.RequireAgentGrant(ctx, tx, session, authz.FleetRead, true) }
			} else {
				actor, err := service.AdmitApply(ctx, minted.Secret)
				if err != nil {
					t.Fatal(err)
				}
				recheck = func(tx pgx.Tx) error { return service.RevalidateApplyInTx(ctx, tx, minted.Secret, actor) }
			}
			if err := inTx(recheck); err != nil {
				t.Fatalf("%s %s: live recheck = %v", scope, name, err)
			}
			c.exec(withdraw, owner.user)
			if err := inTx(recheck); err == nil || !slices.ContainsFunc([]error{auth.ErrSessionUnavailable, apitoken.ErrForbidden, apitoken.ErrUnauthorized}, func(want error) bool { return errors.Is(err, want) }) {
				t.Errorf("%s recheck after losing the %s = %v, want refused", scope, name, err)
			}
		}
	}
}

// A revocation that PostgreSQL ends to break a deadlock can be tried again. It
// says nothing about the caller's rights, so it is not a refusal.
func TestRevocationEndedByADeadlockIsNotARefusal(t *testing.T) {
	t.Parallel()
	c := startOIDCCustody(t)
	service := newAdmissionService(t, c.pool, 100)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	owner := c.minter(authz.Owner, 0)
	minted, err := service.Mint(ctx, owner.session, custodyInput(apitoken.FleetConfigPlan))
	if err != nil {
		t.Fatal(err)
	}
	// Pause revocation between locking the token and checking the user.
	// A lock wait triggers one deadlock check. If it runs before the cycle
	// exists, the other backend can become the victim instead.
	gate, err := c.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = gate.Rollback(context.Background()) }()
	if _, err := gate.Exec(ctx, `LOCK TABLE api_token_scopes IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	other, err := c.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Rollback(context.Background()) }()
	// Only the application backend should detect the cycle. Defer the
	// competing fixture's detector past the test's own watchdog.
	if _, err := other.Exec(ctx, `SET LOCAL deadlock_timeout='30s'`); err != nil {
		t.Fatal(err)
	}
	if _, err := other.Exec(ctx, `SELECT 1 FROM users WHERE id=$1 FOR UPDATE`, owner.user); err != nil {
		t.Fatal(err)
	}
	revoked := make(chan error, 1)
	go func() { revoked <- service.Revoke(ctx, owner.session, minted.Token.ID) }()
	waiter := func(blocker uint32, done <-chan error) uint32 {
		t.Helper()
		for {
			var pid uint32
			err := c.admin.QueryRow(ctx, `SELECT pid FROM pg_stat_activity
				WHERE datname=current_database() AND $1::int=ANY(pg_blocking_pids(pid))`, blocker).Scan(&pid)
			if err == nil {
				return pid
			}
			if !errors.Is(err, pgx.ErrNoRows) {
				t.Fatal(err)
			}
			select {
			case err := <-done:
				t.Fatalf("operation finished before waiting for backend %d: %v", blocker, err)
			case <-time.After(5 * time.Millisecond):
			}
		}
	}
	revoker := waiter(gate.Conn().PgConn().PID(), revoked)
	// Queue the user holder on the token first. Releasing the scopes read
	// then lets the revocation close the cycle by requesting the user.
	holder := other.Conn().PgConn().PID()
	taken := make(chan error, 1)
	go func() {
		defer close(taken)
		_, err := other.Exec(ctx, `SELECT 1 FROM api_tokens WHERE id=$1 FOR UPDATE`, minted.Token.ID)
		taken <- err
	}()
	defer func() {
		cancel()
		for range taken { // Finish Exec before any deferred rollback.
		}
	}()
	if pid := waiter(revoker, taken); pid != holder {
		t.Fatalf("backend %d waits for the token, want user holder %d", pid, holder)
	}
	if err := gate.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-taken; err != nil {
		t.Fatalf("the other transaction was ended instead: %v", err)
	}
	if err := <-revoked; !errors.Is(err, apitoken.ErrUnavailable) || errors.Is(err, apitoken.ErrForbidden) {
		t.Fatalf("revocation ended by a deadlock = %v, want unavailable", err)
	}
	if err := other.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := service.Revoke(ctx, owner.session, minted.Token.ID); err != nil {
		t.Fatalf("the same revocation again = %v", err)
	}
}
