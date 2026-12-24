package oidc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	authpkg "github.com/m7kni/brewmdm-control-plane/internal/auth"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

func TestAccountDrivenProviderAdmitsOnlyAnExistingActiveIdentity(t *testing.T) {
	t.Parallel()
	harness := startOIDCSchema(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	upstream := newStepUpProvider(t)
	service, _ := startupEnrolmentFixture(t, harness, upstream)
	factory, err := NewStartupBoundAuthenticationFactory(service.startupBinding, service.pool, rand.Reader, upstream.server.Client(), service.sessionMinter, service.auditor, service.admission)
	if err != nil {
		t.Fatal(err)
	}
	provider := AccountDrivenProvider{Authentication: factory, Host: "devices.example.test"}
	if !provider.Ready(ctx) {
		t.Fatal("startup-bound provider unavailable")
	}

	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := harness.MigrationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	// Provisioning is permitted in the console path, so refusal here proves
	// the account-driven callback does not inherit that behaviour.
	exec("UPDATE oidc_admission_policy SET jit_enabled = true, provider_assignment_restricted = true WHERE singleton")
	counts := func(wantUsers, wantIdentities, wantSessions int) {
		t.Helper()
		var users, identities, sessions int
		err := harness.AdminPool().QueryRow(ctx, `SELECT
(SELECT count(*) FROM users), (SELECT count(*) FROM oidc_identities), (SELECT count(*) FROM sessions)`).Scan(&users, &identities, &sessions)
		if err != nil || users != wantUsers || identities != wantIdentities || sessions != wantSessions {
			t.Fatalf("users=%d identities=%d sessions=%d: want %d, %d, %d, err=%v", users, identities, sessions, wantUsers, wantIdentities, wantSessions, err)
		}
	}
	begin := func() (uuid.UUID, string, string) {
		t.Helper()
		attempt := uuid.New()
		request, err := provider.Begin(ctx, attempt, "employee@example.test")
		if err != nil {
			t.Fatal(err)
		}
		query := upstream.expect(t, request.URL)
		if query.Get("redirect_uri") != "https://devices.example.test/mdm/v1/account-driven/employee/callback" ||
			query.Get("login_hint") != "employee@example.test" || query.Get("response_mode") != "query" ||
			query.Get("scope") != "openid" || query.Get("code_challenge_method") != "S256" ||
			query.Get("state") == "" || query.Get("nonce") == "" || request.BrowserCorrelation == query.Get("state") {
			t.Fatal("wrong redirect or authorization parameters")
		}
		return attempt, query.Get("state"), request.BrowserCorrelation
	}
	refuseSettlement := func(_ pgx.Tx, _ EnrolmentIdentity) error {
		t.Error("refused callback reached settlement")
		return errors.New("unexpected settlement")
	}

	attempt, state, correlation := begin()
	if err := provider.Complete(ctx, attempt, state, "authorization-code", correlation, refuseSettlement); !errors.Is(err, ErrAccountDrivenUnknownUser) {
		t.Fatalf("verified unknown identity returned %v", err)
	}
	counts(0, 0, 0)

	person := seedRolelessEnrolmentIdentity(t, harness, service)
	settlements := 0
	settle := func(_ pgx.Tx, got EnrolmentIdentity) error {
		settlements++
		if got.UserID != person.UserID || got.IdentityID != person.IdentityID {
			t.Error("wrong existing identity")
			return errors.New("wrong identity")
		}
		return nil
	}
	// The portal's separate group gate cannot refuse this roleless identity.
	exec(`INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at)
VALUES ('enrolmentPage.scimGroups','["fixture-portal-only"]',1,$1,$2,clock_timestamp())`, person.UserID, uuid.New())

	portal, err := service.BeginEnrolment(ctx)
	if err != nil {
		t.Fatal(err)
	}
	portalQuery := upstream.expect(t, portal.URL)
	before := upstream.exchanges.Load()
	if err := provider.Complete(ctx, uuid.New(), portalQuery.Get("state"), "authorization-code", portal.BrowserCorrelation, refuseSettlement); err == nil {
		t.Fatal("accepted OIDC state from a portal attempt")
	}
	attempt, state, correlation = begin()
	if err := provider.Complete(ctx, uuid.New(), state, "authorization-code", correlation, refuseSettlement); err == nil {
		t.Fatal("accepted another enrolment's state")
	}
	if err := provider.Complete(ctx, attempt, state, "authorization-code", portal.BrowserCorrelation, refuseSettlement); err == nil {
		t.Fatal("accepted a foreign browser correlation")
	}
	if upstream.exchanges.Load() != before {
		t.Fatal("unbound callbacks reached the provider")
	}
	if err := provider.Complete(ctx, attempt, state, "authorization-code", correlation, settle); err != nil {
		t.Fatal(err)
	}
	if err := provider.Complete(ctx, attempt, state, "authorization-code", correlation, refuseSettlement); err == nil || settlements != 1 {
		t.Fatal("verified identity was not settled exactly once")
	}
	counts(1, 1, 0)

	attempt, state, correlation = begin()
	if err := provider.Complete(ctx, attempt, state, "step-up-wrong-nonce", correlation, refuseSettlement); err == nil {
		t.Fatal("admitted a token with the wrong nonce")
	}
	attempt, state, correlation = begin()
	before = upstream.exchanges.Load()
	if err := provider.Cancel(ctx, attempt, state, portal.BrowserCorrelation); err == nil {
		t.Fatal("accepted cancellation from a foreign browser")
	}
	if err := provider.Cancel(ctx, attempt, state, correlation); err != nil {
		t.Fatalf("cancel failed: %v", err)
	}
	if err := provider.Complete(ctx, attempt, state, "authorization-code", correlation, refuseSettlement); err == nil || upstream.exchanges.Load() != before {
		t.Fatal("cancelled attempt reached the provider")
	}

	checkAuthority := func(want error) {
		t.Helper()
		err := storepkg.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
			if err := authpkg.AcquireOwnerInvariantLock(ctx, tx); err != nil {
				return err
			}
			return provider.Recheck(ctx, tx, person.IdentityID, person.UserID)
		})
		if !errors.Is(err, want) {
			t.Fatalf("redemption authority check returned %v, want %v", err, want)
		}
	}
	before = upstream.exchanges.Load()
	checkAuthority(nil)
	exec("UPDATE users SET state = 'disabled', disabled_at = clock_timestamp() WHERE id = $1", person.UserID)
	checkAuthority(ErrAccountDrivenInactiveUser)
	attempt, state, correlation = begin()
	if err := provider.Complete(ctx, attempt, state, "authorization-code", correlation, refuseSettlement); !errors.Is(err, ErrAccountDrivenInactiveUser) {
		t.Fatalf("inactive user returned %v", err)
	}
	if upstream.exchanges.Load() != before+1 {
		t.Fatal("only the new browser exchange may contact the provider")
	}
	exec("UPDATE users SET state = 'active', disabled_at = NULL WHERE id = $1", person.UserID)
	replaced := sha256.Sum256([]byte("fixture-replaced-startup-binding"))
	exec("UPDATE oidc_connections SET trust_digest = $1 WHERE singleton", replaced[:])
	checkAuthority(ErrAccountDrivenAuthorityChanged)
	counts(1, 1, 0)
}
