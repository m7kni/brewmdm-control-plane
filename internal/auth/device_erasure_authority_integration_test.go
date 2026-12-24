package auth

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

func TestDeviceErasureAuthorityRequiresExactOIDCStepUp(t *testing.T) {
	t.Parallel()
	h := startOIDCAuthority(t)
	ctx := context.Background()
	for _, role := range []authz.Role{authz.Owner, authz.Admin} {
		t.Run(string(role), func(t *testing.T) {
			h := &oidcAuthorityHarness{Harness: h.Harness, t: t, connection: h.connection}
			actor := h.actor(role)
			other := h.actor(role)
			// The low-level minter leaves a fresh timestamp; the serving
			// sign-in flow expires it before committing the session.
			h.age(actor.session, authz.FreshnessWindow)
			assertDeviceErasureAuthority(ctx, t, h, actor.user, actor.session, false, true)

			// Simulate an already verified IdP proof at the persistence seam.
			// No provider is contacted and the original session ID stays in use.
			var generation int64
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT proof_generation FROM sessions WHERE id = $1`, actor.session).Scan(&generation); err != nil {
				t.Fatal(err)
			}
			if _, err := h.check(ctx, func(ctx context.Context, tx pgx.Tx, now time.Time) error {
				return RecordIdentityProviderStepUpTx(ctx, tx, actor.user, actor.session, actor.identity, generation, now)
			}); err != nil {
				t.Fatal(err)
			}
			assertDeviceErasureAuthority(ctx, t, h, actor.user, actor.session, true, false)
			t.Run("different existing user", func(t *testing.T) {
				// Change only the user. The other active principal passes the
				// initial user lookup, but does not own this session.
				assertDeviceErasureAuthority(ctx, t, h, other.user, actor.session, false, false)
			})

			var sibling OIDCGeneralSessionV1
			if _, err := h.check(ctx, func(ctx context.Context, tx pgx.Tx, _ time.Time) error {
				var err error
				sibling, err = MintOIDCGeneralSessionV1(ctx, tx, actor.user, actor.identity, rand.Reader)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			siblingID := uuid.MustParse(sibling.Session.ID)
			h.age(siblingID, authz.FreshnessWindow)
			assertDeviceErasureAuthority(ctx, t, h, actor.user, siblingID, false, true)
			assertDeviceErasureAuthority(ctx, t, h, uuid.New(), actor.session, false, false)
			delegated := WithAdmittedAgent(ctx, Session{UserID: actor.user.String(), AgentGrant: &AgentGrant{}})
			assertDeviceErasureAuthority(delegated, t, h, actor.user, actor.session, false, false)

			h.age(actor.session, authz.FreshnessWindow)
			assertDeviceErasureAuthority(ctx, t, h, actor.user, actor.session, false, true)
			h.age(actor.session, 0)
			h.admin(`UPDATE sessions SET revoked_at = clock_timestamp() WHERE id = $1`, actor.session)
			assertDeviceErasureAuthority(ctx, t, h, actor.user, actor.session, false, false)

			h.age(siblingID, 0)
			h.admin(`UPDATE oidc_identities SET state = 'disabled', disabled_at = clock_timestamp() WHERE id = $1`, actor.identity)
			assertDeviceErasureAuthority(ctx, t, h, actor.user, siblingID, false, false)
		})
	}
}

func TestDeviceErasureAuthorityRefusesOtherRolesAndUnprovedSessions(t *testing.T) {
	t.Parallel()
	h := startOIDCAuthority(t)
	ctx := context.Background()
	for _, role := range []authz.Role{authz.Operator, authz.Auditor} {
		t.Run(string(role), func(t *testing.T) {
			h := &oidcAuthorityHarness{Harness: h.Harness, t: t, connection: h.connection}
			actor := h.actor(role)
			h.age(actor.session, 0)
			assertDeviceErasureAuthority(ctx, t, h, actor.user, actor.session, false, false)
		})
	}
	t.Run("custom role with MDM command capability", func(t *testing.T) {
		seed := seedCustomRoleSession(ctx, t, h.Harness, string(authz.FleetRead), string(authz.DeviceDestructive))
		h.age(seed.session, 0)
		assertDeviceErasureAuthority(ctx, t, h, seed.user, seed.session, false, false)
	})
	t.Run("Owner no provider proved", func(t *testing.T) {
		_, session := seedUnprovedBrowserSession(ctx, t, h.Harness)
		h.admin(`UPDATE sessions SET idle_expires_at = absolute_expires_at WHERE id = $1`, session)
		var user uuid.UUID
		if err := h.AdminPool().QueryRow(ctx, `SELECT user_id FROM sessions WHERE id = $1`, session).Scan(&user); err != nil {
			t.Fatal(err)
		}
		assertDeviceErasureAuthority(ctx, t, h, user, session, false, false)
	})
}

func assertDeviceErasureAuthority(ctx context.Context, t *testing.T, h *oidcAuthorityHarness, user, session uuid.UUID, allowed, prompt bool) {
	t.Helper()
	marked, err := h.check(ctx, func(ctx context.Context, tx pgx.Tx, now time.Time) error {
		return RequireFreshOIDCDeviceErasureSession(ctx, tx, user, session, now)
	})
	if allowed != (err == nil) || (err != nil && !errors.Is(err, ErrSessionUnavailable)) || marked != prompt {
		t.Errorf("authority error = %v, step-up required = %t; want allowed = %t, step-up required = %t", err, marked, allowed, prompt)
	}
}
