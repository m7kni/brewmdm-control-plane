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
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// oidcAuthorityHarness is the complete schema with one startup-bound active
// connection, the only connection OIDC session authority accepts.
type oidcAuthorityHarness struct {
	*testdb.Harness
	t          *testing.T
	connection uuid.UUID
}

type oidcActor struct {
	user, session, identity uuid.UUID
	minted                  OIDCGeneralSessionV1
}

func startOIDCAuthority(t *testing.T) *oidcAuthorityHarness {
	t.Helper()
	h := &oidcAuthorityHarness{Harness: startSSOSessionSchema(t), t: t}
	h.connection = seedOIDCSessionConnection(context.Background(), t, h.Harness)
	return h
}

func (h *oidcAuthorityHarness) admin(query string, args ...any) {
	h.t.Helper()
	if _, err := h.AdminPool().Exec(context.Background(), query, args...); err != nil {
		h.t.Fatalf("%v: %s", err, query)
	}
}

func (h *oidcAuthorityHarness) actor(role authz.Role) oidcActor {
	h.t.Helper()
	ctx := context.Background()
	result := oidcActor{user: uuid.New()}
	h.admin(seedPresetSQL, result.user, role)
	result.identity = seedOIDCSessionIdentity(ctx, h.t, h.Harness, h.connection, result.user)
	if err := storepkg.WithTx(ctx, h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) (err error) {
		result.minted, err = MintOIDCGeneralSessionV1(ctx, tx, result.user, result.identity, rand.Reader)
		return err
	}); err != nil {
		h.t.Fatal(err)
	}
	result.session = uuid.MustParse(result.minted.Session.ID)
	return result
}

func (h *oidcAuthorityHarness) age(session uuid.UUID, age time.Duration) {
	h.t.Helper()
	h.admin(`UPDATE sessions SET fresh_at = clock_timestamp() - make_interval(secs => $2) WHERE id = $1`, session, age.Seconds())
}

// check runs one authority helper in its own transaction and reports whether
// it marked the request step-up-required, and its error.
func (h *oidcAuthorityHarness) check(ctx context.Context, run func(context.Context, pgx.Tx, time.Time) error) (bool, error) {
	h.t.Helper()
	ctx = WithStepUpSignal(ctx)
	err := storepkg.WithTx(ctx, h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		return run(ctx, tx, now)
	})
	return StepUpRequired(ctx), err
}

func authorityCapabilities() []authz.Capability {
	return append(authz.Capabilities(authz.Owner), authz.AuditRead, authz.ManageAuthenticators, authz.ApproveDeviceEnrollment, authz.DeviceSecretsReveal)
}

// The same role and capability rules decide for an OIDC session as decided for
// a native credential: routine work runs on a session signed in half an hour
// ago, step-up work only inside the window, a missing capability is denied
// without a prompt, and device.destructive has no freshness exception.
func TestOIDCSessionAuthorityDecidesEveryCapability(t *testing.T) {
	t.Parallel()
	h := startOIDCAuthority(t)
	ctx := context.Background()
	for _, role := range []authz.Role{authz.Owner, authz.Admin, authz.Operator, authz.Auditor} {
		actor := h.actor(role)
		for _, fresh := range []bool{true, false} {
			h.age(actor.session, 0)
			if !fresh {
				h.age(actor.session, 30*time.Minute)
			}
			for _, capability := range authorityCapabilities() {
				held := authz.Preset(role).Has(capability)
				expect := func(name string, allowed bool, run func(context.Context, pgx.Tx, time.Time) error) {
					t.Helper()
					marked, err := h.check(ctx, run)
					if allowed != (err == nil) || err != nil && !errors.Is(err, ErrSessionUnavailable) {
						t.Errorf("%s %s fresh=%t %s err=%v, want allowed=%t", name, role, fresh, capability, err, allowed)
					}
					// Only a holder refused by the window alone is prompted.
					if want := !allowed && held; marked != want {
						t.Errorf("%s %s fresh=%t %s step-up marked=%t, want %t", name, role, fresh, capability, marked, want)
					}
				}
				expect("routine", held, func(ctx context.Context, tx pgx.Tx, now time.Time) error {
					return RequireRoutineSessionCapability(ctx, tx, actor.user, actor.session, now, capability)
				})
				expect("step-up", held && fresh, func(ctx context.Context, tx pgx.Tx, now time.Time) error {
					return RequireFreshSessionCapability(ctx, tx, actor.user, actor.session, now, capability)
				})
				expect("routine enrolment", held, func(ctx context.Context, tx pgx.Tx, _ time.Time) error {
					_, err := RequireRoutineEnrollmentSessionCapability(ctx, tx, actor.user, actor.session, capability)
					return err
				})
				expect("step-up enrolment", held && fresh, func(ctx context.Context, tx pgx.Tx, _ time.Time) error {
					_, err := RequireFreshEnrollmentSessionCapability(ctx, tx, actor.user, actor.session, capability)
					return err
				})
			}
			owner := role == authz.Owner
			administrative := owner || role == authz.Admin
			for _, tc := range []struct {
				name    string
				allowed bool
				prompt  bool
				run     func(context.Context, pgx.Tx, time.Time) error
			}{
				{"administrative read", administrative, false, func(ctx context.Context, tx pgx.Tx, now time.Time) error {
					return RequireOIDCAdministrativeSessionRead(ctx, tx, actor.user, actor.session, now)
				}},
				{"administrative change", administrative, false, func(ctx context.Context, tx pgx.Tx, now time.Time) error {
					return RequireNativeAdministrativeSession(ctx, tx, actor.user, actor.session, now)
				}},
				{"administrative step-up", administrative && fresh, administrative && !fresh, func(ctx context.Context, tx pgx.Tx, now time.Time) error {
					return RequireFreshNativeAdministrativeSession(ctx, tx, actor.user, actor.session, now)
				}},
				{"structural Owner", owner, false, func(ctx context.Context, tx pgx.Tx, now time.Time) error {
					return RequireNativeOwnerSession(ctx, tx, actor.user, actor.session, now)
				}},
				{"structural Owner step-up", owner && fresh, owner && !fresh, func(ctx context.Context, tx pgx.Tx, now time.Time) error {
					return RequireFreshNativeOwnerSession(ctx, tx, actor.user, actor.session, now)
				}},
				{"general step-up", fresh, !fresh, func(ctx context.Context, tx pgx.Tx, now time.Time) error {
					return RequireFreshGeneralSession(ctx, tx, actor.user, actor.session, now)
				}},
			} {
				marked, err := h.check(ctx, tc.run)
				if tc.allowed != (err == nil) || err != nil && !errors.Is(err, ErrSessionUnavailable) || marked != tc.prompt {
					t.Errorf("%s %s fresh=%t err=%v marked=%t, want allowed=%t prompt=%t", tc.name, role, fresh, err, marked, tc.allowed, tc.prompt)
				}
			}
		}
	}
}

// A session no provider identity proved carries no authority: a fresh Owner
// session a retired local sign-in left is refused by every helper, where one
// signed in through the provider is allowed.
func TestOIDCSessionAuthorityRefusesUnprovedSessions(t *testing.T) {
	h := startOIDCAuthority(t)
	control := h.actor(authz.Owner)
	credentials, session := seedUnprovedBrowserSession(context.Background(), t, h.Harness)
	h.admin(`UPDATE sessions SET idle_expires_at = absolute_expires_at WHERE id = $1`, session)
	var user uuid.UUID
	if err := h.AdminPool().QueryRow(context.Background(), `SELECT user_id FROM sessions WHERE id = $1`, session).Scan(&user); err != nil {
		t.Fatal(err)
	}
	for name, run := range map[string]func(context.Context, pgx.Tx, uuid.UUID, uuid.UUID, time.Time) error{
		"routine": func(ctx context.Context, tx pgx.Tx, user, session uuid.UUID, now time.Time) error {
			return RequireRoutineSessionCapability(ctx, tx, user, session, now, authz.FleetRead)
		},
		"read": func(ctx context.Context, tx pgx.Tx, user, session uuid.UUID, now time.Time) error {
			return RequireSessionCapabilityRead(ctx, tx, user, session, now, authz.FleetRead)
		},
		"plain": func(ctx context.Context, tx pgx.Tx, user, session uuid.UUID, now time.Time) error {
			return RequireSessionCapability(ctx, tx, user, session, now, authz.FleetRead)
		},
		"step-up": func(ctx context.Context, tx pgx.Tx, user, session uuid.UUID, now time.Time) error {
			return RequireFreshSessionCapability(ctx, tx, user, session, now, authz.AccessMutate)
		},
		"structural Owner": func(ctx context.Context, tx pgx.Tx, user, session uuid.UUID, now time.Time) error {
			return RequireFreshNativeOwnerSession(ctx, tx, user, session, now)
		},
		"general step-up": func(ctx context.Context, tx pgx.Tx, user, session uuid.UUID, now time.Time) error {
			return RequireFreshGeneralSession(ctx, tx, user, session, now)
		},
		"machine minter": func(ctx context.Context, tx pgx.Tx, user, _ uuid.UUID, _ time.Time) error {
			_, err := ResolveActiveUserPrincipal(ctx, tx, user, LockShare)
			return err
		},
		"background intent": func(ctx context.Context, tx pgx.Tx, user, _ uuid.UUID, _ time.Time) error {
			return RequireActiveUserCapability(ctx, tx, user, authz.FleetRead)
		},
	} {
		as := func(user, session uuid.UUID) func(context.Context, pgx.Tx, time.Time) error {
			return func(ctx context.Context, tx pgx.Tx, now time.Time) error { return run(ctx, tx, user, session, now) }
		}
		if _, err := h.check(context.Background(), as(control.user, control.session)); err != nil {
			t.Errorf("%s: control signed in through the provider = %v", name, err)
		}
		if marked, err := h.check(context.Background(), as(user, session)); !errors.Is(err, ErrSessionUnavailable) || marked {
			t.Errorf("%s for an unproved session = %v marked=%t, want an unprompted refusal", name, err, marked)
		}
	}
	// Its cookies are not admitted at all, so the idle expiry never slides.
	store := NewStore(h.ApplicationPool())
	if _, err := store.AuthorizeSession(context.Background(), credentials.SessionToken, credentials.CSRFToken, GeneralSession); !errors.Is(err, ErrSessionUnavailable) {
		t.Errorf("unproved session cookies = %v, want refused", err)
	}
	signedIn := h.actor(authz.Auditor)
	if _, err := store.AuthorizeSession(context.Background(), signedIn.minted.Credentials.SessionToken, signedIn.minted.Credentials.CSRFToken, GeneralSession); err != nil {
		t.Errorf("OIDC session cookies = %v", err)
	}
}

// Authority never outlives the session, its user, the identity, the
// connection or the startup binding.
func TestOIDCSessionAuthorityEndsWithItsProvenance(t *testing.T) {
	t.Parallel()
	h := startOIDCAuthority(t)
	for name, statement := range map[string]string{
		"revoked session":    `UPDATE sessions SET revoked_at = clock_timestamp() WHERE id = $1`,
		"idle session":       `UPDATE sessions SET idle_expires_at = clock_timestamp() WHERE id = $1`,
		"expired session":    `UPDATE sessions SET idle_expires_at = clock_timestamp(), absolute_expires_at = clock_timestamp() WHERE id = $1`,
		"disabled user":      `UPDATE users SET state = 'disabled', disabled_at = clock_timestamp() WHERE id = (SELECT user_id FROM sessions WHERE id = $1)`,
		"role-less user":     `DELETE FROM access_assignments WHERE user_id = (SELECT user_id FROM sessions WHERE id = $1)`,
		"disabled identity":  `UPDATE oidc_identities SET state = 'disabled', disabled_at = clock_timestamp() WHERE id = (SELECT oidc_identity_id FROM sessions WHERE id = $1)`,
		"retired connection": `UPDATE oidc_connections SET state = 'disabled', disabled_at = clock_timestamp() WHERE id = (SELECT identity.connection_id FROM sessions AS session JOIN oidc_identities AS identity ON identity.id = session.oidc_identity_id WHERE session.id = $1)`,
		"unbound connection": `UPDATE oidc_connections SET trust_digest = NULL WHERE id = (SELECT identity.connection_id FROM sessions AS session JOIN oidc_identities AS identity ON identity.id = session.oidc_identity_id WHERE session.id = $1)`,
	} {
		actor := h.actor(authz.Admin)
		run := func(ctx context.Context, tx pgx.Tx, now time.Time) error {
			return RequireFreshSessionCapability(ctx, tx, actor.user, actor.session, now, authz.DeviceSecretsReveal)
		}
		ctx := context.Background()
		if _, err := h.check(ctx, run); err != nil {
			t.Fatalf("%s: live session refused: %v", name, err)
		}
		h.admin(statement, actor.session)
		if marked, err := h.check(ctx, run); !errors.Is(err, ErrSessionUnavailable) || marked {
			t.Errorf("%s = %v marked=%t, want an unprompted refusal", name, err, marked)
		}
		h.admin(`UPDATE oidc_connections SET state = 'active', disabled_at = NULL, trust_digest = sha256('trust') WHERE id = $1`, h.connection)
	}
}

// The authority holds the user and session rows, so a deactivation that has
// not committed waits for it: the identity and connection read after those
// locks cannot change under the authorised operation.
func TestOIDCSessionAuthorityHoldsOffRetirement(t *testing.T) {
	t.Parallel()
	h := startOIDCAuthority(t)
	for name, statements := range map[string][]string{
		"namespace": {
			`UPDATE oidc_connections SET state = 'disabled', disabled_at = clock_timestamp() WHERE id = (SELECT connection_id FROM oidc_identities WHERE user_id = $1)`,
			`UPDATE sessions SET revoked_at = clock_timestamp() WHERE user_id = $1`,
		},
		"directory": {
			`UPDATE users SET state = 'disabled', disabled_at = clock_timestamp() WHERE id = $1`,
			`UPDATE oidc_identities SET state = 'disabled', disabled_at = clock_timestamp() WHERE user_id = $1`,
			`UPDATE sessions SET revoked_at = clock_timestamp() WHERE user_id = $1`,
		},
	} {
		actor := h.actor(authz.Owner)
		ctx := context.Background()
		retired := make(chan error, 1)
		if _, err := h.check(ctx, func(ctx context.Context, tx pgx.Tx, now time.Time) error {
			if err := RequireFreshNativeOwnerSession(ctx, tx, actor.user, actor.session, now); err != nil {
				return err
			}
			go func() {
				retired <- storepkg.WithTx(ctx, h.AdminPool(), pgx.TxOptions{}, func(other pgx.Tx) error {
					for _, statement := range statements {
						if _, err := other.Exec(ctx, statement, actor.user); err != nil {
							return err
						}
					}
					return nil
				})
			}()
			select {
			case err := <-retired:
				t.Errorf("%s retirement committed (%v) under the held authority", name, err)
				retired <- err
			case <-time.After(300 * time.Millisecond):
			}
			return nil
		}); err != nil {
			t.Fatalf("%s: live authority: %v", name, err)
		}
		if err := <-retired; err != nil {
			t.Fatalf("%s retirement: %v", name, err)
		}
		if _, err := h.check(ctx, func(ctx context.Context, tx pgx.Tx, now time.Time) error {
			return RequireNativeOwnerSession(ctx, tx, actor.user, actor.session, now)
		}); !errors.Is(err, ErrSessionUnavailable) {
			t.Errorf("%s: authority after retirement = %v", name, err)
		}
		h.admin(`UPDATE oidc_connections SET state = 'active', disabled_at = NULL WHERE id = $1`, h.connection)
	}
}

// End now advances the proof generation whatever the window's state, so a
// step-up begun earlier is refused and one begun later is admitted.
func TestEndedElevationRefusesAnEarlierStepUp(t *testing.T) {
	t.Parallel()
	h := startOIDCAuthority(t)
	ctx := context.Background()
	store := NewStore(h.ApplicationPool())
	actor := h.actor(authz.Owner)
	generation := func() (value int64) {
		t.Helper()
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT proof_generation FROM sessions WHERE id = $1`, actor.session).Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	record := func(started int64) error {
		_, err := h.check(ctx, func(ctx context.Context, tx pgx.Tx, now time.Time) error {
			return RecordIdentityProviderStepUpTx(ctx, tx, actor.user, actor.session, actor.identity, started, now)
		})
		return err
	}
	for _, aged := range []bool{false, true} {
		h.age(actor.session, 0)
		if aged {
			h.age(actor.session, time.Hour)
		}
		started := generation()
		if _, err := store.EndSessionElevation(ctx, actor.minted.Credentials.SessionToken, actor.minted.Credentials.CSRFToken); err != nil {
			t.Fatal(err)
		}
		if err := record(started); !errors.Is(err, ErrElevationEnded) {
			t.Fatalf("aged=%t: step-up begun before End now = %v, want ErrElevationEnded", aged, err)
		}
		elevation, err := store.SessionElevation(ctx, actor.minted.Credentials.SessionToken, actor.minted.Credentials.CSRFToken)
		if err != nil || elevation.ElevatedUntil != nil {
			t.Fatalf("aged=%t: the ended window reopened: %#v %v", aged, elevation, err)
		}
		if err := record(generation()); err != nil {
			t.Fatalf("aged=%t: step-up begun after End now = %v", aged, err)
		}
		if elevation, err = store.SessionElevation(ctx, actor.minted.Credentials.SessionToken, actor.minted.Credentials.CSRFToken); err != nil || elevation.ElevatedUntil == nil || elevation.Method != StepUpMethodIdentityProvider {
			t.Fatalf("aged=%t: confirmed window = %#v %v", aged, elevation, err)
		}
	}
	// A reported window never outlives the session itself.
	h.admin(`UPDATE sessions SET absolute_expires_at = clock_timestamp() + interval '1 minute', idle_expires_at = clock_timestamp() + interval '1 minute' WHERE id = $1`, actor.session)
	elevation, err := store.SessionElevation(ctx, actor.minted.Credentials.SessionToken, actor.minted.Credentials.CSRFToken)
	if err != nil || elevation.ElevatedUntil == nil || time.Until(*elevation.ElevatedUntil) > time.Minute+time.Second {
		t.Fatalf("window past the session's end: %#v %v", elevation, err)
	}
}
