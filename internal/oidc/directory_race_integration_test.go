package oidc

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/access"
	authpkg "github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/scim"
)

// The directory races of #1667 AC2. Each runs the real SCIM service against the
// real sign-in routes or Access lifecycle, in both orders. Every order ends in
// one actor, and no session outlives the directory's or Access's decision.

// hold opens a transaction that runs one blocking statement or lock.
func (h *directoryHarness) hold(acquire func(pgx.Tx) error) pgx.Tx {
	h.t.Helper()
	tx, err := h.db.AdminPool().Begin(h.ctx)
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { _ = tx.Rollback(context.WithoutCancel(h.ctx)) })
	if err := acquire(tx); err != nil {
		h.t.Fatal(err)
	}
	return tx
}

func (h *directoryHarness) holdTable(statement string) pgx.Tx {
	h.t.Helper()
	return h.hold(func(tx pgx.Tx) error {
		_, err := tx.Exec(h.ctx, statement)
		return err
	})
}

func (h *directoryHarness) release(tx pgx.Tx) {
	h.t.Helper()
	if err := tx.Commit(h.ctx); err != nil {
		h.t.Fatal(err)
	}
}

// waitBlocked waits until want backends wait on a lock.
func (h *directoryHarness) waitBlocked(want int) {
	h.t.Helper()
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if h.count(`SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid() AND wait_event_type = 'Lock'`) >= want {
			return
		}
		if time.Now().After(deadline) {
			h.t.Fatalf("fewer than %d backends are waiting on a lock", want)
		}
	}
}

func (h *directoryHarness) beginSignIn(subject string) func() *httptest.ResponseRecorder {
	h.t.Helper()
	pending, code := h.begin()
	if code != http.StatusSeeOther {
		h.t.Fatalf("start = %d", code)
	}
	return func() *httptest.ResponseRecorder {
		return h.complete(pending, emergencyTestClient, emergencyClaims(subject, nil), nil)
	}
}

func (h *directoryHarness) create(subject string) (scim.User, error) {
	return h.scim.UpsertUser(h.ctx, h.actor, scim.User{ExternalID: subject, UserName: subject + "@example.test", Active: true})
}

type scimResult struct {
	user scim.User
	err  error
}

// wantOneDirectoryActor asserts the one outcome every order of a SCIM create
// and a first sign-in shares: one actor, one identity, one SCIM identity, no
// role without a mapped group, and no live session.
func (h *directoryHarness) wantOneDirectoryActor(subject string, usersBefore int) uuid.UUID {
	h.t.Helper()
	if h.count(`SELECT count(*) FROM users`) != usersBefore+1 ||
		h.count(`SELECT count(*) FROM oidc_identities WHERE subject = $1`, subject) != 1 ||
		h.count(`SELECT count(*) FROM scim_identities WHERE external_id = $1 AND active`, subject) != 1 {
		h.t.Fatal("the race did not converge on one actor, one identity and one SCIM identity")
	}
	id, role, source := h.userFor(subject)
	if role != "" || source != "" || h.count(`SELECT count(*) FROM scim_identities WHERE user_id=$1`, id) != 1 {
		h.t.Fatalf("raced actor role %q source %q, want no role from the directory", role, source)
	}
	if h.count(`SELECT count(*) FROM scim_identities WHERE external_id = $1 AND user_id = $2`, subject, id) != 1 {
		h.t.Fatal("the SCIM identity manages another actor")
	}
	if h.liveSessions(id) != 0 {
		h.t.Fatal("a session outlived the directory's missing mapping")
	}
	return id
}

func TestSCIMCreateRacesTheFirstSignIn(t *testing.T) {
	t.Parallel()
	t.Run("sign-in first", func(t *testing.T) {
		h := newDirectoryHarness(t)
		h.setJIT(true)
		users := h.count(`SELECT count(*) FROM users`)
		// The sign-in has created its Auditor and identity, uncommitted, and
		// stops where it mints the session.
		holder := h.holdTable(`LOCK TABLE sessions IN SHARE MODE`)
		complete := h.beginSignIn("raced-subject")
		signedIn := make(chan *httptest.ResponseRecorder, 1)
		go func() { signedIn <- complete() }()
		h.waitBlocked(1)
		provisioned := make(chan scimResult, 1)
		go func() {
			user, err := h.create("raced-subject")
			provisioned <- scimResult{user, err}
		}()
		h.waitBlocked(2)
		h.release(holder)
		if recorder := <-signedIn; recorder.Code != http.StatusSeeOther || sessionCookie(recorder) == "" {
			t.Fatalf("the sign-in that came first = %d, want a session", recorder.Code)
		}
		result := <-provisioned
		if result.err != nil {
			t.Fatalf("the SCIM create that came second: %v", result.err)
		}
		h.wantOneDirectoryActor("raced-subject", users)
		if h.count(`SELECT count(*) FROM audit_events WHERE event_type = 'scim.user.provisioned' AND data->>'origin' = 'adopted'`) != 1 {
			t.Fatal("the SCIM create did not adopt the signed-in actor")
		}
		h.refused("after adoption without a mapped group", "raced-subject")
		h.members("operators", result.user.ID)
		h.admitted("after a mapping", "raced-subject")
	})
	t.Run("SCIM first", func(t *testing.T) {
		h := newDirectoryHarness(t)
		h.setJIT(true)
		users := h.count(`SELECT count(*) FROM users`)
		// The SCIM create has written its actor, identity and SCIM identity,
		// uncommitted, and stops at its audit row.
		holder := h.holdTable(`LOCK TABLE scim_provisioning_audit_events IN SHARE MODE`)
		complete := h.beginSignIn("raced-subject")
		provisioned := make(chan scimResult, 1)
		go func() {
			user, err := h.create("raced-subject")
			provisioned <- scimResult{user, err}
		}()
		h.waitBlocked(1)
		signedIn := make(chan *httptest.ResponseRecorder, 1)
		go func() { signedIn <- complete() }()
		h.waitBlocked(2)
		h.release(holder)
		if result := <-provisioned; result.err != nil {
			t.Fatalf("the SCIM create that came first: %v", result.err)
		}
		if recorder := <-signedIn; recorder.Code != http.StatusUnauthorized || sessionCookie(recorder) != "" {
			t.Fatalf("the sign-in that came second = %d, want it refused without a mapped group", recorder.Code)
		}
		h.wantOneDirectoryActor("raced-subject", users)
		if h.count(`SELECT count(*) FROM audit_events WHERE event_type = 'scim.user.provisioned' AND data->>'origin' = 'created'`) != 1 {
			t.Fatal("the SCIM create did not create the actor")
		}
	})
	t.Run("unordered", func(t *testing.T) {
		h := newDirectoryHarness(t)
		h.setJIT(true)
		for round := range 6 {
			subject := fmt.Sprintf("unordered-%d", round)
			users := h.count(`SELECT count(*) FROM users`)
			complete := h.beginSignIn(subject)
			signedIn, provisioned := make(chan *httptest.ResponseRecorder, 1), make(chan error, 1)
			go func() { signedIn <- complete() }()
			go func() {
				_, err := h.create(subject)
				provisioned <- err
			}()
			if err := <-provisioned; err != nil {
				t.Fatalf("round %d: SCIM create: %v", round, err)
			}
			if recorder := <-signedIn; recorder.Code != http.StatusSeeOther && recorder.Code != http.StatusUnauthorized {
				t.Fatalf("round %d: sign-in = %d", round, recorder.Code)
			}
			h.wantOneDirectoryActor(subject, users)
		}
	})
}

func TestSCIMCreateRacesALocalDisable(t *testing.T) {
	t.Parallel()
	disable := func(h *directoryHarness, user string) error {
		return h.access.ChangeLifecycle(h.ctx, h.owner.session, user, "disable")
	}
	wantContained := func(h *directoryHarness, user uuid.UUID, subject string) {
		h.t.Helper()
		if h.count(`SELECT count(*) FROM users WHERE id = $1 AND state = 'disabled'`, user) != 1 || h.liveSessions(user) != 0 {
			h.t.Fatal("the locally disabled user is active or still holds a session")
		}
		if h.count(`SELECT count(*) FROM oidc_identities WHERE subject = $1`, subject) != 1 {
			h.t.Fatal("the race created a second identity")
		}
		h.refused("a disabled user", subject)
	}
	// Lifecycle has the same ceiling as assignment changes. Once linked,
	// only the directory may disable the person. Linking keeps explicit local
	// authority intact until a versioned mapping write adopts it (#91 AC2),
	// and directory deactivation still disables the person and ends sessions.
	wantAdopted := func(h *directoryHarness, user uuid.UUID, subject string, usersBefore int, created scim.User) {
		h.t.Helper()
		if h.count(`SELECT count(*) FROM users`) != usersBefore+1 ||
			h.count(`SELECT count(*) FROM oidc_identities WHERE subject = $1`, subject) != 1 ||
			h.count(`SELECT count(*) FROM scim_identities WHERE external_id = $1 AND user_id = $2 AND active`, subject, user) != 1 ||
			h.count(`SELECT count(*) FROM users WHERE id = $1 AND state = 'active'`, user) != 1 {
			h.t.Fatal("SCIM did not link the active assigned user")
		}
		id, role, source := h.userFor(subject)
		if id != user || role != string(authz.Operator) || source != "local" {
			h.t.Fatalf("linked actor = %s role %q source %q, want user %s local operator awaiting adoption", id, role, source, user)
		}
		if err := h.scim.DeactivateUser(h.ctx, h.actor, created.ID); err != nil {
			h.t.Fatalf("directory disable: %v", err)
		}
	}
	// queue runs first then second behind one Owner lock, in that order.
	queue := func(h *directoryHarness, first, second func() error) (error, error) {
		h.t.Helper()
		holder := h.hold(func(tx pgx.Tx) error { return authpkg.AcquireOwnerInvariantLock(h.ctx, tx) })
		results := [2]chan error{make(chan error, 1), make(chan error, 1)}
		go func() { results[0] <- first() }()
		h.waitBlocked(1)
		go func() { results[1] <- second() }()
		h.waitBlocked(2)
		h.release(holder)
		return <-results[0], <-results[1]
	}
	assigned := func(h *directoryHarness, subject string) uuid.UUID {
		h.t.Helper()
		user := uuid.MustParse(h.preassign(subject, authz.Operator).UserID)
		h.admitted("assigned user before the race", subject)
		return user
	}
	t.Run("disable first", func(t *testing.T) {
		h := newDirectoryHarness(t)
		user := assigned(h, "raced-disable")
		disabled, created := queue(h,
			func() error { return disable(h, user.String()) },
			func() error { _, err := h.create("raced-disable"); return err })
		if disabled != nil || !errors.Is(created, scim.ErrConflict) {
			t.Fatalf("disable = %v, SCIM create = %v, want nil and a conflict", disabled, created)
		}
		if h.count(`SELECT count(*) FROM scim_identities`) != 0 {
			t.Fatal("SCIM took over a locally disabled user")
		}
		wantContained(h, user, "raced-disable")
	})
	t.Run("SCIM first", func(t *testing.T) {
		h := newDirectoryHarness(t)
		users := h.count(`SELECT count(*) FROM users`)
		user := assigned(h, "raced-disable")
		var person scim.User
		created, disabled := queue(h,
			func() error {
				var err error
				person, err = h.create("raced-disable")
				return err
			},
			func() error { return disable(h, user.String()) })
		if created != nil || !errors.Is(disabled, access.ErrConflict) {
			t.Fatalf("SCIM create = %v, disable = %v, want nil and a conflict", created, disabled)
		}
		wantAdopted(h, user, "raced-disable", users, person)
		wantContained(h, user, "raced-disable")
	})
	t.Run("unordered", func(t *testing.T) {
		h := newDirectoryHarness(t)
		for round := range 6 {
			subject := fmt.Sprintf("unordered-disable-%d", round)
			users := h.count(`SELECT count(*) FROM users`)
			user := assigned(h, subject)
			created, disabled := make(chan scimResult, 1), make(chan error, 1)
			go func() {
				person, err := h.create(subject)
				created <- scimResult{person, err}
			}()
			go func() { disabled <- disable(h, user.String()) }()
			result, disableErr := <-created, <-disabled
			switch {
			case result.err == nil && errors.Is(disableErr, access.ErrConflict):
				wantAdopted(h, user, subject, users, result.user)
			case errors.Is(result.err, scim.ErrConflict) && disableErr == nil:
				if h.count(`SELECT count(*) FROM scim_identities WHERE user_id=$1`, user) != 0 {
					t.Fatal("SCIM took over a locally disabled user")
				}
			default:
				t.Fatalf("round %d: SCIM create = %v, disable = %v, want exactly one winner", round, result.err, disableErr)
			}
			wantContained(h, user, subject)
		}
	})
}
