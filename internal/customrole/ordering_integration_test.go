package customrole_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/access"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/customrole"
)

// Each order pins the first operation behind a row lock after it has taken
// the shared advisory lock. The second operation must queue behind it before
// the row lock is released. No sleep guesses which operation gets there first.
func TestReinstatementBlocksRoleMutationInEitherLockOrder(t *testing.T) {
	f := start(t)
	f.confirm(f.ownerLogin, f.identity)
	for _, tc := range []struct {
		name           string
		reinstateFirst bool
		retire         bool
	}{
		{"reinstate then narrow", true, false},
		{"narrow then reinstate", false, false},
		{"reinstate then retire", true, true},
		{"retire then reinstate", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := *f
			fixture.t = t
			ctx, cancel := context.WithTimeout(f.ctx, 15*time.Second)
			defer cancel()
			fixture.ctx = ctx
			v := fixture.create(tc.name, "fleet.read", "audit.read")
			accessService := access.NewService(f.h.ApplicationPool(), audit.NewPostgresAppender())
			assigned, err := accessService.Preassign(ctx, f.ownerLogin, access.PreassignRequest{Subject: "synthetic " + tc.name, CustomRoleID: v.ID.String(), Scope: access.Scope{Kind: "fleet"}})
			if err != nil {
				t.Fatal(err)
			}
			if err := accessService.ChangeLifecycle(ctx, f.ownerLogin, assigned.UserID, access.Disable); err != nil {
				t.Fatal(err)
			}
			blocker, err := f.h.AdminPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = blocker.Rollback(ctx) }()
			if tc.reinstateFirst {
				_, err = blocker.Exec(ctx, `SELECT id FROM users WHERE id=$1 FOR UPDATE`, assigned.UserID)
			} else {
				_, err = blocker.Exec(ctx, `SELECT id FROM custom_roles WHERE id=$1 FOR NO KEY UPDATE`, v.ID)
			}
			if err != nil {
				t.Fatal(err)
			}
			pid := blocker.Conn().PgConn().PID()
			mutate := func() error {
				if tc.retire {
					_, err := f.svc.Retire(ctx, f.ownerLogin, v.ID, v.Revision)
					return err
				}
				_, err := f.svc.Revise(ctx, f.ownerLogin, v.ID, v.Revision, customrole.Definition{Name: tc.name, Capabilities: []string{"fleet.read"}})
				return err
			}
			reinstate := func() error {
				return accessService.ChangeLifecycle(ctx, f.ownerLogin, assigned.UserID, access.Reinstate)
			}
			first, second := mutate, reinstate
			if tc.reinstateFirst {
				first, second = second, first
			}
			firstResult, secondResult := make(chan error, 1), make(chan error, 1)
			go func() { firstResult <- first() }()
			fixture.waitForBlocked(pid, false)
			go func() { secondResult <- second() }()
			fixture.waitForBlocked(pid, true)
			if err := blocker.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			firstErr, secondErr := await(ctx, t, firstResult), await(ctx, t, secondResult)
			mutationErr, reinstateErr := firstErr, secondErr
			if tc.reinstateFirst {
				mutationErr, reinstateErr = secondErr, firstErr
			}
			if !errors.Is(mutationErr, customrole.ErrInUse) || reinstateErr != nil {
				t.Fatalf("mutation = %v, reinstatement = %v; want in use and success", mutationErr, reinstateErr)
			}
			if fixture.count(`SELECT count(*) FROM users u JOIN access_assignments a ON a.user_id=u.id WHERE u.id=$1 AND u.state='active' AND a.custom_role_id=$2`, assigned.UserID, v.ID) != 1 ||
				fixture.count(`SELECT count(*) FROM custom_roles WHERE id=$1 AND revision=1 AND retired_at IS NULL`, v.ID) != 1 || fixture.events(v.ID) != 1 {
				t.Fatal("the original assignment, role revision, or audit changed")
			}
		})
	}
}

func TestAssignmentAndRetirementInEitherLockOrder(t *testing.T) {
	for _, first := range []string{"assign", "retire"} {
		t.Run(first, func(t *testing.T) {
			f := start(t)
			f.confirm(f.ownerLogin, f.identity)
			ctx, cancel := context.WithTimeout(f.ctx, 15*time.Second)
			defer cancel()
			f.ctx = ctx
			v := f.create("Concurrent reader", "fleet.read")
			svc := access.NewService(f.h.ApplicationPool(), audit.NewPostgresAppender())
			auditor := access.RoleChoice{Role: authz.Auditor, Scope: access.Scope{Kind: "fleet"}}
			person, err := svc.Preassign(ctx, f.ownerLogin, access.PreassignRequest{Subject: "concurrent-person", Role: auditor.Role, Scope: auditor.Scope})
			if err != nil {
				t.Fatal(err)
			}
			blocker, err := f.h.AdminPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = blocker.Rollback(ctx) }()
			before, err := access.ReadAssignments(ctx, blocker, person.UserID)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := blocker.Exec(ctx, `SELECT id FROM custom_roles WHERE id=$1 FOR NO KEY UPDATE`, v.ID); err != nil {
				t.Fatal(err)
			}
			assign := func() error {
				_, err := svc.SetAssignments(ctx, f.ownerLogin, person.UserID, access.AssignmentSet{ExpectedVersion: before.Version, Assignments: []access.RoleChoice{auditor, {CustomRoleID: v.ID.String(), Scope: access.Scope{Kind: "groups", DeviceGroupIDs: []string{}}}}})
				return err
			}
			retire := func() error { _, err := f.svc.Retire(ctx, f.ownerLogin, v.ID, v.Revision); return err }
			front, back, want := assign, retire, customrole.ErrInUse
			if first == "retire" {
				front, back, want = retire, assign, access.ErrInvalidInput
			}
			one, two := make(chan error, 1), make(chan error, 1)
			pid := blocker.Conn().PgConn().PID()
			go func() { one <- front() }()
			f.waitForBlocked(pid, false)
			go func() { two <- back() }()
			f.waitForBlocked(pid, true)
			if err := blocker.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			a, b := await(ctx, t, one), await(ctx, t, two)
			if a != nil || !errors.Is(b, want) {
				t.Fatalf("front=%v back=%v, want success then %v", a, b, want)
			}
			if f.count(`SELECT count(*) FROM access_assignments WHERE user_id=$1 AND id=$2 AND role='auditor'`, person.UserID, before.Assignments[0].ID) != 1 ||
				f.count(`SELECT count(*) FROM custom_roles r WHERE id=$1 AND (retired_at IS NULL)=$2 AND EXISTS(SELECT FROM access_assignments WHERE user_id=$3 AND custom_role_id=r.id AND limited)=$2`, v.ID, first == "assign", person.UserID) != 1 {
				t.Fatal("race left inconsistent authority")
			}
		})
	}
}

func TestRoleDefinitionRechecksSessionAfterAuthorityLockWait(t *testing.T) {
	f := start(t)
	f.confirm(f.ownerLogin, f.identity)
	v := f.create("Revoked writer", "fleet.read")
	ctx, cancel := context.WithTimeout(auth.WithStepUpSignal(f.ctx), 15*time.Second)
	defer cancel()
	f.ctx = ctx
	blocker, err := f.h.AdminPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback(ctx) }()
	if err := auth.AcquireOwnerInvariantLock(ctx, blocker); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		_, err := f.svc.Retire(ctx, f.ownerLogin, v.ID, v.Revision)
		result <- err
	}()
	f.waitForBlocked(blocker.Conn().PgConn().PID(), false)
	if _, err := blocker.Exec(ctx, `UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`, f.ownerLogin.ID); err != nil {
		t.Fatal(err)
	}
	if err := blocker.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := await(ctx, t, result); !errors.Is(err, customrole.ErrForbidden) || auth.StepUpRequired(ctx) {
		t.Fatalf("retire after revocation = %v, prompt=%t", err, auth.StepUpRequired(ctx))
	}
	if f.events(v.ID) != 1 || f.count(`SELECT count(*) FROM custom_roles WHERE id=$1 AND retired_at IS NULL AND revision=1`, v.ID) != 1 {
		t.Fatal("the revoked session changed the role or its audit")
	}
}

func TestRoleDefinitionRechecksFreshnessBeforeReportingRoleState(t *testing.T) {
	f := start(t)
	for _, tc := range []struct {
		name string
		want error
	}{
		{"Wrong revision", customrole.ErrRevision},
		{"Already retired", customrole.ErrRetired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := *f
			fixture.t = t
			ctx, cancel := context.WithTimeout(f.ctx, 15*time.Second)
			defer cancel()
			fixture.ctx = ctx
			fixture.confirm(f.ownerLogin, f.identity)
			v := fixture.create(tc.name, "fleet.read")
			attempt := func(ctx context.Context) error {
				if errors.Is(tc.want, customrole.ErrRetired) {
					_, err := f.svc.Retire(ctx, f.ownerLogin, v.ID, v.Revision)
					return err
				}
				def := customrole.Definition{Name: tc.name, Capabilities: []string{"fleet.read"}}
				_, err := f.svc.Revise(ctx, f.ownerLogin, v.ID, v.Revision+1, def)
				return err
			}
			if errors.Is(tc.want, customrole.ErrRetired) {
				if _, err := f.svc.Retire(ctx, f.ownerLogin, v.ID, v.Revision); err != nil {
					t.Fatal(err)
				}
			}
			if err := attempt(ctx); !errors.Is(err, tc.want) {
				t.Fatalf("fresh attempt = %v, want %v", err, tc.want)
			}
			before := fixture.events(v.ID)
			blocker, err := f.h.AdminPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = blocker.Rollback(ctx) }()
			if _, err := blocker.Exec(ctx, `SELECT id FROM custom_roles WHERE id=$1 FOR NO KEY UPDATE`, v.ID); err != nil {
				t.Fatal(err)
			}
			var expires time.Time
			if err := f.h.AdminPool().QueryRow(ctx, `UPDATE sessions
SET fresh_at=clock_timestamp()-make_interval(secs => $2)+interval '5 seconds'
WHERE id=$1 RETURNING fresh_at+make_interval(secs => $2)`, f.ownerLogin.ID, authz.FreshnessWindow.Seconds()).Scan(&expires); err != nil {
				t.Fatal(err)
			}
			request := auth.WithStepUpSignal(ctx)
			result := make(chan error, 1)
			go func() { result <- attempt(request) }()
			fixture.waitForBlocked(blocker.Conn().PgConn().PID(), false)
			// Release only after the database clock reaches the exact proof deadline.
			if _, err := blocker.Exec(ctx, `SELECT pg_sleep(GREATEST(0, EXTRACT(EPOCH FROM ($1::timestamptz-clock_timestamp()))))`, expires); err != nil {
				t.Fatal(err)
			}
			if err := blocker.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err := await(ctx, t, result); !errors.Is(err, customrole.ErrForbidden) || !auth.StepUpRequired(request) {
				t.Fatalf("expired attempt = %v, prompt=%t; want forbidden with step-up", err, auth.StepUpRequired(request))
			}
			if fixture.events(v.ID) != before {
				t.Fatal("expired attempt wrote a role fact")
			}
		})
	}
}

func (f *fixture) waitForBlocked(pid uint32, queued bool) {
	f.t.Helper()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		var reached bool
		err := f.h.AdminPool().QueryRow(f.ctx, `SELECT EXISTS (
    SELECT 1 FROM pg_stat_activity AS front
    WHERE $1::bigint=ANY(pg_blocking_pids(front.pid)) AND (NOT $2::boolean OR EXISTS (
        SELECT 1 FROM pg_stat_activity AS follower
        WHERE follower.wait_event_type='Lock' AND follower.wait_event='advisory'
        AND front.pid=ANY(pg_blocking_pids(follower.pid))
    ))
)`, int64(pid), queued).Scan(&reached)
		if err != nil {
			f.t.Fatalf("observe lock order: %v", err)
		}
		if reached {
			return
		}
		select {
		case <-f.ctx.Done():
			f.t.Fatalf("lock order not reached (queued=%t): %v", queued, f.ctx.Err())
		case <-tick.C:
		}
	}
}

func await(ctx context.Context, t *testing.T, result <-chan error) error {
	t.Helper()
	select {
	case err := <-result:
		return err
	case <-ctx.Done():
		t.Fatalf("operation did not finish: %v", ctx.Err())
		return ctx.Err()
	}
}
