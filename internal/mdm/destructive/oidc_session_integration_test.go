package destructive_test

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/destructive"
)

// oidcSession is x.session with the identity and connection behind it.
func (x *harness) oidcSession(t *testing.T, role string) (auth.Session, uuid.UUID, uuid.UUID) {
	t.Helper()
	session := x.session(t, role)
	var identity, connection uuid.UUID
	if err := x.h.MigrationPool().QueryRow(context.Background(), `SELECT i.id,i.connection_id FROM sessions s JOIN oidc_identities i ON i.id=s.oidc_identity_id WHERE s.id=$1`, session.ID).Scan(&identity, &connection); err != nil {
		t.Fatal(err)
	}
	return session, identity, connection
}

// A role that holds device.destructive queues Lock on a day-old sign-in, while
// Erase and ClearPasscode wait for a step-up (#2992). Operator and Auditor are
// refused each command, and never asked for a step-up that could not help.
func TestDestructiveOIDCSessionStepsUpExceptForLock(t *testing.T) {
	x := newHarness(t)
	for _, tc := range []struct {
		role  string
		holds bool
	}{{"owner", true}, {"admin", true}, {"operator", false}, {"auditor", false}} {
		t.Run(tc.role, func(t *testing.T) {
			session := x.session(t, tc.role)
			for _, command := range destructive.Commands {
				enrolment, _ := x.enrol(t, iPhone)
				enqueue := func(proofAge string, queued, stepUp bool) {
					t.Helper()
					x.exec(t, `UPDATE sessions SET fresh_at=clock_timestamp()-$2::text::interval WHERE id=$1`, session.ID, proofAge)
					before, beforeAudits := x.counts(t)
					ctx := auth.WithStepUpSignal(context.Background())
					_, err := x.service.Enqueue(ctx, session, enrolment, request(command, enrolment), key())
					if queued && err != nil || !queued && !errors.Is(err, destructive.ErrForbidden) || auth.StepUpRequired(ctx) != stepUp {
						t.Fatalf("%s %s with a proof %s old: err=%v, step-up marked=%t; want queued=%t, step-up=%t", tc.role, command, proofAge, err, auth.StepUpRequired(ctx), queued, stepUp)
					}
					after, afterAudits := x.counts(t)
					if want := map[bool]int{true: 1, false: 0}[queued]; after-before != want || afterAudits-beforeAudits != want {
						t.Fatalf("%s %s effects commands=%d audits=%d", tc.role, command, after-before, afterAudits-beforeAudits)
					}
				}
				lock := command == destructive.CommandDeviceLock
				enqueue("1 day", tc.holds && lock, tc.holds && !lock)
				if !lock {
					enqueue("0 seconds", tc.holds, false)
				}
			}
		})
	}
}

// Even a routine Lock needs a live session on an active identity, owned by the
// user, on its active connection.
func TestDestructiveOIDCSessionRefusals(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		mutate func(t *testing.T, session auth.Session, identity, connection uuid.UUID)
	}{
		{"revoked session", func(t *testing.T, s auth.Session, _, _ uuid.UUID) {
			x.exec(t, `UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`, s.ID)
		}},
		{"expired session", func(t *testing.T, s auth.Session, _, _ uuid.UUID) {
			x.exec(t, `UPDATE sessions SET idle_expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, s.ID)
		}},
		{"inactive identity", func(t *testing.T, _ auth.Session, identity, _ uuid.UUID) {
			x.exec(t, `UPDATE oidc_identities SET state='disabled',disabled_at=clock_timestamp() WHERE id=$1`, identity)
		}},
		{"inactive user", func(t *testing.T, s auth.Session, _, _ uuid.UUID) {
			x.exec(t, `UPDATE users SET state='disabled' WHERE id=$1`, s.UserID)
		}},
		// Last: it disables the harness's only connection.
		{"disabled connection", func(t *testing.T, _ auth.Session, _, connection uuid.UUID) {
			x.exec(t, `UPDATE oidc_connections SET state='disabled',disabled_at=clock_timestamp() WHERE id=$1`, connection)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			session, identity, connection := x.oidcSession(t, "admin")
			enrolment, _ := x.enrol(t, iPhone)
			tc.mutate(t, session, identity, connection)
			before, beforeAudits := x.counts(t)
			if _, err := x.service.Enqueue(ctx, session, enrolment, request(destructive.CommandDeviceLock, enrolment), key()); !errors.Is(err, destructive.ErrForbidden) {
				t.Fatalf("%s err=%v", tc.name, err)
			}
			if after, afterAudits := x.counts(t); after != before || afterAudits != beforeAudits {
				t.Fatalf("%s effects commands=%d audits=%d", tc.name, after-before, afterAudits-beforeAudits)
			}
		})
	}
}
