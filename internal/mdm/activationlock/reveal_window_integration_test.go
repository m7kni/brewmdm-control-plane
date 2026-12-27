package activationlock_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/activationlock"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/accesscontrol"
)

// hookedCustody is the production custody with an observable open: opens
// counts every attempt to decrypt, and afterOpen runs between the open and the
// authoritative transaction.
type hookedCustody struct {
	mdmboundary.EscrowCustody
	opens     atomic.Int64
	afterOpen func()
}

func (c *hookedCustody) OpenEndpointSecret(ctx context.Context, id string, sealed brewcrypto.SealedEndpointSecret) ([]byte, error) {
	c.opens.Add(1)
	plaintext, err := c.EscrowCustody.OpenEndpointSecret(ctx, id, sealed)
	if c.afterOpen != nil {
		c.afterOpen()
	}
	return plaintext, err
}

// escrowedFixture is a device whose bypass code is escrowed.
func escrowedFixture(t *testing.T) fixture {
	t.Helper()
	f := newFixture(t, "ios")
	if _, err := activationlock.Sweep(context.Background(), f.h.ApplicationPool(), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	f.deliver(t, mdmcommand.NewPostgresQueue(f.h.ApplicationPool()).WithActivationLockCustody(f.manager), bypassSentinel)
	return f
}

func (f fixture) windowService() (*activationlock.Service, *hookedCustody) {
	custody := &hookedCustody{EscrowCustody: f.manager}
	return activationlock.NewService(f.h.ApplicationPool(), custody, audit.NewPostgresAppender()), custody
}

func (f fixture) revealAudits(t *testing.T, stepUp string) int {
	t.Helper()
	return f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.activation-lock.bypass-code-revealed' AND data->>'stepUp'=$1`, stepUp)
}

func refuseWindow(ctx context.Context, t *testing.T, got activationlock.Reveal, err error, marked bool) {
	t.Helper()
	if !errors.Is(err, activationlock.ErrForbidden) || got.BypassCode != "" || auth.StepUpRequired(ctx) != marked {
		t.Fatalf("refused window reveal: code returned=%t err=%v marked=%t, want marked=%t", got.BypassCode != "", err, auth.StepUpRequired(ctx), marked)
	}
}

// A window reveal works for a device that has left
// management, and its audit row names the window and carries no code.
func TestWindowRevealRoundTripAuditsTheWindow(t *testing.T) {
	t.Parallel()
	f := escrowedFixture(t)
	ctx := context.Background()
	service, _ := f.windowService()
	got, err := service.RevealInWindow(ctx, f.owner, f.enrolment, "device_recovery")
	if err != nil || got.BypassCode != bypassSentinel || got.EnrolmentID != f.enrolment || !got.EscrowCurrent || got.EscrowedAt.IsZero() {
		t.Fatalf("window reveal failed (value omitted): %v", err)
	}
	f.exec(t, `UPDATE mdm_enrolments SET enabled=false,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL,checked_out=true`)
	if got, err = service.RevealInWindow(ctx, f.owner, f.enrolment, "user_locked_out"); err != nil || got.BypassCode != bypassSentinel {
		t.Fatalf("window reveal after unenrolment failed (value omitted): %v", err)
	}
	if n := f.revealAudits(t, "step-up-window"); n != 2 {
		t.Fatalf("window reveal audits=%d, want 2", n)
	}
	if n := f.revealAudits(t, "per-reveal-assertion"); n != 0 {
		t.Fatalf("window reveals recorded %d ceremonies", n)
	}
	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE data::text LIKE '%' || $1 || '%'`, bypassSentinel); n != 0 {
		t.Fatal("bypass code leaked to audit")
	}
	if _, err = service.RevealInWindow(ctx, f.owner, uuid.New(), "other"); !errors.Is(err, activationlock.ErrNotFound) {
		t.Fatalf("unknown enrolment err=%v", err)
	}
	for _, reason := range []string{"", "because", bypassSentinel, "Device_Recovery"} {
		if _, err = service.RevealInWindow(ctx, f.owner, f.enrolment, reason); !errors.Is(err, activationlock.ErrInvalid) {
			t.Fatalf("reason %q err=%v", reason, err)
		}
	}
}

// Every refusal is decided before custody opens the code.
func TestWindowRevealRefusesBeforeCustodyOpens(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name, role, sql string
		marked          bool
	}{
		{name: "aged proof", role: "admin", sql: `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 hour' WHERE user_id=$1`, marked: true},
		{name: "aged proof at the edge of the window", role: "owner", sql: fmt.Sprintf(`UPDATE sessions SET fresh_at=clock_timestamp()-make_interval(secs => %d) WHERE user_id=$1`, int(authz.FreshnessWindow.Seconds())), marked: true},
		{name: "operator", role: "operator", sql: `SELECT $1::uuid`},
		{name: "session without an identity", role: "owner", sql: `UPDATE sessions SET oidc_identity_id=NULL WHERE user_id=$1`},
		{name: "aged proof of a session without an identity", role: "owner", sql: `UPDATE sessions SET oidc_identity_id=NULL,fresh_at=clock_timestamp()-interval '1 hour' WHERE user_id=$1`},
		{name: "disabled identity", role: "admin", sql: `UPDATE oidc_identities SET state='disabled',disabled_at=clock_timestamp() WHERE user_id=$1`},
		{name: "disabled user", role: "admin", sql: `UPDATE users SET state='disabled' WHERE id=$1`},
		{name: "revoked session", role: "admin", sql: `UPDATE sessions SET revoked_at=clock_timestamp() WHERE user_id=$1`},
		{name: "expired session", role: "admin", sql: `UPDATE sessions SET idle_expires_at=clock_timestamp()-interval '1 second' WHERE user_id=$1`},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := escrowedFixture(t)
			service, custody := f.windowService()
			user := f.addUser(t, test.role)
			f.exec(t, test.sql, uuid.MustParse(user.session.UserID))
			ctx := auth.WithStepUpSignal(context.Background())
			got, err := service.RevealInWindow(ctx, user.session, f.enrolment, "other")
			refuseWindow(ctx, t, got, err, test.marked)
			if n := custody.opens.Load(); n != 0 {
				t.Fatalf("refused window reveal opened custody %d times", n)
			}
			if n := f.revealAudits(t, "step-up-window"); n != 0 {
				t.Fatalf("refused window reveal audited %d", n)
			}
		})
	}
}

// What changes between opening the code and the authoritative transaction is
// decided there: nothing is returned and nothing is audited.
func TestWindowRevealReprovesAfterCustodyOpens(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name, sql string
		want      error
		marked    bool
	}{
		{"proof aged out or ended", `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 hour' WHERE user_id=$1`, activationlock.ErrForbidden, true},
		{"session revoked", `UPDATE sessions SET revoked_at=clock_timestamp() WHERE user_id=$1`, activationlock.ErrForbidden, false},
		{"role lost", `UPDATE access_assignments SET role='operator' WHERE user_id=$1`, activationlock.ErrForbidden, false},
		{"identity disabled", `UPDATE oidc_identities SET state='disabled',disabled_at=clock_timestamp() WHERE user_id=$1`, activationlock.ErrForbidden, false},
		{"newer code escrowed", `UPDATE mdm_activation_lock_bypass_escrow SET id=gen_random_uuid() WHERE $1::uuid IS NOT NULL`, activationlock.ErrConflict, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := escrowedFixture(t)
			service, custody := f.windowService()
			admin := f.addUser(t, "admin")
			custody.afterOpen = func() { f.exec(t, test.sql, uuid.MustParse(admin.session.UserID)) }
			ctx := auth.WithStepUpSignal(context.Background())
			got, err := service.RevealInWindow(ctx, admin.session, f.enrolment, "other")
			if !errors.Is(err, test.want) || got.BypassCode != "" || auth.StepUpRequired(ctx) != test.marked {
				t.Fatalf("window reveal: code returned=%t err=%v marked=%t, want %v marked=%t", got.BypassCode != "", err, auth.StepUpRequired(ctx), test.want, test.marked)
			}
			if n := custody.opens.Load(); n != 1 {
				t.Fatalf("custody opened %d times, want 1", n)
			}
			if n := f.revealAudits(t, "step-up-window"); n != 0 {
				t.Fatalf("refused window reveal audited %d", n)
			}
		})
	}
}

// agingAppender ages the session's proof inside the authoritative transaction,
// after the audit row is written, as time passing there would.
type agingAppender struct{ session uuid.UUID }

func (a agingAppender) Append(ctx context.Context, tx audit.Transaction, entry audit.Entry) error {
	if err := audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 hour' WHERE id=$1`, a.session)
	return err
}

// The window is proved once more immediately before the commit.
func TestWindowRevealReprovesImmediatelyBeforeCommit(t *testing.T) {
	t.Parallel()
	f := escrowedFixture(t)
	admin := f.addUser(t, "admin")
	service := activationlock.NewService(f.h.ApplicationPool(), f.manager, agingAppender{uuid.MustParse(admin.session.ID)})
	ctx := auth.WithStepUpSignal(context.Background())
	got, err := service.RevealInWindow(ctx, admin.session, f.enrolment, "other")
	refuseWindow(ctx, t, got, err, true)
	if n := f.revealAudits(t, "step-up-window"); n != 0 {
		t.Fatalf("reveal whose proof aged before commit audited %d", n)
	}
}

// End now between the proof and the commit refuses the reveal: the two
// serialise on the session row.
func TestWindowRevealRefusesAfterEndNow(t *testing.T) {
	t.Parallel()
	f := escrowedFixture(t)
	service, custody := f.windowService()
	owner := f.addUser(t, "owner")
	token, csrf := bytes.Repeat([]byte{0x51}, 32), bytes.Repeat([]byte{0x52}, 32)
	tokenDigest, csrfDigest := auth.SessionCredentialDigests(token, csrf)
	f.exec(t, `UPDATE sessions SET token_digest=$2,csrf_digest=$3 WHERE id=$1`, uuid.MustParse(owner.session.ID), tokenDigest[:], csrfDigest[:])
	custody.afterOpen = func() {
		if _, err := auth.NewStore(f.h.ApplicationPool()).EndSessionElevation(context.Background(), token, csrf); err != nil {
			t.Error(err)
		}
	}
	ctx := auth.WithStepUpSignal(context.Background())
	got, err := service.RevealInWindow(ctx, owner.session, f.enrolment, "other")
	refuseWindow(ctx, t, got, err, true)
	if n := f.revealAudits(t, "step-up-window"); n != 0 {
		t.Fatalf("reveal after End now audited %d", n)
	}
	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='session.elevation.ended' AND actor_user_id::text=$1 AND subject_id::text=$2`, owner.session.UserID, owner.session.ID); n != 1 {
		t.Fatalf("End now audits=%d, want 1", n)
	}
}

// Window reveals count towards the sensitive reveal burst once each.
func TestWindowRevealsRaiseTheRevealBurst(t *testing.T) {
	t.Parallel()
	f := escrowedFixture(t)
	service, _ := f.windowService()
	threshold := int(accesscontrol.AccessControlV1SensitiveRevealBurstThreshold)
	for i := 1; i <= threshold; i++ {
		if _, err := service.RevealInWindow(context.Background(), f.owner, f.enrolment, "other"); err != nil {
			t.Fatal(err)
		}
		want := 0
		if i == threshold {
			want = 1
		}
		if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='sensitive.reveal.burst'`); n != want {
			t.Fatalf("after %d window reveals: alarms=%d want=%d", i, n, want)
		}
	}
}

// The window reveal holds no connection while instance-DEK custody reads the
// envelope from the same pool.
func TestWindowRevealHoldsNoConnectionAcrossCustody(t *testing.T) {
	t.Parallel()
	f := escrowedFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	config := f.h.ApplicationPool().Config().Copy()
	config.MaxConns, config.MinConns = 1, 0
	single, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer single.Close()
	var instance string
	if err = single.QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x47}, brewcrypto.KeyBytes)})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(single), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	got, err := activationlock.NewService(single, manager, audit.NewPostgresAppender()).RevealInWindow(ctx, f.owner, f.enrolment, "device_recovery")
	if err != nil || got.BypassCode != bypassSentinel {
		t.Fatalf("one-connection window reveal failed (value omitted): %v", err)
	}
}

// A code that cannot be opened, or an audit that cannot be written, reveals
// and records nothing.
func TestWindowRevealAuditsNothingWhenItCannotReveal(t *testing.T) {
	t.Parallel()
	f := escrowedFixture(t)
	service, _ := f.windowService()
	f.exec(t, `CREATE FUNCTION refuse_reveal_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.event_type='mdm.activation-lock.bypass-code-revealed' THEN RAISE EXCEPTION 'injected audit failure'; END IF; RETURN NEW; END $$`)
	f.exec(t, `CREATE TRIGGER refuse_reveal_audit BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION refuse_reveal_audit()`)
	if got, err := service.RevealInWindow(context.Background(), f.owner, f.enrolment, "other"); err == nil || got.BypassCode != "" {
		t.Fatalf("unaudited window reveal: code returned=%t err=%v", got.BypassCode != "", err)
	}
	f.exec(t, `DROP TRIGGER refuse_reveal_audit ON audit_events`)
	f.exec(t, `UPDATE mdm_activation_lock_bypass_escrow SET tag=decode(repeat('00',16),'hex')`)
	if got, err := service.RevealInWindow(context.Background(), f.owner, f.enrolment, "other"); !errors.Is(err, activationlock.ErrUnavailable) || got.BypassCode != "" {
		t.Fatalf("unopenable window reveal: code returned=%t err=%v", got.BypassCode != "", err)
	}
	if n := f.revealAudits(t, "step-up-window"); n != 0 {
		t.Fatalf("failed window reveals audited %d", n)
	}
}

// Issue #84 AC8: a group-limited custom role holding device-secrets.reveal and
// fleet.read reveals Activation Lock bypass codes inside its fresh step-up
// window for covered enrolments, refuses stale proofs, and is refused after the
// enrolment moves out of the group.
func TestWindowRevealCustomRoleGroupScope(t *testing.T) {
	t.Parallel()
	f := escrowedFixture(t)
	service, custody := f.windowService()

	groupID := uuid.New()
	if err := pgx.BeginFunc(t.Context(), f.h.MigrationPool(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(t.Context(), `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Bypass group',1,$2,clock_timestamp(),clock_timestamp())`, groupID, f.owner.UserID); err != nil {
			return err
		}
		if _, err := tx.Exec(t.Context(), `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,'Bypass group',$2,$3,clock_timestamp())`, groupID, make([]byte, 32), f.owner.UserID); err != nil {
			return err
		}
		_, err := tx.Exec(t.Context(), `INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, groupID, f.enrolment)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	roleID, userID, sid := uuid.New(), uuid.New(), uuid.New()
	f.exec(t, `INSERT INTO custom_roles(id,name,revision,created_by_user_id,created_at,updated_by_user_id,updated_at) VALUES($1,'Scoped bypass desk',1,$2,clock_timestamp(),$2,clock_timestamp())`, roleID, f.owner.UserID)
	f.exec(t, `INSERT INTO custom_role_capabilities(role_id,capability) VALUES($1,'fleet.read'),($1,'device-secrets.reveal')`, roleID)
	f.exec(t, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited,custom_role_id) SELECT id,$2,false,$3 FROM person`, userID, string(authz.Custom), roleID)
	f.exec(t, `UPDATE access_assignments SET limited=true,set_by_user_id=$2,set_at=clock_timestamp() WHERE user_id=$1`, userID, f.owner.UserID)
	f.exec(t, `INSERT INTO access_assignment_groups(assignment_id,group_id) VALUES((SELECT id FROM access_assignments WHERE user_id=$1),$2)`, userID, groupID)
	f.exec(t, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp()-interval '1 hour',clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`, sid, userID, digest32("token", sid), digest32("csrf", sid))
	testdb.SignIn(context.Background(), t, f.h.MigrationPool(), sid)
	session := auth.Session{ID: sid.String(), UserID: userID.String(), Scope: auth.GeneralSession}

	// Stale step-up proof is refused before custody opens.
	staleCtx := auth.WithStepUpSignal(context.Background())
	got, err := service.RevealInWindow(staleCtx, session, f.enrolment, "device_recovery")
	refuseWindow(staleCtx, t, got, err, true)
	if n := custody.opens.Load(); n != 0 {
		t.Fatalf("stale custom reveal opened custody %d times", n)
	}

	// Fresh step-up proof succeeds while the enrolment is in the covered group.
	f.exec(t, `UPDATE sessions SET fresh_at=clock_timestamp() WHERE id=$1`, sid)
	got, err = service.RevealInWindow(context.Background(), session, f.enrolment, "device_recovery")
	if err != nil || got.BypassCode != bypassSentinel {
		t.Fatalf("covered custom reveal failed (value omitted): %v", err)
	}

	// Moving the enrolment out of the group refuses further reveals without opening custody.
	if err := pgx.BeginFunc(t.Context(), f.h.MigrationPool(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(t.Context(), `INSERT INTO device_group_revisions(group_id,revision,previous_revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,2,1,'Bypass group',$2,$3,clock_timestamp())`, groupID, make([]byte, 32), f.owner.UserID); err != nil {
			return err
		}
		if _, err := tx.Exec(t.Context(), `UPDATE device_groups SET current_revision=2,updated_at=clock_timestamp() WHERE id=$1`, groupID); err != nil {
			return err
		}
		_, err := tx.Exec(t.Context(), `SELECT end_device_group_memberships($1,2,NULL,NULL)`, groupID)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	afterCtx := auth.WithStepUpSignal(context.Background())
	got, err = service.RevealInWindow(afterCtx, session, f.enrolment, "device_recovery")
	refuseWindow(afterCtx, t, got, err, false)
	if n := custody.opens.Load(); n != 1 {
		t.Fatalf("out-of-scope custom reveal opened custody (%d total, want 1)", n)
	}
}
