package posture

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Measure real SQL sent by Sweep, not a call count on a substituted eligibility
// function. Normal verdict reads do not take these expiry target/member locks.
type expiryEligibilityTrace struct {
	device, group, member atomic.Int64
	cancelMember          atomic.Bool
}

func (c *expiryEligibilityTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.Contains(data.SQL, "FOR NO KEY UPDATE OF enrolment") {
		c.device.Add(1)
	}
	if strings.Contains(data.SQL, "SELECT current_revision FROM device_groups") && strings.Contains(data.SQL, "FOR SHARE") {
		c.group.Add(1)
	}
	if strings.Contains(data.SQL, "WITH live AS (SELECT id,group_id,group_revision FROM posture_cohort_exceptions WHERE id=$2)") {
		c.member.Add(1)
		if c.cancelMember.Swap(false) {
			cancelled, cancel := context.WithCancel(ctx)
			cancel()
			return cancelled
		}
	}
	return ctx
}
func (*expiryEligibilityTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}
func (c *expiryEligibilityTrace) reset()                                                        { c.device.Store(0); c.group.Store(0); c.member.Store(0) }
func (c *expiryEligibilityTrace) assertNoEligibility(t *testing.T) {
	t.Helper()
	if d, g, m := c.device.Load(), c.group.Load(), c.member.Load(); d != 0 || g != 0 || m != 0 {
		t.Fatalf("processed expiry eligibility was rescanned: device locks=%d, group locks=%d, member reads=%d", d, g, m)
	}
}
func terminalTracedService(t *testing.T, p postureHarness, c *expiryEligibilityTrace) *Service {
	t.Helper()
	config := p.h.ApplicationPool().Config()
	config.ConnConfig.Tracer = c
	pool, err := pgxpool.NewWithConfig(t.Context(), config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	service, err := NewService(pool, p.service.limits)
	if err != nil {
		t.Fatal(err)
	}
	return service
}
func terminalExpiryAt(t *testing.T, p postureHarness) time.Time {
	t.Helper()
	var at time.Time
	if err := p.h.ApplicationPool().QueryRow(t.Context(), `SELECT date_trunc('second',clock_timestamp()+interval '4 seconds')`).Scan(&at); err != nil {
		t.Fatal(err)
	}
	return at
}
func terminalGrant(t *testing.T, p postureHarness, id uuid.UUID, at time.Time) ExceptionRecord {
	t.Helper()
	g, err := p.service.Grant(t.Context(), p.owner, GrantRequest{EnrolmentID: id.String(), RuleID: "firewall", ExpiresAt: at})
	if err != nil {
		t.Fatal(err)
	}
	return g
}
func terminalDisable(p postureHarness, id uuid.UUID) {
	p.exec(`UPDATE mdm_enrolments SET checked_out=true,enabled=false,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`, id)
}
func terminalEnable(p postureHarness, id uuid.UUID) {
	p.exec(`UPDATE mdm_enrolments SET checked_out=false,enabled=true,token_update_tally=1,topic='topic',push_magic='magic',token_hex='aa' WHERE id=$1`, id)
}

func TestPostureTerminalExpiryNoRescanOrLateEligibility(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := t.Context()
	seed := deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Minute, factAge: time.Hour, facts: goodMacFacts("false")}
	active, disabled := p.device(seed), p.device(seed)
	closedGroup := p.group("Closed cohort", []uuid.UUID{disabled})
	oldGroup := p.group("Old revision", []uuid.UUID{active})
	at := terminalExpiryAt(t, p)
	dead := terminalGrant(t, p, disabled, at)
	groupGrant := func(id uuid.UUID) CohortExceptionRecord {
		t.Helper()
		g, err := p.service.GrantCohort(ctx, p.owner, CohortGrantRequest{GroupID: id.String(), GroupRevision: 1, PolicyID: "macos", RuleID: "firewall", ExpiresAt: at})
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	cohort, old := groupGrant(closedGroup), groupGrant(oldGroup)
	p.revise(oldGroup, []uuid.UUID{active}, nil)
	terminalDisable(p, disabled)
	// Three ineligibles fill a whole keyset page before the later eligible grant.
	emitted := terminalGrant(t, p, active, at.Add(time.Second))
	waitPostureExpiry(t, p, at.Add(time.Second))
	p.service.limits.FleetDevices = 2
	counter := &expiryEligibilityTrace{}
	service := terminalTracedService(t, p, counter)
	if n, err := service.Sweep(ctx); err != nil || n != 1 {
		t.Fatalf("first Sweep=%d %v", n, err)
	}
	if counter.device.Load() == 0 || counter.group.Load() == 0 || counter.member.Load() == 0 {
		t.Fatal("first pass did not exercise actual eligibility/device/group/member SQL")
	}
	t.Logf("first-pass actual eligibility: device=%d group=%d member=%d", counter.device.Load(), counter.group.Load(), counter.member.Load())
	counter.reset()
	if n, err := service.Sweep(ctx); err != nil || n != 0 {
		t.Fatalf("second Sweep=%d %v", n, err)
	}
	t.Run("no_second_eligibility", func(t *testing.T) { counter.assertNoEligibility(t) })
	if !t.Failed() {
		t.Log("second-pass actual eligibility: device=0 group=0 member=0")
	}
	// Re-enable the exact same device/group member after the durable ineligible
	// result. That changes current eligibility, never this closed expiry result.
	terminalEnable(p, disabled)
	service = terminalTracedService(t, p, counter) // process/service restart, same DB
	counter.reset()
	for range 2 {
		if n, err := service.Sweep(ctx); err != nil || n != 0 {
			t.Fatalf("re-enabled/restarted Sweep=%d %v", n, err)
		}
	}
	counter.assertNoEligibility(t)
	for _, id := range []string{dead.ID, cohort.ID, old.ID} {
		if n := p.count(`SELECT count(*) FROM posture_exception_expiry_receipts WHERE exception_id=$1 AND disposition='ineligible'`, id); n != 1 {
			t.Fatalf("terminal ineligible receipt=%d for %s", n, id)
		}
		if n := p.count(`SELECT count(*) FROM audit_events WHERE event_type='posture.exception.expired' AND data->>'exceptionId'=$1`, id); n != 0 {
			t.Fatal("terminal ineligible grant emitted late")
		}
	}
	if n := p.count(`SELECT count(*) FROM posture_exception_expiry_receipts WHERE exception_id=$1 AND disposition='emitted'`, emitted.ID); n != 1 {
		t.Fatal("applicable expiry did not retain one emitted disposition")
	}
	t.Log("re-enable and service restart: no eligibility SQL, no reopened expiry")
}

// The membership read is a real pgx query cancelled at the process edge. Its
// error must roll back earlier dispositions in the same page, not become a
// terminal ineligible result. A deferred commit fault then exercises both
// successful outcomes together before concurrent retry closes the page once.
func TestPostureTerminalExpiryErrorsAndFailedCommitAreRetryable(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := t.Context()
	seed := deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Minute, factAge: time.Hour, facts: goodMacFacts("false")}
	active, disabled := p.device(seed), p.device(seed)
	group := p.group("Eligibility error cohort", []uuid.UUID{active})
	at := terminalExpiryAt(t, p)
	emitted := terminalGrant(t, p, active, at)
	ineligible := terminalGrant(t, p, disabled, at.Add(time.Second))
	cohort, err := p.service.GrantCohort(ctx, p.owner, CohortGrantRequest{GroupID: group.String(), GroupRevision: 1, PolicyID: "macos", RuleID: "firewall", ExpiresAt: at.Add(2 * time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	terminalDisable(p, disabled)
	waitPostureExpiry(t, p, at.Add(2*time.Second))
	counter := &expiryEligibilityTrace{}
	service := terminalTracedService(t, p, counter)
	outboxBefore := p.count(`SELECT count(*) FROM outbox_events`)
	assertRolledBack := func() {
		t.Helper()
		if n := p.count(`SELECT count(*) FROM posture_exception_expiry_receipts`); n != 0 {
			t.Fatal("failed page retained a terminal disposition")
		}
		if n := p.count(`SELECT count(*) FROM audit_events WHERE event_type='posture.exception.expired'`); n != 0 {
			t.Fatal("failed page retained expiry audit")
		}
		if n := p.count(`SELECT count(*) FROM outbox_events`); n != outboxBefore {
			t.Fatal("failed page retained expiry outbox")
		}
	}
	counter.cancelMember.Store(true)
	if _, err := service.Sweep(ctx); err == nil {
		t.Fatal("cancelled eligibility query did not fail Sweep")
	}
	if counter.member.Load() != 1 || counter.cancelMember.Load() {
		t.Fatal("fixture did not cancel the actual expiry membership query")
	}
	assertRolledBack()
	p.exec(`CREATE FUNCTION fail_terminal_disposition_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.disposition='ineligible' THEN RAISE EXCEPTION 'terminal disposition commit fault'; END IF; RETURN NEW; END $$`)
	p.exec(`CREATE CONSTRAINT TRIGGER fail_terminal_disposition_commit AFTER INSERT ON posture_exception_expiry_receipts DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fail_terminal_disposition_commit()`)
	if _, err := service.Sweep(ctx); err == nil {
		t.Fatal("ineligible disposition committed through deferred fault")
	}
	assertRolledBack()
	p.exec(`DROP TRIGGER fail_terminal_disposition_commit ON posture_exception_expiry_receipts`)
	var wg sync.WaitGroup
	errs := make(chan error, 3)
	for range 3 {
		wg.Add(1)
		go func() { defer wg.Done(); _, err := service.Sweep(ctx); errs <- err }()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil && !errors.Is(err, ErrUnavailable) {
			t.Fatal(err)
		}
	}
	if _, err := service.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{emitted.ID, cohort.ID} {
		if n := p.count(`SELECT count(*) FROM posture_exception_expiry_receipts WHERE exception_id=$1 AND disposition='emitted'`, id); n != 1 {
			t.Fatal("retry did not close one emitted result")
		}
		if n := p.count(`SELECT count(*) FROM audit_events WHERE event_type='posture.exception.expired' AND data->>'exceptionId'=$1`, id); n != 1 {
			t.Fatal("retry did not produce exactly one expiry audit")
		}
	}
	if n := p.count(`SELECT count(*) FROM posture_exception_expiry_receipts WHERE exception_id=$1 AND disposition='ineligible'`, ineligible.ID); n != 1 {
		t.Fatal("retry did not close one ineligible result")
	}
	if n := p.count(`SELECT count(*) FROM outbox_events o JOIN audit_events a ON a.id::text=o.payload->>'auditEventId' WHERE o.topic='audit.event-recorded' AND a.event_type='posture.exception.expired'`); n != 2 {
		t.Fatal("emitted outcomes did not retain two real wakeups")
	}
	service = terminalTracedService(t, p, counter)
	counter.reset()
	if _, err := service.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	counter.assertNoEligibility(t)
	t.Log("query error and deferred ineligible-commit fault roll back both outcomes/audit/outbox; concurrent retry and restart close exactly once")
}
