package endpoint_test

import (
	"context"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
)

type statementCounter struct{ count atomic.Int64 }

func (counter *statementCounter) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	counter.count.Add(1)
	return ctx
}

func (*statementCounter) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// Enrolling into a group takes the same number of statements however many
// devices the group already has, and keeps every one of them.
func TestEnrolmentIntoAGroupTakesTheSameStatementsAtAnySize(t *testing.T) {
	t.Parallel()
	fixture := newPreauthorizedEnrollmentFixture(t)
	const fleet = 5000
	counter := &statementCounter{}
	poolConfig := fixture.harness.ApplicationPool().Config()
	poolConfig.ConnConfig.Tracer = counter
	pool, err := pgxpool.NewWithConfig(t.Context(), poolConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	config, err := httpapi.NewAgentRoutesConfig(pool, audit.NewPostgresAppender(), testEnrollmentPolicyRecorder(), erasureHTTPTestOrigin)
	if err != nil {
		t.Fatal(err)
	}
	config.PreauthorizedClaims = newReusablePrepareService(t, fixture)
	counted := chi.NewRouter()
	if err := httpapi.MountAgentRoutes(counted, config); err != nil {
		t.Fatal(err)
	}
	open := newClaimRouter(t, fixture)
	enrol := func(name string) (int64, time.Duration) {
		t.Helper()
		ready := readyLinuxCompletion(t, *newClaimingMac(t, open, ""), mintLinuxTokens(t, fixture, 1)[0].Capability, name)
		ready.host.router = counted
		before, start := counter.count.Load(), time.Now()
		ready.enrol(t)
		return counter.count.Load() - before, time.Since(start)
	}
	members := func() (count int64) {
		t.Helper()
		if err := pool.QueryRow(t.Context(), `SELECT count(*) FROM device_group_memberships AS member
			JOIN device_groups AS device_group ON device_group.id=member.group_id AND device_group.current_revision=member.revision
			WHERE member.group_id=$1`, fixture.groupID).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}

	enrol("warm-up device")
	small, _ := enrol("small group device")
	if got := members(); got != 2 {
		t.Fatalf("members = %d, want 2", got)
	}
	if _, err := fixture.harness.MigrationPool().Exec(t.Context(), `WITH fleet AS (
			INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
			SELECT gen_random_uuid(),'Fleet Mac '||number,'test','active',gen_random_uuid(),clock_timestamp(),'macos','/opt/homebrew'
			FROM generate_series(1,$2::integer) AS number RETURNING id
		) INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id)
		SELECT device_group.id,device_group.current_revision,fleet.id FROM fleet, device_groups AS device_group WHERE device_group.id=$1`, fixture.groupID, fleet); err != nil {
		t.Fatal(err)
	}
	large, took := enrol("large group device")
	if got := members(); got != fleet+3 {
		t.Fatalf("members = %d, want %d", got, fleet+3)
	}
	t.Logf("statements: %d into 1 member, %d into %d members (%s)", small, large, fleet+2, took)
	if large != small {
		t.Errorf("enrolment into %d members took %d statements, into 1 member %d", fleet+2, large, small)
	}
}

// An enrolment is the only way into a static group that no person or plan
// checks. It must not take the group over the limit, because a group with more
// devices cannot be exported or planned.
func TestEnrolmentStopsAtAFullStaticGroup(t *testing.T) {
	t.Parallel()
	fixture := newPreauthorizedEnrollmentFixture(t)
	full := fleetconfig.ServerLimits().MaximumTargets
	// An agentless device counts too.
	agentless := seedAgentlessEnrolment(t.Context(), t, fixture)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := fixture.harness.MigrationPool().Exec(t.Context(), query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) SELECT id,current_revision,$2 FROM device_groups WHERE id=$1`, fixture.groupID, agentless)
	exec(`WITH fleet AS (
		INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
		SELECT gen_random_uuid(),'Fleet Mac '||number,'test','active',gen_random_uuid(),clock_timestamp(),'macos','/opt/homebrew'
		FROM generate_series(1,$2::integer) AS number RETURNING id
	) INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id)
	SELECT device_group.id,device_group.current_revision,fleet.id FROM fleet, device_groups AS device_group WHERE device_group.id=$1`, fixture.groupID, full-2)
	state := func() (revision, members int, active int) {
		t.Helper()
		if err := fixture.harness.ApplicationPool().QueryRow(t.Context(), `SELECT g.current_revision,
			(SELECT count(*) FROM device_group_memberships AS m WHERE m.group_id=g.id AND m.revision=g.current_revision)
			+(SELECT count(*) FROM device_group_enrolment_memberships AS m WHERE m.group_id=g.id AND m.revision=g.current_revision),
			(SELECT count(*) FROM managed_endpoints WHERE status='active')
			FROM device_groups AS g WHERE g.id=$1`, fixture.groupID).Scan(&revision, &members, &active); err != nil {
			t.Fatal(err)
		}
		return revision, members, active
	}
	router := newClaimRouter(t, fixture)
	ready := func(name string) readyLinuxHost {
		t.Helper()
		return readyLinuxCompletion(t, *newClaimingMac(t, router, ""), mintLinuxTokens(t, fixture, 1)[0].Capability, name)
	}
	ready("last device that fits").enrol(t)
	revision, members, active := state()
	if members != full {
		t.Fatalf("members = %d, want %d", members, full)
	}
	refused := ready("one device too many")
	if response := refused.host.complete(t, refused.answer, refused.submission); response.Code == http.StatusOK {
		t.Fatalf("a full group took one more device: %d", response.Code)
	}
	if gotRevision, gotMembers, gotActive := state(); gotRevision != revision || gotMembers != members || gotActive != active {
		t.Errorf("the refusal left revision %d, %d members and %d devices, want %d, %d and %d", gotRevision, gotMembers, gotActive, revision, members, active)
	}
	// A rule picks the members of a dynamic group, which no document lists.
	exec(`INSERT INTO device_group_rules(group_id,rule,created_by_user_id,created_at,updated_at) VALUES ($1,'{}'::jsonb,$2,clock_timestamp(),clock_timestamp())`, fixture.groupID, fixture.session.UserID)
	ready("device for a dynamic group").enrol(t)
	if _, got, _ := state(); got != full+1 {
		t.Errorf("the dynamic group has %d members, want %d", got, full+1)
	}
}

// Two devices that enrol into one group at the same moment both appear, each in
// a revision of its own.
func TestTwoEnrolmentsAtOnceIntoOneGroupBothAppear(t *testing.T) {
	t.Parallel()
	fixture := newPreauthorizedEnrollmentFixture(t)
	router := newClaimRouter(t, fixture)
	ready := func(name string) readyLinuxHost {
		t.Helper()
		return readyLinuxCompletion(t, *newClaimingMac(t, router, ""), mintLinuxTokens(t, fixture, 1)[0].Capability, name)
	}
	hosts := []readyLinuxHost{ready("first of two"), ready("second of two")}

	// Both wait for the group until this transaction ends.
	holder, err := fixture.harness.MigrationPool().Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(context.WithoutCancel(t.Context())) }()
	var before int64
	if err := holder.QueryRow(t.Context(), `SELECT current_revision FROM device_groups WHERE id=$1 FOR UPDATE`, fixture.groupID).Scan(&before); err != nil {
		t.Fatal(err)
	}
	var enrolments sync.WaitGroup
	for _, host := range hosts {
		enrolments.Go(func() { host.enrol(t) })
	}
	deadline := time.Now().Add(30 * time.Second)
	for waiting := 0; waiting < len(hosts); time.Sleep(10 * time.Millisecond) {
		if err := fixture.harness.AdminPool().QueryRow(t.Context(), `SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock'`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d enrolments wait for the group, want %d", waiting, len(hosts))
		}
	}
	if err := holder.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	enrolments.Wait()

	var sizes []int64
	if err := fixture.harness.ApplicationPool().QueryRow(t.Context(), `SELECT array_agg(size ORDER BY revision) FROM (
		SELECT revision.revision,count(member.endpoint_id) AS size FROM device_group_revisions AS revision
		LEFT JOIN device_group_memberships AS member USING(group_id,revision)
		WHERE revision.group_id=$1 AND revision.revision>=$2 GROUP BY revision.revision) AS history`, fixture.groupID, before).Scan(&sizes); err != nil {
		t.Fatal(err)
	}
	if len(sizes) != 3 || sizes[1] != sizes[0]+1 || sizes[2] != sizes[0]+2 {
		t.Fatalf("members in each revision from %d on = %v, want one more in each of two new ones", before, sizes)
	}
}
