package vettedcommand

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// TestSavedChecksPersistRunnerReceiptsAndRetainIndependently is intentionally
// database-backed: it proves the schema trigger rather than a hand-built view.
func TestSavedChecksPersistRunnerReceiptsAndRetainIndependently(t *testing.T) {
	ctx := context.Background()
	h := startVettedSchema(t)
	owner, reader, endpointOne, endpointTwo := seedVettedAuthority(ctx, t, h)
	runner := &vettedRunner{}
	service := NewService(h.ApplicationPool(), runner)
	input := SaveInput{Name: "doctor check", Description: "saved", Subcommand: command.CommandDoctor, TargetEndpointIDs: []string{endpointOne, endpointTwo}}
	check, err := service.Save(ctx, owner, input)
	if err != nil {
		t.Fatalf("Save: %v", err)
	}
	if _, err := service.Save(ctx, reader, input); !errors.Is(err, ErrForbidden) {
		t.Fatalf("Save reader = %v, want forbidden", err)
	}
	if checks, err := service.List(ctx, reader); err != nil || len(checks) != 1 {
		t.Fatalf("List reader = %#v, %v", checks, err)
	}
	if _, err := service.Start(ctx, reader, check.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("Start reader = %v, want forbidden", err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day', idle_expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, owner.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Start(ctx, owner, check.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("Start stale session = %v, want forbidden", err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE sessions SET fresh_at=clock_timestamp(), idle_expires_at=LEAST(absolute_expires_at, clock_timestamp()+interval '1 hour') WHERE id=$1`, owner.ID); err != nil {
		t.Fatal(err)
	}
	scheduleID := uuid.NewString()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO operation_schedules(id,creator_user_id,command_kind,package_kind,package_identity,not_before,not_after,state,created_at) VALUES($1,$2,'homebrew-upgrade','formula','curl',clock_timestamp(),clock_timestamp()+interval '1 hour','pending',clock_timestamp())`, scheduleID, owner.UserID); err != nil {
		t.Fatal(err)
	}
	if err := service.AssociateSchedule(ctx, owner, check.ID, scheduleID); err != nil {
		t.Fatalf("AssociateSchedule: %v", err)
	}
	first, err := service.Start(ctx, owner, check.ID)
	if err != nil {
		t.Fatalf("Start first: %v", err)
	}
	second, err := service.Start(ctx, owner, check.ID)
	if err != nil {
		t.Fatalf("Start second: %v", err)
	}
	if runner.calls != 2 {
		t.Fatalf("runner calls=%d, want 2", runner.calls)
	}
	if first.CheckID != check.ID || first.ActorUserID != owner.UserID || first.Trigger != OnDemand || first.ScheduleID != nil {
		t.Fatalf("on-demand receipt = %#v", first)
	}
	seedVettedResult(ctx, t, h, first.CommandInvocationID, endpointOne, 1)
	seedVettedFailure(ctx, t, h, first.CommandInvocationID, endpointTwo)
	seedVettedResult(ctx, t, h, second.CommandInvocationID, endpointOne, 0)
	seedVettedFailure(ctx, t, h, second.CommandInvocationID, endpointTwo)
	checks, err := service.List(ctx, owner)
	if err != nil || len(checks) != 1 || len(checks[0].Runs) != 2 || len(checks[0].ScheduleIDs) != 1 || checks[0].ScheduleIDs[0] != scheduleID {
		t.Fatalf("List owner = %#v, %v", checks, err)
	}
	latest := checks[0].Runs[0].Results
	byEndpoint := map[string]Result{}
	for _, result := range latest {
		byEndpoint[result.EndpointID] = result
	}
	if len(latest) != 2 || byEndpoint[endpointOne].Outcome != Passed || byEndpoint[endpointOne].Change != Improved || byEndpoint[endpointTwo].Outcome != Unreachable || byEndpoint[endpointTwo].Change != Unchanged {
		t.Fatalf("latest results = %#v", latest)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO vetted_command_result_retention(id,retention_days,updated_at) VALUES(true,0,clock_timestamp())`); err != nil {
		t.Fatalf("seed independent retention: %v", err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE vetted_command_runs SET created_at=clock_timestamp()-interval '1 day' WHERE id=$1`, first.ID); err != nil {
		t.Fatalf("age first run: %v", err)
	}
	if affected, err := service.SweepResults(ctx, 1); err != nil || affected != 1 {
		t.Fatalf("SweepResults=%d,%v", affected, err)
	}
	var retained int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM command_invocations WHERE id=$1`, first.CommandInvocationID).Scan(&retained); err != nil || retained != 1 {
		t.Fatalf("runner invocation retained=%d,%v", retained, err)
	}
}

func TestSavedCheckRequiresOneCompleteAssignment(t *testing.T) {
	ctx := t.Context()
	h := startVettedSchema(t)
	owner, reader, one, two := seedVettedAuthority(ctx, t, h)
	runner := &vettedRunner{}
	s := NewService(h.ApplicationPool(), runner)
	check, err := s.Save(ctx, owner, SaveInput{Name: "joint check", Description: "saved", Subcommand: command.CommandDoctor, TargetEndpointIDs: []string{one, two}})
	if err != nil {
		t.Fatal(err)
	}
	testdb.AssignCustomRole(t, h, owner.UserID, reader.UserID, "commands.read", "vetted-commands.run")
	add := func(role string) {
		t.Helper()
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO access_assignments(user_id,role,role_source,limited) VALUES($1,$2,'local',false)`, reader.UserID, role); err != nil {
			t.Fatal(err)
		}
	}
	add("operator")
	if _, err = s.Start(ctx, reader, check.ID); !errors.Is(err, ErrForbidden) || runner.calls != 0 {
		t.Fatalf("split check rights: %v, calls %d", err, runner.calls)
	}
	if err = store.WithTx(ctx, h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		_, err := s.PrepareScheduleInTx(ctx, tx, time.Now(), uuid.NewString(), reader.UserID)
		return err
	}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("scheduled split check: %v", err)
	}
	add("admin")
	if run, err := s.Start(ctx, reader, check.ID); err != nil || run.CheckID != check.ID || runner.calls != 1 {
		t.Fatalf("complete check rights: %+v, %v, calls %d", run, err, runner.calls)
	}
}

func TestSavedCheckUsesCompleteCurrentAssignment(t *testing.T) {
	ctx := t.Context()
	h := startVettedSchema(t)
	owner, actor, one, two := seedVettedAuthority(ctx, t, h)
	pool := h.ApplicationPool()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE access_assignments SET role='admin' WHERE user_id=$1`, actor.UserID)
	linux := seedVettedEndpoint(ctx, t, h, owner, "active")
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE managed_endpoints SET platform='linux',homebrew_prefix='/home/linuxbrew/.linuxbrew' WHERE id=$1`, linux); err != nil {
		t.Fatal(err)
	}
	group, schedule := uuid.NewString(), uuid.NewString()
	reviseVettedGroup(ctx, t, h, owner, group, 1, one, two, linux)
	runner := &vettedRunner{}
	service := NewService(pool, runner)
	input := SaveInput{Name: "Scoped doctor", Subcommand: command.CommandDoctor, TargetEndpointIDs: []string{one}}
	check, err := service.Save(ctx, actor, input)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.SetGroups(ctx, actor, check.ID, []string{group}); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO operation_schedules(id,creator_user_id,command_kind,package_kind,package_identity,not_before,not_after,state,created_at) VALUES($1,$2,'homebrew-upgrade','formula','curl',now(),now()+interval '1 hour','pending',now())`, schedule, actor.UserID)
	if err := service.AssociateSchedule(ctx, actor, check.ID, schedule); err != nil {
		t.Fatal(err)
	}
	materialise := func() error {
		return store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			_, err := service.MaterializeScheduleInTx(ctx, tx, time.Now(), schedule, actor.UserID)
			return err
		})
	}
	refuse := func() {
		t.Helper()
		before := runner.calls
		if _, err := service.Start(ctx, actor, check.ID); !errors.Is(err, ErrForbidden) {
			t.Fatalf("on demand: %v", err)
		}
		if err := materialise(); !errors.Is(err, ErrForbidden) {
			t.Fatalf("scheduled: %v", err)
		}
		if runner.calls != before {
			t.Fatal("queued part of a refused check")
		}
	}
	exec(`UPDATE access_assignments SET role='operator' WHERE user_id=$1`, actor.UserID)
	if _, err := service.Save(ctx, actor, input); !errors.Is(err, ErrForbidden) {
		t.Fatalf("operator save: %v", err)
	}
	if _, err := service.SetGroups(ctx, actor, check.ID, nil); !errors.Is(err, ErrForbidden) {
		t.Fatalf("operator groups: %v", err)
	}
	if err := service.AssociateSchedule(ctx, actor, check.ID, schedule); !errors.Is(err, ErrForbidden) {
		t.Fatalf("operator association: %v", err)
	}
	refuse()
	// Neither the fleet Operator's run nor read right may complete an
	// otherwise partial custom assignment.
	for _, rights := range [][]string{{"vetted-commands.run", "commands.read"}, {"vetted-commands.run", "commands.run"}} {
		testdb.AssignCustomRole(t, h, owner.UserID, actor.UserID, rights...)
		exec(`INSERT INTO access_assignments(user_id,role,role_source,limited) VALUES($1,'operator','local',false)`, actor.UserID)
		refuse()
		exec(`DELETE FROM access_assignments WHERE user_id=$1 AND role='operator'`, actor.UserID)
	}
	testdb.AssignCustomRole(t, h, owner.UserID, actor.UserID, "vetted-commands.run", "commands.run", "commands.read")
	exec(`WITH limited AS (UPDATE access_assignments SET limited=true WHERE user_id=$1 RETURNING id)
		INSERT INTO access_assignment_groups(assignment_id,group_id) SELECT id,$2 FROM limited`, actor.UserID, group)
	exec(`INSERT INTO access_assignments(user_id,role,role_source,limited) VALUES($1,'operator','local',false)`, actor.UserID)
	run, err := service.Start(ctx, actor, check.ID)
	if err != nil || run.ActorUserID != actor.UserID {
		t.Fatalf("custom run: %+v %v", run, err)
	}
	seedVettedResult(ctx, t, h, run.CommandInvocationID, one, 0)
	seedVettedFailure(ctx, t, h, run.CommandInvocationID, two)
	// Newer receipts with no remaining visible target must not displace
	// the earlier readable result in the two-run history.
	for range 2 {
		later, err := service.Start(ctx, owner, check.ID)
		if err != nil {
			t.Fatal(err)
		}
		seedVettedFailure(ctx, t, h, later.CommandInvocationID, two)
	}
	// A newer revision excludes only the skipped Linux device. It is
	// still part of the check's pinned target, even for a fleet Operator.
	reviseVettedGroup(ctx, t, h, owner, group, 2, one, two)
	refuse()
	exec(`DELETE FROM access_assignments WHERE user_id=$1 AND role='operator'`, actor.UserID)
	reviseVettedGroup(ctx, t, h, owner, group, 3, one)
	checks, err := service.List(ctx, actor)
	if err != nil || len(checks) != 1 || len(checks[0].SkippedTargets) != 0 || len(checks[0].Runs) != 1 || checks[0].Runs[0].ID != run.ID || len(checks[0].Runs[0].Results) != 1 || checks[0].Runs[0].Results[0].EndpointID != one {
		t.Fatalf("scoped history: %+v %v", checks, err)
	}
	if _, err := service.SetGroups(ctx, owner, check.ID, nil); err != nil {
		t.Fatal(err)
	}
	reviseVettedGroup(ctx, t, h, owner, group, 4, two)
	refuse() // only the explicit default remains, now out of scope
	reviseVettedGroup(ctx, t, h, owner, group, 5, one)
	if err := materialise(); err != nil {
		t.Fatal(err)
	}
	var scheduled string
	if err := pool.QueryRow(ctx, `SELECT actor_user_id::text FROM vetted_command_runs WHERE schedule_id=$1`, schedule).Scan(&scheduled); err != nil || scheduled != actor.UserID {
		t.Fatalf("scheduled actor %q %v", scheduled, err)
	}
}

func TestScheduledMaterializationSkipsTargetlessAssociatedCheck(t *testing.T) {
	ctx := t.Context()
	h := startVettedSchema(t)
	owner, _, one, two := seedVettedAuthority(ctx, t, h)
	pool := h.ApplicationPool()
	runner := &vettedRunner{}
	service := NewService(pool, runner)
	erasedCheck, err := service.Save(ctx, owner, SaveInput{Name: "erased target check", Subcommand: command.CommandDoctor, TargetEndpointIDs: []string{one}})
	if err != nil {
		t.Fatal(err)
	}
	healthyCheck, err := service.Save(ctx, owner, SaveInput{Name: "healthy target check", Subcommand: command.CommandDoctor, TargetEndpointIDs: []string{two}})
	if err != nil {
		t.Fatal(err)
	}
	schedule := uuid.NewString()
	if _, err := h.AdminPool().Exec(ctx, `INSERT INTO operation_schedules(id,creator_user_id,command_kind,package_kind,package_identity,not_before,not_after,state,created_at) VALUES($1,$2,'homebrew-upgrade','formula','curl',now(),now()+interval '1 hour','pending',now())`, schedule, owner.UserID); err != nil {
		t.Fatal(err)
	}
	if err := service.AssociateSchedule(ctx, owner, erasedCheck.ID, schedule); err != nil {
		t.Fatal(err)
	}
	if err := service.AssociateSchedule(ctx, owner, healthyCheck.ID, schedule); err != nil {
		t.Fatal(err)
	}
	// Simulate erasure of the first check's only default target, leaving it with no default or group targets.
	if _, err := h.AdminPool().Exec(ctx, `DELETE FROM vetted_command_default_targets WHERE vetted_command_id=$1`, erasedCheck.ID); err != nil {
		t.Fatal(err)
	}
	var runs []Run
	if err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var err error
		runs, err = service.MaterializeScheduleInTx(ctx, tx, time.Now(), schedule, owner.UserID)
		return err
	}); err != nil {
		t.Fatalf("MaterializeScheduleInTx with targetless check: %v", err)
	}
	if len(runs) != 1 || runs[0].CheckID != healthyCheck.ID || runner.calls != 1 || len(runner.endpoints) != 1 || len(runner.endpoints[0]) != 1 || runner.endpoints[0][0] != two {
		t.Fatalf("runs=%+v calls=%d endpoints=%v, want only healthy check on %s", runs, runner.calls, runner.endpoints, two)
	}
}

func TestSavedCheckScheduleKeepsAgentUseOnQueuedCommand(t *testing.T) {
	ctx := t.Context()
	h := startVettedSchema(t)
	owner, admin, mac, _ := seedVettedAuthority(ctx, t, h)
	pool := h.ApplicationPool()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.AdminPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE access_assignments SET role='admin' WHERE user_id=$1`, admin.UserID)
	service := NewService(pool, &vettedRunner{})
	check, err := service.Save(ctx, owner, SaveInput{Name: "Scheduled agent", Subcommand: command.CommandDoctor, TargetEndpointIDs: []string{mac}})
	if err != nil {
		t.Fatal(err)
	}
	token, use, schedule := uuid.New(), uuid.New(), uuid.NewString()
	exec(`INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at) VALUES($1,'scheduled commands',sha256('fixture'),$2,now(),now()+interval '1 hour')`, token, admin.UserID)
	exec(`INSERT INTO api_token_scopes(token_id,scope) VALUES($1,'agent:operations')`, token)
	exec(`INSERT INTO api_token_audit_events(id,operation,actor_kind,actor_user_id,actor_token_id,subject_token_id,scopes,request_operation,occurred_at)
		VALUES($1,'use','api-token',$2,$3,$3,ARRAY['agent:operations'],'POST /api/v1/operation-schedules',now())`, use, admin.UserID, token)
	exec(`INSERT INTO operation_schedules(id,creator_user_id,command_kind,package_kind,package_identity,not_before,not_after,state,created_at) VALUES($1,$2,'homebrew-upgrade','formula','curl',now(),now()+interval '1 hour','pending',now())`, schedule, admin.UserID)
	exec(`INSERT INTO api_agent_resource_effects(use_event_id,resource_id) VALUES($1,$2)`, use, schedule)
	if err := service.AssociateSchedule(ctx, owner, check.ID, schedule); err != nil {
		t.Fatal(err)
	}
	if err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		_, err := service.MaterializeScheduleInTx(ctx, tx, time.Now(), schedule, admin.UserID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var invocation string
	if err := pool.QueryRow(ctx, `SELECT id::text FROM command_invocations WHERE actor_user_id=$1 AND agent_use_id=$2`, admin.UserID, use).Scan(&invocation); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO command_targets(invocation_id,endpoint_id,state) VALUES($1,$2,'queued')`, invocation, mac)
	exec(`INSERT INTO vetted_command_result_retention(id,retention_days,updated_at) VALUES(true,0,now())`)
	if count, err := service.SweepResults(ctx, 1); err != nil || count != 0 {
		t.Fatalf("swept pending receipt: %d %v", count, err)
	}
	exec(`UPDATE command_targets SET state='failed' WHERE invocation_id=$1`, invocation)
	if count, err := service.SweepResults(ctx, 1); err != nil || count != 1 {
		t.Fatalf("sweep closed receipt: %d %v", count, err)
	}
}

func TestScheduledReceiptUsesScheduleCreatorAndDoesNotDuplicateOnRetry(t *testing.T) {
	ctx := context.Background()
	h := startVettedSchema(t)
	owner, _, endpointOne, endpointTwo := seedVettedAuthority(ctx, t, h)
	runner := &vettedRunner{}
	service := NewService(h.ApplicationPool(), runner)
	check, err := service.Save(ctx, owner, SaveInput{Name: "scheduled doctor", Description: "saved", Subcommand: command.CommandDoctor, TargetEndpointIDs: []string{endpointOne, endpointTwo}})
	if err != nil {
		t.Fatalf("Save: %v", err)
	}
	scheduleID := uuid.NewString()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO operation_schedules(id,creator_user_id,command_kind,package_kind,package_identity,not_before,not_after,state,created_at) VALUES($1,$2,'homebrew-upgrade','formula','curl',clock_timestamp(),clock_timestamp()+interval '1 hour','pending',clock_timestamp())`, scheduleID, owner.UserID); err != nil {
		t.Fatal(err)
	}
	t.Run("lookup timeout keeps a schedule retryable", func(t *testing.T) {
		cfg := h.ApplicationPool().Config()
		cfg.ConnConfig.RuntimeParams["lock_timeout"] = "100ms"
		pool, err := pgxpool.NewWithConfig(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer pool.Close()
		blocker, err := h.MigrationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = blocker.Rollback(ctx) }()
		if _, err := blocker.Exec(ctx, "LOCK TABLE operation_schedules IN ACCESS EXCLUSIVE MODE"); err != nil {
			t.Fatal(err)
		}
		if err := NewService(pool, runner).AssociateSchedule(ctx, owner, check.ID, scheduleID); !errors.Is(err, ErrUnavailable) {
			t.Errorf("locked schedule returned %v, want ErrUnavailable", err)
		}
	})
	if err := service.AssociateSchedule(ctx, owner, check.ID, uuid.NewString()); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing schedule returned %v, want ErrNotFound", err)
	}
	if err := service.AssociateSchedule(ctx, owner, check.ID, scheduleID); err != nil {
		t.Fatalf("AssociateSchedule: %v", err)
	}
	var scheduled Run
	if err := store.WithTx(ctx, h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		runs, err := service.MaterializeScheduleInTx(ctx, tx, now, scheduleID, owner.UserID)
		if err != nil {
			return err
		}
		if len(runs) != 1 {
			t.Fatalf("scheduled runs=%#v", runs)
		}
		scheduled = runs[0]
		return nil
	}); err != nil {
		t.Fatalf("MaterializeScheduleInTx: %v", err)
	}
	if scheduled.CheckID != check.ID || scheduled.ActorUserID != owner.UserID || scheduled.Trigger != Scheduled || scheduled.ScheduleID == nil || *scheduled.ScheduleID != scheduleID {
		t.Fatalf("scheduled receipt = %#v", scheduled)
	}
	seedVettedResult(ctx, t, h, scheduled.CommandInvocationID, endpointOne, 0)
	seedVettedFailure(ctx, t, h, scheduled.CommandInvocationID, endpointTwo)
	if err := store.WithTx(ctx, h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		_, err = service.MaterializeScheduleInTx(ctx, tx, now, scheduleID, owner.UserID)
		return err
	}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("duplicate scheduled materialization = %v, want unavailable", err)
	}
	checks, err := service.List(ctx, owner)
	if err != nil || len(checks) != 1 || len(checks[0].Runs) != 1 {
		t.Fatalf("List=%#v,%v", checks, err)
	}
	results := checks[0].Runs[0].Results
	byEndpoint := map[string]Result{}
	for _, result := range results {
		byEndpoint[result.EndpointID] = result
	}
	if len(results) != 2 || byEndpoint[endpointOne].Outcome != Passed || byEndpoint[endpointTwo].Outcome != Unreachable {
		t.Fatalf("scheduled outcomes=%#v", results)
	}
}

type vettedRunner struct {
	calls int
	// endpoints records the targets of every run, in call order.
	endpoints [][]string
}

func (r *vettedRunner) CreateSavedCommandInTx(ctx context.Context, tx pgx.Tx, actor auth.Session, sub command.ReadOnlySubcommand, _ *protocol.HomebrewPackageReferenceV1, endpoints []string) (command.CommandInvocation, error) {
	r.calls++
	r.endpoints = append(r.endpoints, append([]string(nil), endpoints...))
	id := uuid.NewString()
	if _, err := tx.Exec(ctx, `INSERT INTO command_invocations(id,actor_user_id,subcommand,target_snapshot_json,request_digest,request_json,created_at) VALUES($1,$2,$3,'{}',decode(repeat('00',32),'hex'),'{}',clock_timestamp())`, id, actor.UserID, sub); err != nil {
		return command.CommandInvocation{}, err
	}
	return command.CommandInvocation{ID: id, Subcommand: sub}, nil
}

func (r *vettedRunner) PrepareScheduledReadOnlyCommandInTx(ctx context.Context, tx pgx.Tx, now time.Time, actor string, sub command.ReadOnlySubcommand, _ *protocol.HomebrewPackageReferenceV1, endpoints []string) (func() (command.CommandInvocation, error), error) {
	if len(endpoints) == 0 {
		return nil, errors.New("scheduled command has no targets")
	}
	return func() (command.CommandInvocation, error) {
		r.calls++
		r.endpoints = append(r.endpoints, append([]string(nil), endpoints...))
		id := uuid.NewString()
		if _, err := tx.Exec(ctx, `INSERT INTO command_invocations(id,actor_user_id,subcommand,target_snapshot_json,request_digest,request_json,created_at) VALUES($1,$2,$3,'{}',decode(repeat('00',32),'hex'),'{}',$4)`, id, actor, sub, now); err != nil {
			return command.CommandInvocation{}, err
		}
		return command.CommandInvocation{ID: id, Subcommand: sub}, nil
	}, nil
}

func startVettedSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	entries, err := os.ReadDir("../../db/schema")
	if err != nil {
		t.Fatal(err)
	}
	files := fstest.MapFS{}
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".sql" {
			continue
		}
		data, err := fs.ReadFile(os.DirFS("../../db/schema"), entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		files[entry.Name()] = &fstest.MapFile{Data: data}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}
func seedVettedAuthority(ctx context.Context, t *testing.T, h *testdb.Harness) (auth.Session, auth.Session, string, string) {
	t.Helper()
	owner, user := uuid.NewString(), uuid.NewString()
	reader, readerUser := uuid.NewString(), uuid.NewString()
	if _, err := h.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',clock_timestamp()),($2,'active',clock_timestamp()) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,CASE id WHEN $1 THEN 'owner' ELSE 'auditor' END,false FROM person`, user, readerUser); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($2,$1,'general',decode(repeat('01',32),'hex'),decode(repeat('02',32),'hex'),clock_timestamp(),clock_timestamp(),'infinity','infinity'),($4,$3,'general',decode(repeat('03',32),'hex'),decode(repeat('04',32),'hex'),clock_timestamp(),clock_timestamp(),'infinity','infinity')`, user, owner, readerUser, reader); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(ctx, t, h.ApplicationPool(), owner)
	testdb.SignIn(ctx, t, h.ApplicationPool(), reader)
	one, two := uuid.NewString(), uuid.NewString()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES($1,'one','test','active',$3,clock_timestamp(),'macos','/opt/homebrew'),($2,'two','test','active',$3,clock_timestamp(),'macos','/opt/homebrew')`, one, two, user); err != nil {
		t.Fatal(err)
	}
	return auth.Session{ID: owner, UserID: user, Scope: auth.GeneralSession}, auth.Session{ID: reader, UserID: readerUser, Scope: auth.GeneralSession}, one, two
}
func seedVettedResult(ctx context.Context, t *testing.T, h *testdb.Harness, invocation, endpoint string, status int) {
	t.Helper()
	attempt := uuid.NewString()
	if _, err := h.ApplicationPool().Exec(ctx, `WITH target AS (INSERT INTO command_targets(invocation_id,endpoint_id,state,current_delivery_attempt_id) VALUES($1,$2,'succeeded',$3)), attempt AS (INSERT INTO command_delivery_attempts(id,invocation_id,endpoint_id,offer_digest,offer_json,state,lease_expires_at,offered_at) VALUES($3,$1,$2,decode(repeat('00',32),'hex'),'{}','completed',clock_timestamp(),clock_timestamp())) INSERT INTO command_results(invocation_id,endpoint_id,delivery_attempt_id,offer_digest,journal_digest,exit_status,target_state,output_manifest_json,output_manifest_digest,output_truncated,result_digest,result_json,receipt_json,completed_at) VALUES($1,$2,$3,decode(repeat('00',32),'hex'),decode(repeat('00',32),'hex'),$4,'succeeded','{}','digest',false,decode(repeat('00',32),'hex'),'{}','{}',clock_timestamp())`, invocation, endpoint, attempt, status); err != nil {
		t.Fatal(err)
	}
}
func seedVettedFailure(ctx context.Context, t *testing.T, h *testdb.Harness, invocation, endpoint string) {
	t.Helper()
	attempt := uuid.NewString()
	if _, err := h.ApplicationPool().Exec(ctx, `WITH target AS (INSERT INTO command_targets(invocation_id,endpoint_id,state,current_delivery_attempt_id) VALUES($1,$2,'failed',$3)), attempt AS (INSERT INTO command_delivery_attempts(id,invocation_id,endpoint_id,offer_digest,offer_json,state,lease_expires_at,offered_at) VALUES($3,$1,$2,decode(repeat('00',32),'hex'),'{}','completed',clock_timestamp(),clock_timestamp())) INSERT INTO command_failure_receipts(invocation_id,endpoint_id,delivery_attempt_id,offer_digest,journal_digest,failure_digest,failure_json,receipt_json,accepted_at) VALUES($1,$2,$3,decode(repeat('00',32),'hex'),decode(repeat('00',32),'hex'),decode(repeat('00',32),'hex'),'{}','{}',clock_timestamp())`, invocation, endpoint, attempt); err != nil {
		t.Fatal(err)
	}
}
