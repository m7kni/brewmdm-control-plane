package schedule

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// fleetTargets needs three operations of at most 256 Macs.
const fleetTargets = 2*int(protocol.OperationCommandOperationTargets) + 88

func newFleetScheduleService(pool *pgxpool.Pool) (*Service, *groups.Service, error) {
	members := groups.NewService(pool, groups.Limits{
		PageItems: 8, CursorUTF8Bytes: 1024, ResponseBytes: 1 << 20,
		NameUTF8Bytes: 128, DescriptionUTF8Bytes: 1024, MaximumTargets: 2 * uint64(fleetTargets),
	})
	service, err := NewService(pool, command.NewStore(pool), members, Limits{
		PageItems: 8, CursorUTF8Bytes: 1024, ResponseBytes: 1 << 20,
		MaximumTargets: 2 * uint64(fleetTargets), MaximumLeadSeconds: 24 * 60 * 60, MaximumWindowSeconds: 8 * 60 * 60,
	}, audit.NewPostgresAppender())
	return service, members, err
}

// dueFleetSchedule makes a cask upgrade for a group of fleetTargets Macs whose
// window has opened.
func dueFleetSchedule(ctx context.Context, t *testing.T, harness *testdb.Harness) (*Service, auth.Session, Schedule, string) {
	t.Helper()
	owner := seedScheduleSession(ctx, t, harness, "owner")
	first := seedScheduleEndpoint(ctx, t, harness, owner.UserID)
	seedScheduleEndpointAuthority(ctx, t, harness, first)
	seedScheduleEffectivePolicy(ctx, t, harness, owner.UserID, first)
	macs := []string{first}
	if err := harness.ApplicationPool().QueryRow(ctx, `WITH mac AS (
			INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
			SELECT gen_random_uuid(),'Fleet Mac '||number,'test','active',$1,clock_timestamp(),'macos','/opt/homebrew'
			FROM generate_series(2,$2::integer) AS number RETURNING id
		), device_key AS (
			INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at)
			SELECT gen_random_uuid(),id,1,convert_to(id::text,'UTF8'),'active',clock_timestamp() FROM mac
		), bundle AS (
			INSERT INTO policy_effective_bundles(device_id,effective_revision,baseline_revision,signing_epoch,issued_at,canonical_payload_digest,authenticated_envelope_digest,transport,transport_digest)
			SELECT id,1,1,1,clock_timestamp(),sha256(convert_to('effective'||id,'UTF8')),sha256(convert_to('envelope'||id,'UTF8')),'transport',sha256(convert_to('transport'||id,'UTF8')) FROM mac
		) SELECT array_agg(id::text)||$3::text[] FROM mac`, owner.UserID, fleetTargets, macs).Scan(&macs); err != nil {
		t.Fatal(err)
	}
	service, members, err := newFleetScheduleService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	group, err := members.Create(ctx, groups.CreateInput{
		UserID: owner.UserID, SessionID: owner.ID, Name: "Fleet", EndpointIDs: macs,
		IdempotencyDigest: scheduleDigest("fleet"), RequestFingerprint: scheduleDigest("fleet-request"),
	})
	if err != nil {
		t.Fatal(err)
	}
	notBefore := time.Now().UTC().Add(time.Hour)
	upgrade := protocol.HomebrewCaskUpgradePolicyV1IncludeSelfUpdating
	created, err := service.Create(ctx, CreateInput{
		Session: owner, Operation: protocol.HomebrewPolicyOperationV1Upgrade, CaskUpgradePolicy: &upgrade,
		Target:    protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Cask, Identity: "homebrew/cask/example"},
		Selector:  TargetSelector{GroupID: group.Group.ID, GroupRevision: 1},
		NotBefore: notBefore, NotAfter: notBefore.Add(time.Hour), IdempotencyKey: "fleet-schedule",
	})
	if err != nil {
		t.Fatalf("create a schedule for %d Macs: %v", fleetTargets, err)
	}
	forceScheduleDue(ctx, t, harness, created.ID)
	return service, owner, created, group.Group.ID
}

// startedByFleet counts everything that a schedule can start.
func startedByFleet(ctx context.Context, t *testing.T, harness *testdb.Harness) (campaigns, operations, targets int) {
	t.Helper()
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM operation_campaigns),
		(SELECT count(*) FROM operations),(SELECT count(*) FROM operation_targets)`).Scan(&campaigns, &operations, &targets); err != nil {
		t.Fatal(err)
	}
	return campaigns, operations, targets
}

// A single dispatch decision must still cover the last stored endpoint.
func TestScheduleDispatchChecksEveryStoredEndpointTogether(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startScheduleSchema(t)
	owner := seedScheduleSession(ctx, t, h, "owner")
	operator := seedScheduleSession(ctx, t, h, "operator")
	ids := []string{seedScheduleEndpoint(ctx, t, h, owner.UserID), seedScheduleEndpoint(ctx, t, h, owner.UserID)}
	slices.Sort(ids)
	// Use the dispatch pool for creation too, so the bounded delivery
	// check does not start with a cold connection for endpoint coverage.
	pool, checks := testdb.TraceQueries(t, h.ApplicationPool(), func(sql string) bool {
		return strings.Contains(sql, "public.access_endpoint(")
	})
	service, _, err := newFleetScheduleService(pool)
	if err != nil {
		t.Fatal(err)
	}
	before := time.Now().UTC().Add(time.Hour)
	created, err := service.Create(ctx, CreateInput{
		Session: operator, Operation: protocol.HomebrewPolicyOperationV1Install,
		Target:   protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/tree"},
		Selector: TargetSelector{EndpointIDs: ids}, NotBefore: before, NotAfter: before.Add(time.Hour), IdempotencyKey: "dispatch-all",
	})
	if err != nil {
		t.Fatal(err)
	}
	group := seedScheduleGroup(ctx, t, h, owner.UserID, "Retained", ids[0])
	scopeScheduleUser(ctx, t, h, owner.UserID, operator.UserID, group)
	forceScheduleDue(ctx, t, h, created.ID)
	checks.Take() // Count only dispatch coverage.

	// A scope writer holds the creator row. The due schedule must stay
	// pending until the next poll, without consulting endpoint coverage.
	writer, err := h.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writer.Rollback(context.Background()) }()
	if err := writer.QueryRow(ctx, `SELECT id FROM users WHERE id=$1 FOR UPDATE`, operator.UserID).Scan(nil); err != nil {
		t.Fatal(err)
	}
	if worked, err := service.RunNextDue(ctx); err != nil || worked {
		t.Fatalf("dispatch under creator lock = (%t, %v), want deferral", worked, err)
	}
	if err := writer.QueryRow(ctx, `SELECT id FROM operation_schedules WHERE id=$1 AND state='pending'
		AND not_before <= clock_timestamp() AND not_after > clock_timestamp()`, created.ID).Scan(nil); err != nil {
		t.Fatalf("schedule must still be due after deferral: %v", err)
	}
	assertScheduleOperationEffects(ctx, t, h, created.ID, 0, 0)
	if calls, rows := checks.Take(); calls != 0 || rows != 0 {
		t.Fatalf("coverage under creator lock: %d queries, %d rows, want none", calls, rows)
	}
	if err := writer.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	// This dispatch checks endpoint coverage, not how fast the runner gets to it.
	dispatchCtx := auth.NewDeliveryFixture(t)(ctx)
	if worked, err := service.RunNextDue(dispatchCtx); err != nil || !worked {
		t.Fatalf("dispatch = (%t, %v), want terminal refusal", worked, err)
	}
	assertTerminalSchedule(ctx, t, h, created.ID, "failed", "creator-authority-unavailable")
	assertScheduleOperationEffects(ctx, t, h, created.ID, 0, 1)
	var target string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT data->>'target' FROM audit_events WHERE event_type='access.delivery.decision' AND subject_id=$1 AND data->>'reason'='scope-ended'`, created.ID).Scan(&target); err != nil || target != ids[1] {
		t.Fatalf("scope-ended target = %q (%v), want %q", target, err, ids[1])
	}
	if calls, rows := checks.Take(); calls != 1 || rows != int64(len(ids)) {
		t.Fatalf("coverage: %d queries, %d rows, want one query over %d endpoints", calls, rows, len(ids))
	}
}

// Count delivery budgets on both pgx paths. A budget sent separately costs
// an extra exchange inside the bounded authority check.
type dispatchTrace struct {
	budgets, pipelined atomic.Int64
	batchDelay         time.Duration
}

const deliveryBudgetSQL = "current_setting('statement_timeout')"

func (trace *dispatchTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.Contains(data.SQL, deliveryBudgetSQL) {
		trace.budgets.Add(1)
	}
	return ctx
}

func (*dispatchTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func (trace *dispatchTrace) TraceBatchStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceBatchStartData) context.Context {
	budget := false
	for _, query := range data.Batch.QueuedQueries {
		if strings.Contains(query.SQL, deliveryBudgetSQL) {
			trace.budgets.Add(1)
			// Model a descheduled client inside the authority check, not a
			// slow SQL statement or an expired schedule window.
			time.Sleep(trace.batchDelay)
			budget = true
		}
		if budget && strings.Contains(query.SQL, "group_protected_target_lease") {
			trace.pipelined.Add(1)
		}
	}
	return ctx
}

func (*dispatchTrace) TraceBatchQuery(context.Context, *pgx.Conn, pgx.TraceBatchQueryData) {}
func (*dispatchTrace) TraceBatchEnd(context.Context, *pgx.Conn, pgx.TraceBatchEndData)     {}

func tracedDispatchPool(ctx context.Context, t *testing.T, harness *testdb.Harness, checks *dispatchTrace) *pgxpool.Pool {
	t.Helper()
	config := harness.ApplicationPool().Config()
	config.ConnConfig.Tracer = checks
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// A schedule for more Macs than one operation may name starts work once on each
// of them, also when two servers find it due together (#4803).
func TestScheduleReachesAWholeFleetOnce(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	harness := startScheduleSchema(t)
	service, owner, created, groupID := dueFleetSchedule(ctx, t, harness)

	checks := &dispatchTrace{}
	pool := tracedDispatchPool(ctx, t, harness, checks)
	// Both nodes share the check count: only the node that locks the schedule dispatches.
	dispatchCtx := auth.NewDeliveryFixture(t)(ctx)
	worked := testdb.RaceTwoNodes(dispatchCtx, t, harness, pool, "operation_schedule_materialization_receipts", func(ctx context.Context, _ int, pool *pgxpool.Pool) (bool, error) {
		node, _, err := newFleetScheduleService(pool)
		if err != nil {
			return false, err
		}
		return node.RunNextDue(ctx)
	})
	if worked[0] == worked[1] {
		t.Fatalf("servers that started the schedule = %v, want one", worked)
	}
	if calls := checks.budgets.Load(); calls != 1 {
		t.Fatalf("%d delivery budgets for one schedule of %d Macs, want one", calls, fleetTargets)
	}
	if calls := checks.pipelined.Load(); calls != 1 {
		t.Fatalf("delivery budgets sent with the lease check = %d, want one", calls)
	}
	if again, err := service.RunNextDue(ctx); err != nil || again {
		t.Fatalf("a later run = (%t, %v), want no work", again, err)
	}
	campaigns, operations, targets := startedByFleet(ctx, t, harness)
	if campaigns != 1 || operations != 3 || targets != fleetTargets {
		t.Fatalf("started %d campaigns, %d operations and %d targets, want 1, 3 and %d", campaigns, operations, targets, fleetTargets)
	}
	var campaignID, group, policy string
	var distinct, inWindow, withPolicy int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT campaign.id::text,provenance.group_id::text,campaign.cask_upgrade_policy,
		(SELECT count(DISTINCT endpoint_id) FROM operation_targets),
		(SELECT count(*) FROM operations WHERE expires_at=$1),
		(SELECT count(*) FROM operations WHERE convert_from(request_json,'UTF8')::jsonb->>'caskUpgradePolicy'='include-self-updating')
		FROM operation_campaigns AS campaign JOIN operation_campaign_group_provenance AS provenance ON provenance.campaign_id=campaign.id`,
		created.NotAfter).Scan(&campaignID, &group, &policy, &distinct, &inWindow, &withPolicy); err != nil {
		t.Fatal(err)
	}
	if distinct != fleetTargets || inWindow != 3 || withPolicy != 3 || group != groupID || policy != "include-self-updating" {
		t.Fatalf("Macs=%d operations that end with the window=%d, with the cask choice=%d, group=%s policy=%s", distinct, inWindow, withPolicy, group, policy)
	}
	// The schedule, its place in the list and its audit event name the campaign.
	shown, err := service.Read(ctx, owner, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	page, err := service.List(ctx, ListInput{Session: owner})
	if err != nil || len(page.Items) != 1 {
		t.Fatalf("list = (%#v, %v), want the schedule", page, err)
	}
	for name, value := range map[string]any{"detail": shown, "list": page.Items[0]} {
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		var view struct {
			State                   string
			OperationID, CampaignID *string
		}
		if err := json.Unmarshal(encoded, &view); err != nil {
			t.Fatal(err)
		}
		if view.State != "materialized" || view.OperationID != nil || view.CampaignID == nil || *view.CampaignID != campaignID {
			t.Fatalf("%s = %s, want campaign %s", name, encoded, campaignID)
		}
	}
	var audited string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT data->>'campaignId' FROM audit_events
		WHERE event_type='operation.schedule.materialized' AND subject_id=$1`, created.ID).Scan(&audited); err != nil || audited != campaignID {
		t.Fatalf("audited campaign = (%q, %v), want %s", audited, err, campaignID)
	}
}

// The rules of a schedule for a few Macs hold for a whole fleet: nothing starts
// after a cancel, after the window or without the creator's rights (#4803).
func TestFleetScheduleThatMayNotStartStartsNothing(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name, state, reason string
		runs, checksAccess  bool
		change              func(context.Context, *testing.T, *testdb.Harness, *Service, auth.Session, Schedule)
	}{
		{name: "cancelled", state: "cancelled", reason: "cancelled", change: func(ctx context.Context, t *testing.T, harness *testdb.Harness, service *Service, owner auth.Session, created Schedule) {
			if _, err := harness.MigrationPool().Exec(ctx, `UPDATE operation_schedules SET not_before=clock_timestamp()+interval '1 minute' WHERE id=$1`, created.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := service.Cancel(ctx, owner, created.ID, "cancel-fleet"); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "window closed", state: "expired", reason: "window-expired", runs: true, change: func(ctx context.Context, t *testing.T, harness *testdb.Harness, _ *Service, _ auth.Session, created Schedule) {
			if _, err := harness.MigrationPool().Exec(ctx, `UPDATE operation_schedules SET not_before=clock_timestamp()-interval '2 minutes',not_after=clock_timestamp()-interval '1 minute' WHERE id=$1`, created.ID); err != nil {
				t.Fatal(err)
			}
		}},
		// The first operation is written while the window is open, and the second
		// finds it closed.
		{name: "window closes between two operations", state: "expired", reason: "window-expired", runs: true, checksAccess: true, change: func(ctx context.Context, t *testing.T, harness *testdb.Harness, _ *Service, _ auth.Session, created Schedule) {
			if _, err := harness.MigrationPool().Exec(ctx, `CREATE FUNCTION public.outlast_the_window() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS $body$
				BEGIN
					PERFORM pg_sleep(GREATEST(0,EXTRACT(epoch FROM max(not_after)-clock_timestamp())+0.05)) FROM public.operation_schedules;
					RETURN NULL;
				END $body$`); err != nil {
				t.Fatal(err)
			}
			if _, err := harness.MigrationPool().Exec(ctx, `CREATE TRIGGER outlast_the_window AFTER INSERT ON operation_campaign_children
				FOR EACH ROW EXECUTE FUNCTION public.outlast_the_window()`); err != nil {
				t.Fatal(err)
			}
			if _, err := harness.MigrationPool().Exec(ctx, `UPDATE operation_schedules SET not_after=clock_timestamp()+interval '6 seconds' WHERE id=$1`, created.ID); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "creator lost the right", state: "failed", reason: "creator-authority-unavailable", runs: true, checksAccess: true, change: func(ctx context.Context, t *testing.T, harness *testdb.Harness, _ *Service, owner auth.Session, _ Schedule) {
			if _, err := harness.MigrationPool().Exec(ctx, `UPDATE access_assignments SET role='auditor' WHERE user_id=$1`, owner.UserID); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
			defer cancel()
			harness := startScheduleSchema(t)
			service, owner, created, _ := dueFleetSchedule(ctx, t, harness)
			test.change(ctx, t, harness, service, owner, created)
			dispatchCtx := ctx
			if test.checksAccess {
				dispatchCtx = auth.NewDeliveryFixture(t)(ctx)
			}
			if worked, err := service.RunNextDue(dispatchCtx); err != nil || worked != test.runs {
				t.Fatalf("RunNextDue() = (%t, %v), want %t", worked, err, test.runs)
			}
			assertTerminalSchedule(ctx, t, harness, created.ID, test.state, test.reason)
			if campaigns, operations, targets := startedByFleet(ctx, t, harness); campaigns != 0 || operations != 0 || targets != 0 {
				t.Fatalf("started %d campaigns, %d operations and %d targets, want none", campaigns, operations, targets)
			}
		})
	}
}

// A campaign that cannot be written leaves the schedule due.
func TestFleetScheduleStaysDueWhenItsCampaignCannotBeWritten(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	harness := startScheduleSchema(t)
	service, _, created, _ := dueFleetSchedule(ctx, t, harness)
	if _, err := harness.MigrationPool().Exec(ctx, `ALTER TABLE operation_campaign_children ADD CONSTRAINT refuse_second CHECK (batch_number < 2)`); err != nil {
		t.Fatal(err)
	}
	dispatchCtx := auth.NewDeliveryFixture(t)(ctx)
	if worked, err := service.RunNextDue(dispatchCtx); err == nil || worked {
		t.Fatalf("RunNextDue() = (%t, %v), want a failure to retry", worked, err)
	}
	if campaigns, operations, targets := startedByFleet(ctx, t, harness); campaigns != 0 || operations != 0 || targets != 0 {
		t.Fatalf("started %d campaigns, %d operations and %d targets, want none", campaigns, operations, targets)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `ALTER TABLE operation_campaign_children DROP CONSTRAINT refuse_second`); err != nil {
		t.Fatal(err)
	}
	if worked, err := service.RunNextDue(dispatchCtx); err != nil || !worked {
		t.Fatalf("the retry = (%t, %v), want work", worked, err)
	}
	if shown, err := loadScheduleByID(ctx, harness, created.ID); err != nil || shown.State != "materialized" {
		t.Fatalf("schedule after the retry = (%#v, %v)", shown, err)
	}
}
