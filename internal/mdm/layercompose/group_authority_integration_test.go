package layercompose

import (
	"context"
	"crypto/sha256"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

func TestLayerGroupDelayedAuthorityLocksCurrentMembership(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	e := layerEnrolment(t, h)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, e); err != nil {
		t.Fatal(err)
	}
	admin := layerSession(t, h, "admin")
	writer := layerSession(t, h, "admin")
	group := layerGroup(t, h, admin)
	agent := uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,'agent','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, agent, admin.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2)`, group, agent); err != nil {
		t.Fatal(err)
	}
	channel := ""
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, e).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	proof := sha256.Sum256([]byte("group delayed correlation"))
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,$2,$3,'verified','verified','{}',$4,clock_timestamp())`, uuid.New(), channel, agent, proof[:]); err != nil {
		t.Fatal(err)
	}
	v, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	a := NewAuthoring(h.ApplicationPool(), v, nil)
	if _, err := a.SetGroupPriority(ctx, writer, group, 10, "group-delayed-priority"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Create(ctx, writer, AssignmentInput{SelectorKind: "group", GroupID: group, DisplayName: "privacy", ProfileRaw: q4Profile()}, "group-delayed-profile"); err != nil {
		t.Fatal(err)
	}
	delivery := profiles.NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender())
	worker := NewWorker(h.ApplicationPool(), delivery, nil)
	if err := worker.Expand(ctx); err != nil {
		t.Fatal(err)
	}
	if err := worker.EvaluateEnrolment(ctx, e); err != nil {
		t.Fatal(err)
	}
	var assignment uuid.UUID
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT profile_assignment_id FROM mdm_layer_units WHERE enrolment_id=$1`, e).Scan(&assignment); err != nil {
		t.Fatal(err)
	}
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	valid, err := delivery.LayerDelayedAuthorityTx(ctx, tx, layerTestScope(ctx, t, tx, e), e, assignment)
	if err != nil {
		t.Fatal(err)
	}
	if !valid {
		t.Fatal("current group membership refused")
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	// The next membership revision no longer includes this Mac; until the
	// composer accepts the new generation the delayed command cannot proceed.
	tx, err = h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at,previous_revision) VALUES($1,2,'empty',$2,$3,clock_timestamp(),1)`, group, proof[:], admin.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SELECT end_device_group_memberships($1,2,NULL,NULL)`, group); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE device_groups SET current_revision=2 WHERE id=$1`, group); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	tx, err = h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	valid, err = delivery.LayerDelayedAuthorityTx(ctx, tx, layerTestScope(ctx, t, tx, e), e, assignment)
	if err != nil {
		t.Fatal(err)
	}
	if valid {
		t.Fatal("removed group member authorised delayed profile command")
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	// Exercise the native release boundary, not merely its authority helper.
	queue := mdmcommand.NewPostgresQueue(h.ApplicationPool(), delivery.ObserveCommandResult).WithProfilePollGuard(delivery.GuardQueuedCommands)
	reply, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Idle"})
	if err != nil || reply.Command != nil {
		t.Fatalf("stale group install released on native poll: command=%+v err=%v", reply.Command, err)
	}
	var parked int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_profile_command_ownership own ON own.queue_id=q.id WHERE own.assignment_id=$1 AND q.state='parked'`, assignment).Scan(&parked); err != nil || parked != 1 {
		t.Fatalf("stale install parked=%d err=%v", parked, err)
	}
}

func TestLayerMDMGroupQueuedDeliveryUsesCurrentMembership(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx, pool := t.Context(), h.ApplicationPool()
	admin, writer := layerSession(t, h, "admin"), layerSession(t, h, "admin")
	live, removed, mixed := layerEnrolment(t, h), layerEnrolment(t, h), layerEnrolment(t, h)
	members := []uuid.UUID{live, removed, mixed}
	for _, enrolment := range members {
		if _, err := pool.Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, enrolment); err != nil {
			t.Fatal(err)
		}
	}
	validator, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	authoring := NewAuthoring(pool, validator, nil)
	delivery := profiles.NewPostgresStore(pool, audit.NewPostgresAppender())
	worker := NewWorker(pool, delivery, nil)
	t.Cleanup(func() { _ = worker.Close() })
	tick := func() {
		t.Helper()
		if err := worker.Tick(ctx); err != nil {
			t.Fatal(err)
		}
	}

	// Give one enrolment an unrelated carried endpoint claim. An absent key
	// creates that claim without producing another device command.
	endpointGroup := layerNamedGroup(t, h, admin, "Endpoint-only group")
	endpoint := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,'Synthetic endpoint','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, endpoint, admin.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2)`, endpointGroup, endpoint); err != nil {
		t.Fatal(err)
	}
	proof := sha256.Sum256([]byte("synthetic endpoint correlation"))
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)
SELECT $2,device_channel_id,$3,'verified','verified','{}',$4,clock_timestamp() FROM mdm_enrolments WHERE id=$1`, mixed, uuid.New(), endpoint, proof[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := authoring.SetGroupPriority(ctx, writer, endpointGroup, 10, "carried-group-priority"); err != nil {
		t.Fatal(err)
	}
	if _, err := authoring.Create(ctx, writer, AssignmentInput{SelectorKind: "group", GroupID: endpointGroup, DisplayName: "Unrelated absent claim", AbsentKeys: []string{"opaque/profile/com.example.unrelated"}}, "carried-group-absence"); err != nil {
		t.Fatal(err)
	}
	tick()
	if _, err := pool.Exec(ctx, `UPDATE mdm_agent_device_correlations SET status='uncorrelated',confidence='none',agent_device_id=NULL WHERE agent_device_id=$1`, endpoint); err != nil {
		t.Fatal(err)
	}

	group := layerGroup(t, h, admin)
	publish := func(revision int64, enrolments []uuid.UUID) {
		t.Helper()
		if err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			digest := groups.MembershipDigest(nil, enrolments)
			if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at,previous_revision) VALUES($1,$2,'Layer group',$3,$4,clock_timestamp(),NULLIF($2::bigint-1,0))`, group, revision, digest[:], admin.UserID); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `SELECT end_device_group_memberships($1,$2,NULL,NULL)`, group, revision); err != nil {
				return err
			}
			for _, enrolment := range enrolments {
				if _, err := tx.Exec(ctx, `INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,$2,$3)`, group, revision, enrolment); err != nil {
					return err
				}
			}
			_, err := tx.Exec(ctx, `UPDATE device_groups SET current_revision=$2 WHERE id=$1`, group, revision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	publish(2, members)
	if _, err := authoring.SetGroupPriority(ctx, writer, group, 20, "mdm-queue-priority"); err != nil {
		t.Fatal(err)
	}
	if _, err := authoring.Create(ctx, writer, AssignmentInput{SelectorKind: "group", GroupID: group, DisplayName: "Synthetic group profile", ProfileRaw: q4Profile()}, "mdm-queue-profile"); err != nil {
		t.Fatal(err)
	}
	tick()

	type queuedInstall struct {
		id      uuid.UUID
		command string
	}
	installs := make(map[uuid.UUID]queuedInstall, len(members))
	for _, enrolment := range members {
		var install queuedInstall
		var targeting string
		err := pool.QueryRow(ctx, `SELECT q.id,c.command_uuid,head.targeting
FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
JOIN mdm_profile_command_ownership own ON own.queue_id=q.id
JOIN mdm_layer_device_state head ON head.enrolment_id=q.enrolment_id
WHERE q.enrolment_id=$1 AND q.state='queued' AND c.request_type='InstallProfile'`, enrolment).Scan(&install.id, &install.command, &targeting)
		wantTargeting := "live"
		if enrolment == mixed {
			wantTargeting = "carried-forward"
		}
		if err != nil || targeting != wantTargeting {
			t.Fatalf("expected a queued MDM group install with targeting %s, got %s: %v", wantTargeting, targeting, err)
		}
		installs[enrolment] = install
	}

	queue := mdmcommand.NewPostgresQueue(pool, delivery.ObserveCommandResult).WithProfilePollGuard(delivery.GuardQueuedCommands)
	next, err := queue.ReportAndNext(ctx, live, mdmcommand.Result{Status: "Idle"})
	if err != nil || next.Command == nil || next.Command.RequestType != "InstallProfile" || next.Command.UUID != installs[live].command {
		t.Errorf("current MDM group install was not released: %v", err)
	}

	// Both removed enrolments still have that generation queued. Poll before
	// recomposition so the release boundary itself must refuse it.
	publish(3, []uuid.UUID{live})
	for _, tc := range []struct {
		name      string
		enrolment uuid.UUID
	}{{"live", removed}, {"unrelated-carried-claim", mixed}} {
		t.Run(tc.name, func(t *testing.T) {
			next, err := queue.ReportAndNext(ctx, tc.enrolment, mdmcommand.Result{Status: "Idle"})
			if err != nil || next.Command != nil {
				t.Fatalf("stale MDM group install was not refused: %v", err)
			}
			var state string
			if err := pool.QueryRow(ctx, `SELECT state FROM mdm_enrolment_queue WHERE id=$1`, installs[tc.enrolment].id).Scan(&state); err != nil || state != "parked" {
				t.Fatalf("stale install state=%s, want parked: %v", state, err)
			}
		})
	}
}
