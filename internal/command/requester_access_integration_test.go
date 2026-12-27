package command

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestPackageDeliveryFollowsRequesterAccess(t *testing.T) {
	for _, change := range []string{"disabled", "role", "scope", "software", "scoped-software", "lease"} {
		t.Run(change, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			h := startOperationSchema(t)
			admin, _ := seedOperationOwner(ctx, t, h)
			actor, session := seedOperationUser(ctx, t, h, "admin")
			endpoint := seedOperationEndpoint(ctx, t, h, actor)
			seedOperationEffectivePolicy(ctx, t, h, endpoint.endpointID, 1)
			binding := DeviceBinding{EndpointID: endpoint.endpointID, KeyID: endpoint.keyID, SessionID: seedOperationDeviceSession(ctx, t, h, endpoint)}
			s := NewStore(h.ApplicationPool())
			exec := func(sql string, args ...any) {
				t.Helper()
				if _, err := h.AdminPool().Exec(ctx, sql, args...); err != nil {
					t.Fatal(err)
				}
			}
			group := uuid.New()
			if change == "scope" || change == "scoped-software" {
				testdb.AssignCustomRole(t, h, admin, actor, "fleet.read", "operations.read", "operations.create", "software.manage")
				exec(`WITH g AS (INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
 VALUES($1,'Delivery',1,$2,now(),now()) RETURNING id)
 INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
 SELECT id,1,'Delivery',sha256('first'),$2,now() FROM g`, group, admin)
				exec(`INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2)`, group, endpoint.endpointID)
				if change == "scope" {
					exec(`UPDATE access_assignments SET limited=true,set_by_user_id=$2,set_at=now() WHERE user_id=$1`, actor, admin)
					exec(`INSERT INTO access_assignment_groups(assignment_id,group_id) SELECT id,$2 FROM access_assignments WHERE user_id=$1`, actor, group)
				}
			}
			input := operationCreateInput(actor, session, []string{endpoint.endpointID}, change)
			if change == "software" || change == "scoped-software" {
				input.Target.Identity = "owner/tools/sl"
			}
			created, err := s.Create(ctx, input)
			if err != nil {
				t.Fatal(err)
			}
			switch change {
			case "lease":
				offer, err := s.NextOffer(ctx, binding)
				if err != nil {
					t.Fatal(err)
				}
				exec(`UPDATE operation_delivery_attempts SET offered_at=now()-interval '3 minutes',lease_expires_at=now()-interval '1 second' WHERE id=$1`, offer.DeliveryAttemptID)
				exec(`UPDATE access_assignments SET role='auditor' WHERE user_id=$1`, actor)
			case "scoped-software":
				// The Mac stays in reach, but adding a tap requires fleet authority.
				exec(`UPDATE access_assignments SET limited=true,set_by_user_id=$2,set_at=now() WHERE user_id=$1`, actor, admin)
				exec(`INSERT INTO access_assignment_groups(assignment_id,group_id) SELECT id,$2 FROM access_assignments WHERE user_id=$1`, actor, group)
			case "software":
				exec(`UPDATE access_assignments SET role='operator' WHERE user_id=$1`, actor)
			case "disabled":
				exec(`UPDATE users SET state='disabled',disabled_at=now() WHERE id=$1`, actor)
			case "role":
				exec(`UPDATE access_assignments SET role='auditor' WHERE user_id=$1`, actor)
			case "scope":
				exec(`UPDATE device_group_membership_spans SET removed_revision=2 WHERE group_id=$1`, group)
				exec(`WITH rev AS (INSERT INTO device_group_revisions(group_id,revision,previous_revision,name_snapshot,membership_digest,created_by_user_id,created_at)
 VALUES($1,2,1,'Delivery',sha256('empty'),$2,now()) RETURNING group_id)
 UPDATE device_groups SET current_revision=2 FROM rev WHERE id=rev.group_id`, group, admin)
			}
			if _, err = s.NextOffer(ctx, binding); !errors.Is(err, ErrNotFound) {
				t.Fatalf("closed request returned %v", err)
			}
			exec(`WITH person AS (UPDATE users SET state='active',disabled_at=NULL WHERE id=$1 RETURNING id),
				restored AS (UPDATE access_assignments SET role='owner',custom_role_id=NULL,limited=false,set_by_user_id=NULL,set_at=NULL
				WHERE user_id=(SELECT id FROM person) RETURNING id)
				DELETE FROM access_assignment_groups USING restored WHERE assignment_id=restored.id`, actor)
			if _, err = s.NextOffer(ctx, binding); !errors.Is(err, ErrNotFound) {
				t.Fatalf("restored access returned %v", err)
			}
			var closed bool
			if err = h.AdminPool().QueryRow(ctx, `SELECT state='target-authority-revoked' AND terminal_disposition='requester-ended'
 AND current_delivery_attempt_id IS NULL AND (SELECT count(*) FROM audit_events WHERE event_type='operation.target.terminal'
 AND data->>'operationId'=$1::uuid::text AND data->>'terminalDisposition'='authority-revoked')=1
 FROM operation_targets WHERE operation_id=$1`, created.Request.OperationID).Scan(&closed); err != nil || !closed {
				t.Fatalf("terminal record and audit = %t, %v", closed, err)
			}
		})
	}
}

func TestCommandDeliveryFollowsRequesterAccess(t *testing.T) {
	ctx := t.Context()
	f := startWedge(ctx, t)
	id := f.queue(ctx, t)
	sent := f.poll(ctx, t)
	f.exec(ctx, t, `UPDATE access_assignments SET role='auditor' WHERE user_id=$1`, f.owner)
	if again := f.poll(ctx, t); again.DeliveryAttemptID != sent.DeliveryAttemptID {
		t.Fatal("replaced a live offer")
	}
	f.lapse(ctx, t, sent)
	if _, err := f.service.NextCommandOffer(ctx, f.endpoint); !errors.Is(err, ErrNotFound) {
		t.Fatalf("new attempt returned %v", err)
	}
	f.exec(ctx, t, `UPDATE access_assignments SET role='owner' WHERE user_id=$1`, f.owner)
	if _, err := f.service.NextCommandOffer(ctx, f.endpoint); !errors.Is(err, ErrNotFound) {
		t.Fatalf("reopened command: %v", err)
	}
	value, err := f.service.ListCommands(ctx, auth.Session{UserID: f.owner, ID: f.session, Scope: auth.GeneralSession}, "", 10)
	page, ok := value.(commandListResponse)
	if err != nil || !ok || len(page.Items) != 1 || page.Items[0].ID != id || len(page.Items[0].Failures) != 1 || page.Items[0].Failures[0].Reason != "requester-ended" {
		t.Fatalf("closed command: %#v %v", page, err)
	}
}

func TestCommandDeliveryReadsRequesterInSelection(t *testing.T) {
	ctx := t.Context()
	f := startWedge(ctx, t)
	for range 500 {
		f.queue(ctx, t)
	}
	pool, counter := countingPool(ctx, t, f.harness)
	f.service = NewStore(pool)
	counter.count.Store(0)
	f.poll(ctx, t)
	// Begin, database clock, locked selection, attempt, target and commit.
	if queries := counter.count.Load(); queries > 6 {
		t.Fatalf("delivery used %d statements", queries)
	}
}

func TestPersonalScheduleRechecksCreatorAfterMaterialisation(t *testing.T) {
	ctx := t.Context()
	h := startOperationSchema(t)
	s, binding, created := prepareQueuedOperation(ctx, t, h, "scheduled")
	if _, err := h.AdminPool().Exec(ctx, `WITH scheduled AS (
 INSERT INTO operation_schedules(id,creator_user_id,command_kind,package_kind,package_identity,not_before,not_after,state,operation_id,created_at,terminal_at)
 SELECT gen_random_uuid(),creator_user_id,command_kind,package_kind,package_identity,now(),now()+interval '1 hour','materialized',id,now(),now()
 FROM operations WHERE id=$1 RETURNING creator_user_id)
 UPDATE access_assignments SET role='auditor' FROM scheduled WHERE user_id=scheduled.creator_user_id`, created.Request.OperationID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.NextOffer(ctx, binding); !errors.Is(err, ErrNotFound) {
		t.Fatalf("scheduled delivery after creator lost access: %v, want no offer", err)
	}
	var disposition string
	if err := h.AdminPool().QueryRow(ctx, `SELECT terminal_disposition FROM operation_targets WHERE operation_id=$1`, created.Request.OperationID).Scan(&disposition); err != nil || disposition != "requester-ended" {
		t.Fatalf("scheduled target disposition = %q, %v", disposition, err)
	}
}

func TestRemediationUsesAutomaticAuthority(t *testing.T) {
	ctx := t.Context()
	h := startOperationSchema(t)
	actor, session := seedOperationOwner(ctx, t, h)
	endpoint := seedOperationEndpoint(ctx, t, h, actor)
	seedOperationEffectivePolicy(ctx, t, h, endpoint.endpointID, 1)
	binding := DeviceBinding{EndpointID: endpoint.endpointID, KeyID: endpoint.keyID, SessionID: seedOperationDeviceSession(ctx, t, h, endpoint)}
	s := NewStore(h.ApplicationPool())
	input := operationCreateInput(actor, session, []string{endpoint.endpointID}, "remediation")
	input.Operation = protocol.HomebrewPolicyOperationV1Upgrade
	created, err := s.Create(ctx, input)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.AdminPool().Exec(ctx, `WITH action AS (
 INSERT INTO remediation_automatic_actions(operation_id,ring,device_id,advisory_id,finding_id,package_identity,operation_kind)
 SELECT id,'broad',$2,'example','example',package_identity,'upgrade' FROM operations WHERE id=$1)
 UPDATE access_assignments SET role='auditor' WHERE user_id=$3`, created.Request.OperationID, endpoint.endpointID, actor); err != nil {
		t.Fatal(err)
	}
	if offer, err := s.NextOffer(ctx, binding); err != nil || offer.OperationID != created.Request.OperationID {
		t.Fatalf("automatic delivery: %v", err)
	}
}

func TestCommandDeliveryUsesOnlyTheOperatorScope(t *testing.T) {
	ctx := t.Context()
	f := startWedge(ctx, t)
	setter, _ := seedOperationOwner(ctx, t, f.harness)
	f.exec(ctx, t, `UPDATE access_assignments SET role='operator', role_source='local' WHERE user_id=$1`, f.owner)
	group := testdb.DeviceAccessGroup(t, f.harness, setter, f.owner, f.endpoint)
	f.exec(ctx, t, `INSERT INTO access_assignments(user_id,role,role_source,limited) VALUES ($1,'auditor','local',false)`, f.owner)
	id := f.queue(ctx, t)
	first := f.poll(ctx, t)
	if first.OperationID != id {
		t.Fatalf("lab command = %s, want %s", first.OperationID, id)
	}
	f.lapse(ctx, t, first)
	f.exec(ctx, t, `DELETE FROM access_assignment_groups WHERE group_id=$1`, group)
	if _, err := f.service.NextCommandOffer(ctx, f.endpoint); !errors.Is(err, ErrNotFound) {
		t.Fatalf("fleet reader granted command retry: %v", err)
	}
	f.exec(ctx, t, `INSERT INTO access_assignment_groups(assignment_id,group_id) SELECT id,$2 FROM access_assignments WHERE user_id=$1 AND role='operator'`, f.owner, group)
	if _, err := f.service.NextCommandOffer(ctx, f.endpoint); !errors.Is(err, ErrNotFound) {
		t.Fatalf("closed command reopened: %v", err)
	}
}

func TestCommandDeliveryChecksDeviceScope(t *testing.T) {
	ctx := t.Context()
	f := startWedge(ctx, t)
	f.queue(ctx, t)
	f.exec(ctx, t, `UPDATE access_assignments SET role='operator' WHERE user_id=$1`, f.owner)
	f.exec(ctx, t, `WITH person AS (INSERT INTO users DEFAULT VALUES RETURNING id),
		setter AS (INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person RETURNING user_id)
		UPDATE access_assignments SET limited=true,set_by_user_id=(SELECT user_id FROM setter),set_at=now() WHERE user_id=$1`, f.owner)
	if _, err := f.service.NextCommandOffer(ctx, f.endpoint); !errors.Is(err, ErrNotFound) {
		t.Fatalf("outside device scope: %v", err)
	}
}

func TestReadOnlyDeliveryCredential(t *testing.T) {
	ctx := t.Context()
	f := startWedge(ctx, t)
	seedOperationEffectivePolicy(ctx, t, f.harness, f.endpoint, 1)
	token, use := uuid.New(), uuid.New()
	f.exec(ctx, t, `INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at)
 VALUES($1,'read commands',sha256('fixture'),$2,now(),now()+interval '1 hour')`, token, f.owner)
	f.exec(ctx, t, `INSERT INTO api_token_scopes(token_id,scope) VALUES($1,'agent:operations')`, token)
	f.exec(ctx, t, `INSERT INTO api_token_audit_events(id,operation,actor_kind,actor_user_id,actor_token_id,subject_token_id,scopes,request_operation,occurred_at)
 VALUES($1,'use','api-token',$2,$3,$3,ARRAY['agent:operations'],'POST /api/v1/commands',now())`, use, f.owner, token)
	actor := auth.Session{UserID: f.owner, AgentGrant: &auth.AgentGrant{TokenID: token, UseID: use, Capability: authz.CommandsRun}}
	id, err := f.service.CreateCommand(auth.WithAdmittedAgent(ctx, actor), actor, CommandList, nil, []string{f.endpoint})
	if err != nil {
		t.Fatal(err)
	}
	first := f.poll(ctx, t)
	f.lapse(ctx, t, first)
	f.exec(ctx, t, `UPDATE api_tokens SET created_at=now()-interval '2 hours',expires_at=now()-interval '1 hour' WHERE id=$1`, token)
	if _, err := f.service.NextCommandOffer(ctx, f.endpoint); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired credential: %v", err)
	}
	var closed bool
	if err := f.harness.AdminPool().QueryRow(ctx, `SELECT i.agent_use_id=$1 AND t.closed_reason='requester-ended' FROM command_targets t JOIN command_invocations i ON t.invocation_id=i.id WHERE i.id=$2`, use, id.ID).Scan(&closed); err != nil || !closed {
		t.Fatalf("read credential closure: %v %v", closed, err)
	}
}
