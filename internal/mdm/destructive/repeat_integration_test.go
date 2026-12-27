package destructive_test

import (
	"context"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/destructive"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/remoteops"
)

func TestIdleRepeatChecksPersonalCommand(t *testing.T) {
	x := newHarness(t)
	q := mdmcommand.NewPostgresQueue(x.app).WithSecretMaterialiser(x.materialiser(t))
	for _, kind := range []string{destructive.CommandDeviceLock, destructive.CommandEraseDevice, destructive.CommandClearPasscode} {
		t.Run(kind, func(t *testing.T) {
			actor := x.session(t, "admin")
			id, _ := x.enrol(t, iPhone)
			receipt, err := x.service.Enqueue(t.Context(), actor, id, request(kind, id), key())
			if err != nil {
				t.Fatal(err)
			}
			first := x.deliver(t, q, id)
			if first.Command == nil || first.Command.UUID != receipt.CommandUUID.String() {
				t.Fatal("first send")
			}
			successor := uuid.NewString()
			if err := q.Enqueue(t.Context(), commandorigin.Automatic("fixture"), mdmcommand.QueueCommand{EnrolmentID: id, UUID: successor, RequestType: "SecurityInfo", Raw: []byte("<plist/>"), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
				t.Fatal(err)
			}
			x.exec(t, `UPDATE users SET state='disabled',disabled_at=now() WHERE id=$1`, actor.UserID)
			if got := x.deliver(t, q, id); got.Command == nil || got.Command.UUID != successor {
				t.Fatal("Idle must close the personal command and send its successor")
			}
			x.exec(t, `UPDATE users SET state='active',disabled_at=NULL WHERE id=$1`, actor.UserID)
			for _, status := range []string{"NotNow", "Acknowledged", "Acknowledged", "Error"} {
				if _, err := q.ReportAndNext(t.Context(), id, mdmcommand.Result{CommandUUID: first.Command.UUID, Status: status, Raw: ackPlist(t, first.Command.UUID)}); err != nil {
					t.Fatal(err)
				}
			}
			var closed bool
			if err := x.app.QueryRow(t.Context(), `SELECT q.state='cancelled' AND q.closed_reason='requester-ended'
 AND (SELECT count(*) FROM mdm_command_result_history WHERE queue_id=q.id)=3
 AND EXISTS(SELECT FROM mdm_command_results WHERE queue_id=q.id AND status='Acknowledged')
 FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE c.command_uuid=$1`, first.Command.UUID).Scan(&closed); err != nil || !closed {
				t.Fatalf("late reply changed closure or lost history: %v %v", closed, err)
			}
			if got := x.deliver(t, q, id); got.Command == nil || got.Command.UUID != successor {
				t.Fatal("late reply displaced successor")
			}
		})
	}
}

func TestMDMDeliveryChecksDeviceScope(t *testing.T) {
	x := newHarness(t)
	actor := x.session(t, "operator")
	admin := x.session(t, "owner")
	id, _ := x.enrol(t, mac)
	if _, err := remoteops.NewService(x.app, audit.NewPostgresAppender()).Enqueue(t.Context(), actor, id, remoteops.Request{Command: "RestartDevice"}, key()); err != nil {
		t.Fatal(err)
	}
	x.exec(t, `UPDATE access_assignments SET limited=true,set_by_user_id=$2,set_at=now() WHERE user_id=$1`, actor.UserID, admin.UserID)
	if got := x.deliver(t, mdmcommand.NewPostgresQueue(x.app), id); got.Command != nil {
		t.Fatal("sent outside device scope")
	}
}

type pollCounter struct{ count atomic.Int64 }

func (c *pollCounter) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	c.count.Add(1)
	return ctx
}
func (*pollCounter) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}
func TestIdlePollStatements(t *testing.T) {
	x := newHarness(t)
	actor := x.session(t, "admin")
	id, _ := x.enrol(t, mac)
	counter := &pollCounter{}
	config := x.app.Config()
	config.ConnConfig.Tracer = counter
	pool, err := pgxpool.NewWithConfig(t.Context(), config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	queue := mdmcommand.NewPostgresQueue(pool)
	for _, personal := range []bool{false, true} {
		if personal {
			if _, err := remoteops.NewService(x.app, audit.NewPostgresAppender()).Enqueue(t.Context(), actor, id, remoteops.Request{Command: "RestartDevice"}, key()); err != nil {
				t.Fatal(err)
			}
		}
		x.deliver(t, queue, id)
		var samples []time.Duration
		var maximum int64
		for range 200 {
			counter.count.Store(0)
			start := time.Now()
			reply := x.deliver(t, queue, id)
			samples = append(samples, time.Since(start))
			if (reply.Command != nil) != personal {
				t.Fatal("unexpected queue head")
			}
			maximum = max(maximum, counter.count.Load())
		}
		if maximum > 13 {
			t.Fatalf("Idle used %d statements", maximum)
		}
		slices.Sort(samples)
		t.Logf("personal=%t statements=%d p50=%s p95=%s", personal, maximum, samples[99], samples[189])
	}
}

func TestIdleRepeatChecksDeliveryCredentialScope(t *testing.T) {
	x := newHarness(t)
	actor := x.session(t, "owner")
	token, use := uuid.New(), uuid.New()
	x.exec(t, `INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at)
 VALUES($1,'device secret changes',sha256('fixture'),$2,now(),now()+interval '1 hour')`, token, actor.UserID)
	x.exec(t, `INSERT INTO api_token_scopes(token_id,scope) VALUES($1,'agent:operations'),($1,'agent:device-secrets')`, token)
	x.exec(t, `INSERT INTO api_token_audit_events(id,operation,actor_kind,actor_user_id,actor_token_id,subject_token_id,scopes,request_operation,occurred_at)
 VALUES($1,'use','api-token',$2,$3,$3,ARRAY['agent:operations'],'POST /api/v1/mdm/settings',now())`, use, actor.UserID, token)
	id, _ := x.enrol(t, mac)
	q := mdmcommand.NewPostgresQueue(x.app)
	wire := uuid.NewString()
	if err := q.Enqueue(t.Context(), commandorigin.Automatic("fixture"), mdmcommand.QueueCommand{EnrolmentID: id, UUID: wire, RequestType: "Settings", Raw: []byte("<plist/>"), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	x.exec(t, `UPDATE mdm_commands SET requested_by_user_id=$1,request_authority='secret-owner',agent_use_id=$2 WHERE command_uuid=$3`, actor.UserID, use, wire)
	if first := x.deliver(t, q, id); first.Command == nil || first.Command.UUID != wire {
		t.Fatal("active grant was not delivered")
	}
	x.exec(t, `DELETE FROM api_token_scopes WHERE token_id=$1 AND scope='agent:device-secrets'`, token)
	if again := x.deliver(t, q, id); again.Command != nil {
		t.Fatal("repeat after losing the additional scope")
	}
	x.exec(t, `INSERT INTO api_token_scopes(token_id,scope) VALUES($1,'agent:device-secrets')`, token)
	if again := x.deliver(t, q, id); again.Command != nil {
		t.Fatal("restoring a grant reopened its command")
	}

	// An older writer may have recorded only the admitted use.
	legacy := uuid.NewString()
	if err := q.Enqueue(t.Context(), commandorigin.Automatic("fixture"), mdmcommand.QueueCommand{EnrolmentID: id, UUID: legacy, RequestType: "SecurityInfo", Raw: []byte("<plist/>"), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	x.exec(t, `UPDATE mdm_commands SET agent_use_id=$1 WHERE command_uuid=$2`, use, legacy)
	if first := x.deliver(t, q, id); first.Command == nil || first.Command.UUID != legacy {
		t.Fatal("active earlier grant was not delivered")
	}
	x.exec(t, `DELETE FROM api_token_scopes WHERE token_id=$1 AND scope='agent:operations'`, token)
	if again := x.deliver(t, q, id); again.Command != nil {
		t.Fatal("earlier grant repeated without its scope")
	}
}

func TestLateAnswerRequiresSentRequesterClosure(t *testing.T) {
	x := newHarness(t)
	q := mdmcommand.NewPostgresQueue(x.app)
	for _, sent := range []bool{true, false} {
		id, _ := x.enrol(t, mac)
		wire := uuid.NewString()
		if err := q.Enqueue(t.Context(), commandorigin.Automatic("fixture"), mdmcommand.QueueCommand{EnrolmentID: id, UUID: wire, RequestType: "SecurityInfo", Raw: []byte("<plist/>"), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		if sent && x.deliver(t, q, id).Command == nil {
			t.Fatal("first")
		}
		x.exec(t, `UPDATE mdm_enrolment_queue SET state='cancelled',closed_reason=CASE WHEN $2 THEN NULL ELSE 'requester-ended' END WHERE enrolment_id=$1`, id, sent)
		if _, err := q.ReportAndNext(t.Context(), id, mdmcommand.Result{Status: "Acknowledged", CommandUUID: wire, Raw: ackPlist(t, wire)}); err != nil {
			t.Fatal(err)
		}
		var n int
		if err := x.app.QueryRow(t.Context(), `SELECT count(*) FROM mdm_command_result_history r JOIN mdm_enrolment_queue q ON q.id=r.queue_id WHERE q.enrolment_id=$1`, id).Scan(&n); err != nil || n != 0 {
			t.Fatalf("sent=%t unexpected history count=%d err=%v", sent, n, err)
		}
	}
}

// ClearPasscode consumes a copy of the channel's TokenUpdate escrow.
func TestClosedPasscodeCommandPreservesUnlockEscrow(t *testing.T) {
	for _, expiry := range []bool{false, true} {
		x := newHarness(t)
		q := mdmcommand.NewPostgresQueue(x.app).WithSecretMaterialiser(x.materialiser(t))
		owner, other := x.session(t, "owner"), x.session(t, "owner")
		id, device := x.enrol(t, iPhone)
		ctx := t.Context()
		r, err := x.service.Enqueue(ctx, owner, id, request(destructive.CommandClearPasscode, id), key())
		if err != nil {
			t.Fatal(err)
		}
		if x.deliver(t, q, id).Command == nil {
			t.Fatal("no first offer")
		}
		x.exec(t, `UPDATE users SET state='disabled',disabled_at=now() WHERE id=$1`, owner.UserID)
		if x.deliver(t, q, id).Command != nil {
			t.Fatal("repeat")
		}
		if _, err = q.ParkExpired(ctx); err != nil {
			t.Fatal(err)
		}
		next, err := x.service.Enqueue(ctx, other, id, request(destructive.CommandClearPasscode, id), key())
		if err != nil {
			t.Fatal(err)
		}
		wire := r.CommandUUID.String()
		if expiry {
			x.exec(t, `UPDATE mdm_commands SET expires_at=now()-interval '1 minute' WHERE command_uuid=$1`, wire)
			if _, err = q.ParkExpired(ctx); err != nil {
				t.Fatal(err)
			}
		} else if _, err = q.ReportAndNext(ctx, id, mdmcommand.Result{Status: "Acknowledged", CommandUUID: wire, Raw: ackPlist(t, wire)}); err != nil {
			t.Fatal(err)
		}
		if reply := x.deliver(t, q, id); reply.Command == nil || reply.Command.UUID != next.CommandUUID.String() {
			t.Fatal("cannot use token for second request")
		}
		var held bool
		if err = x.app.QueryRow(ctx, `SELECT EXISTS(SELECT FROM mdm_device_escrow WHERE device_channel_id=$1 AND token_kind='unlock')`, device).Scan(&held); err != nil || !held {
			t.Fatalf("escrow: %t %v", held, err)
		}
	}
}
