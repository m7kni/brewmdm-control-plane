package mdmcommandsuite

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

func cancellationRouter(t *testing.T, pool *pgxpool.Pool) http.Handler {
	t.Helper()
	router, err := httpapi.NewRouter(httpapi.RouterConfig{
		ReleaseVersion: "test", Ready: mdmProfileOpenAPIReadiness{},
		MDMCommandCancel: &httpapi.MDMCommandCancelRoutesConfig{Sessions: auth.NewStore(pool), Service: command.NewCancellation(pool, audit.NewPostgresAppender()), ExpectedOrigin: ownerEnrollmentTestOrigin},
	})
	if err != nil {
		t.Fatal(err)
	}
	return router
}

func cancellationRequest(ctx context.Context, token, csrf []byte, enrolment uuid.UUID, commandID string) *http.Request {
	r := remoteOperationRequest(token, csrf, `{}`, "")
	r.Header.Del("Idempotency-Key")
	r.URL.Path = "/api/v1/mdm/enrolments/" + enrolment.String() + "/commands/"
	if commandID == "" {
		r.URL.Path += "cancel-pending"
	} else {
		r.URL.Path += commandID + "/cancel"
	}
	return r.WithContext(ctx)
}

func cancellationEnqueue(ctx context.Context, t *testing.T, queue *command.PostgresQueue, enrolment uuid.UUID, requestType string, expiresAt time.Time) string {
	t.Helper()
	id := uuid.NewString()
	body, err := plist.Marshal(map[string]any{"CommandUUID": id, "Command": map[string]any{"RequestType": requestType}})
	if err != nil {
		t.Fatal(err)
	}
	if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), command.QueueCommand{EnrolmentID: enrolment, UUID: id, RequestType: requestType, Raw: body, ExpiresAt: expiresAt}); err != nil {
		t.Fatal(err)
	}
	return id
}

func cancellationPoll(ctx context.Context, t *testing.T, queue *command.PostgresQueue, enrolment uuid.UUID, commandID string) {
	t.Helper()
	reply, err := queue.ReportAndNext(ctx, enrolment, command.Result{Status: "Idle"})
	if err != nil || reply.Command == nil || reply.Command.UUID != commandID {
		t.Fatalf("poll should offer %s: command present %t, err %v", commandID, reply.Command != nil, err)
	}
}

func cancellationState(ctx context.Context, t *testing.T, h *testdb.Harness, commandID, want string, attempts int, sealed bool, audited bool) {
	t.Helper()
	var state string
	var gotAttempts, audits int
	var hasSeal bool
	err := h.ApplicationPool().QueryRow(ctx, `SELECT q.state,q.attempts,
  EXISTS(SELECT 1 FROM mdm_sealed_command_bodies s WHERE s.queue_id=q.id),
  (SELECT count(*) FROM audit_events a JOIN outbox_events o ON o.payload->>'auditEventId'=a.id::text
   JOIN sessions s ON s.user_id=a.actor_user_id
   WHERE a.event_type='mdm.command.cancelled' AND a.subject_id=q.enrolment_id
     AND a.data=jsonb_build_object('schemaVersion',1,'queueId',q.id) AND o.topic='audit.event-recorded')
FROM mdm_commands c JOIN mdm_enrolment_queue q ON q.command_id=c.id WHERE c.command_uuid=$1`, commandID).Scan(&state, &gotAttempts, &hasSeal, &audits)
	wantAudits := 0
	if audited {
		wantAudits = 1
	}
	if err != nil || state != want || gotAttempts != attempts || hasSeal != sealed || audits != wantAudits {
		t.Fatalf("command state/attempts/sealed/audits = %s/%d/%t/%d (%v); want %s/%d/%t/%d", state, gotAttempts, hasSeal, audits, err, want, attempts, sealed, wantAudits)
	}
}

func TestMDMCommandCancellationNarrowPendingSet(t *testing.T) {
	t.Parallel()
	_, token, csrf, h := productionMDMProfileRemovalRouter(t, "admin")
	ctx, stop := context.WithTimeout(t.Context(), time.Minute)
	defer stop()
	pool := h.ApplicationPool()
	router := cancellationRouter(t, pool)
	queue := command.NewPostgresQueue(pool)
	enrolment := uuid.MustParse(settingsTestEnrolment)
	expires := time.Now().Add(time.Hour)
	send := func(target uuid.UUID, commandID string, withCSRF bool, status, wantCount int) {
		t.Helper()
		r := cancellationRequest(ctx, token, csrf, target, commandID)
		if !withCSRF {
			r.Header.Del("X-CSRF-Token")
		}
		out := httptest.NewRecorder()
		router.ServeHTTP(out, r)
		if out.Code != status {
			t.Fatalf("cancellation status = %d, want %d: %s", out.Code, status, out.Body.String())
		}
		if status == http.StatusOK {
			var result map[string]int
			if err := json.Unmarshal(out.Body.Bytes(), &result); err != nil || len(result) != 1 || result["cancelledCount"] != wantCount || out.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("cancellation response = %s (%v), want count %d", out.Body.String(), err, wantCount)
			}
		}
	}
	deferred := cancellationEnqueue(ctx, t, queue, enrolment, "RestartDevice", expires)
	send(enrolment, deferred, false, http.StatusUnauthorized, 0)
	cancellationPoll(ctx, t, queue, enrolment, deferred)
	send(enrolment, deferred, true, http.StatusConflict, 0)
	if reply, err := queue.ReportAndNext(ctx, enrolment, command.Result{CommandUUID: deferred, Status: "NotNow"}); err != nil || !reply.EndSession {
		t.Fatalf("NotNow did not defer the offered command: %v", err)
	}
	send(enrolment, deferred, true, http.StatusOK, 1)
	send(enrolment, deferred, true, http.StatusConflict, 0)
	if reply, err := queue.ReportAndNext(ctx, enrolment, command.Result{CommandUUID: deferred, Status: "Acknowledged"}); err != nil || !reply.EndSession || reply.Command != nil {
		t.Fatalf("late report for a cancelled command did not end the session: %v", err)
	}
	var result string
	if err := pool.QueryRow(ctx, `SELECT r.status FROM mdm_command_results r JOIN mdm_commands c ON c.id=r.command_id WHERE c.command_uuid=$1`, deferred).Scan(&result); err != nil || result != "NotNow" {
		t.Fatalf("late report replaced the deferred result: %s, %v", result, err)
	}
	cancellationState(ctx, t, h, deferred, "cancelled", 1, false, true)

	inFlight := cancellationEnqueue(ctx, t, queue, enrolment, "RestartDevice", expires)
	cancellationPoll(ctx, t, queue, enrolment, inFlight)
	expired := cancellationEnqueue(ctx, t, queue, enrolment, "RestartDevice", time.Now().Add(-time.Minute))
	other := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_devices(device_channel_id) VALUES('cancellation-other')`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally)
VALUES($1,'cancellation-other','cancellation-other','device','com.apple.mgmt.test','magic','aa',true,1)`, other); err != nil {
		t.Fatal(err)
	}
	otherCommand := cancellationEnqueue(ctx, t, queue, other, "RestartDevice", expires)
	send(enrolment, otherCommand, true, http.StatusConflict, 0)
	var secrets []string
	for _, requestType := range []string{"DeviceLock", "EraseDevice"} {
		id := cancellationEnqueue(ctx, t, queue, enrolment, requestType, expires)
		if _, err := pool.Exec(ctx, `INSERT INTO mdm_sealed_command_bodies(queue_id,command_id,dek_generation,aad_version,nonce,ciphertext,tag)
SELECT q.id,c.id,1,1,$2,$3,$4 FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE c.command_uuid=$1`, id, make([]byte, 12), []byte("synthetic-ciphertext"), make([]byte, 16)); err != nil {
			t.Fatal(err)
		}
		cancellationState(ctx, t, h, id, "queued", 0, true, false)
		secrets = append(secrets, id)
	}
	send(enrolment, "", true, http.StatusOK, 2)
	send(enrolment, "", true, http.StatusOK, 0)
	for _, id := range secrets {
		cancellationState(ctx, t, h, id, "cancelled", 0, false, true)
	}
	cancellationState(ctx, t, h, otherCommand, "queued", 0, false, false)
	cancellationState(ctx, t, h, expired, "queued", 0, false, false)
	cancellationState(ctx, t, h, inFlight, "in_flight", 1, false, false)
	reply, err := queue.ReportAndNext(ctx, enrolment, command.Result{CommandUUID: inFlight, Status: "Acknowledged"})
	if err != nil || reply.Command != nil || len(reply.Body) != 0 {
		t.Fatalf("delivery offered cancelled or expired work: command present %t, err %v", reply.Command != nil, err)
	}
}

func TestMDMCommandCancellationRefusesOperator(t *testing.T) {
	t.Parallel()
	_, token, csrf, h := productionMDMProfileRemovalRouter(t, "operator")
	ctx, stop := context.WithTimeout(t.Context(), 30*time.Second)
	defer stop()
	pool := h.ApplicationPool()
	id := uuid.MustParse(settingsTestEnrolment)
	pending := cancellationEnqueue(ctx, t, command.NewPostgresQueue(pool), id, "RestartDevice", time.Now().Add(time.Hour))
	out := httptest.NewRecorder()
	cancellationRouter(t, pool).ServeHTTP(out, cancellationRequest(ctx, token, csrf, id, pending))
	if out.Code != http.StatusForbidden {
		t.Fatalf("operator cancellation = %d, want 403: %s", out.Code, out.Body.String())
	}
	cancellationState(ctx, t, h, pending, "queued", 0, false, false)
}

func TestMDMCommandCancellationClaimRace(t *testing.T) {
	t.Parallel()
	for _, winner := range []string{"in_flight", "cancelled"} {
		t.Run(winner, func(t *testing.T) {
			_, token, csrf, h := productionMDMProfileRemovalRouter(t, "admin")
			ctx, stop := context.WithTimeout(t.Context(), 30*time.Second)
			defer stop()
			pool := h.ApplicationPool()
			enrolment := uuid.MustParse(settingsTestEnrolment)
			queue := command.NewPostgresQueue(pool)
			id := cancellationEnqueue(ctx, t, queue, enrolment, "RestartDevice", time.Now().Add(time.Hour))
			cancellationPoll(ctx, t, queue, enrolment, id)
			if _, err := queue.ReportAndNext(ctx, enrolment, command.Result{CommandUUID: id, Status: "NotNow"}); err != nil {
				t.Fatal(err)
			}
			_, err := h.MigrationPool().Exec(ctx, `CREATE FUNCTION hold_cancellation_test() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN PERFORM pg_advisory_xact_lock(hashtextextended('cancellation-test:' || NEW.state,0)); RETURN NEW; END $$;
CREATE TRIGGER hold_cancellation_test BEFORE UPDATE OF state ON mdm_enrolment_queue
FOR EACH ROW WHEN (NEW.state IN ('in_flight','cancelled')) EXECUTE FUNCTION hold_cancellation_test()`)
			if err != nil {
				t.Fatal(err)
			}
			newPool := func(name string) *pgxpool.Pool {
				config := pool.Config()
				config.ConnConfig.RuntimeParams["application_name"] = name
				p, err := pgxpool.NewWithConfig(ctx, config)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(p.Close)
				return p
			}
			claimPool, cancelPool := newPool("cancellation-test-claim"), newPool("cancellation-test-cancel")
			claimQueue, router := command.NewPostgresQueue(claimPool), cancellationRouter(t, cancelPool)
			gate, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = gate.Rollback(ctx) }()
			var gatePID int
			if err := gate.QueryRow(ctx, `SELECT pg_backend_pid() FROM pg_advisory_xact_lock(hashtextextended($1,0))`, "cancellation-test:"+winner).Scan(&gatePID); err != nil {
				t.Fatal(err)
			}
			type pollResult struct {
				reply command.Reply
				err   error
			}
			polled, cancelled := make(chan pollResult, 1), make(chan int, 1)
			claim := func() {
				go func() {
					reply, err := claimQueue.ReportAndNext(ctx, enrolment, command.Result{Status: "Idle"})
					polled <- pollResult{reply, err}
				}()
			}
			cancel := func() {
				go func() {
					out := httptest.NewRecorder()
					router.ServeHTTP(out, cancellationRequest(ctx, token, csrf, enrolment, id))
					cancelled <- out.Code
				}()
			}
			if winner == "in_flight" {
				claim()
				pid := settingsWaitForPID(ctx, t, h, "cancellation-test-claim", gatePID)
				cancel()
				settingsWaitForPID(ctx, t, h, "cancellation-test-cancel", pid)
			} else {
				cancel()
				pid := settingsWaitForPID(ctx, t, h, "cancellation-test-cancel", gatePID)
				claim()
				settingsWaitForPID(ctx, t, h, "cancellation-test-claim", pid)
			}
			if err := gate.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			poll, status := <-polled, <-cancelled
			if poll.err != nil {
				t.Fatal(poll.err)
			}
			if winner == "in_flight" {
				if status != http.StatusConflict || poll.reply.Command == nil || poll.reply.Command.UUID != id {
					t.Fatalf("claim won but cancellation returned %d; command present %t", status, poll.reply.Command != nil)
				}
				cancellationState(ctx, t, h, id, "in_flight", 2, false, false)
			} else {
				if status != http.StatusOK || poll.reply.Command != nil || len(poll.reply.Body) != 0 {
					t.Fatalf("cancellation won but returned %d; command present %t", status, poll.reply.Command != nil)
				}
				cancellationState(ctx, t, h, id, "cancelled", 1, false, true)
			}
		})
	}
}

func TestMDMCommandCancellationWakesWorkBehindDeferredCommand(t *testing.T) {
	t.Parallel()
	_, token, csrf, h := productionMDMProfileRemovalRouter(t, "admin")
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	pool := h.ApplicationPool()
	queue := command.NewPostgresQueue(pool)
	enrolment := uuid.MustParse(settingsTestEnrolment)
	expires := time.Now().Add(time.Hour)
	first := cancellationEnqueue(ctx, t, queue, enrolment, "RestartDevice", expires)
	cancellationPoll(ctx, t, queue, enrolment, first)
	next := cancellationEnqueue(ctx, t, queue, enrolment, "ProfileList", expires)
	if reply, err := queue.ReportAndNext(ctx, enrolment, command.Result{CommandUUID: first, Status: "NotNow"}); err != nil || !reply.EndSession {
		t.Fatalf("deferring first command: %v", err)
	}
	checkWake := func(want bool) {
		t.Helper()
		var pending bool
		err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT FROM mdm_push_dispatch WHERE enrolment_id=$1)`, enrolment).Scan(&pending)
		if err != nil || pending != want {
			t.Fatalf("pending push = %t, want %t, err = %v", pending, want, err)
		}
	}
	checkWake(false)
	out := httptest.NewRecorder()
	cancellationRouter(t, pool).ServeHTTP(out, cancellationRequest(ctx, token, csrf, enrolment, first))
	if out.Code != http.StatusOK {
		t.Fatalf("cancel = %d, want 200", out.Code)
	}
	cancellationState(ctx, t, h, first, "cancelled", 1, false, true)
	checkWake(true)
	cancellationPoll(ctx, t, queue, enrolment, next)
}

// Issue #84 AC8: a group-limited custom role holding device.commands.cancel and
// fleet.read cancels pending commands for covered enrolments and is refused
// after the enrolment moves out of the group.
func TestMDMCommandCancellationCustomRoleGroupScope(t *testing.T) {
	t.Parallel()
	_, _, _, h := productionMDMProfileRemovalRouter(t, "admin")
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	pool := h.ApplicationPool()
	router := cancellationRouter(t, pool)
	queue := command.NewPostgresQueue(pool)
	svc := command.NewCancellation(pool, audit.NewPostgresAppender())
	enrolment := uuid.MustParse(settingsTestEnrolment)
	expires := time.Now().Add(time.Hour)

	var ownerID uuid.UUID
	if err := h.MigrationPool().QueryRow(ctx, `SELECT id FROM users LIMIT 1`).Scan(&ownerID); err != nil {
		t.Fatal(err)
	}
	groupID := uuid.New()
	roleID, userID, sid := uuid.New(), uuid.New(), uuid.New()
	tok, csrf := make([]byte, 32), make([]byte, 32)
	_, _ = rand.Read(tok)
	_, _ = rand.Read(csrf)
	tokDigest, csrfDigest := auth.SessionCredentialDigests(tok, csrf)
	if err := pgx.BeginFunc(ctx, h.MigrationPool(), func(tx pgx.Tx) error {
		for _, stmt := range []struct {
			sql  string
			args []any
		}{
			{`INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Cancel group',1,$2,clock_timestamp(),clock_timestamp())`, []any{groupID, ownerID}},
			{`INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,'Cancel group',$2,$3,clock_timestamp())`, []any{groupID, make([]byte, 32), ownerID}},
			{`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, []any{groupID, enrolment}},
			{`INSERT INTO custom_roles(id,name,revision,created_by_user_id,created_at,updated_by_user_id,updated_at) VALUES($1,'Scoped canceller',1,$2,clock_timestamp(),$2,clock_timestamp())`, []any{roleID, ownerID}},
			{`INSERT INTO custom_role_capabilities(role_id,capability) VALUES($1,'fleet.read'),($1,'device.commands.cancel')`, []any{roleID}},
			{`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,custom_role_id,limited) SELECT id,$2,$3,false FROM person`, []any{userID, string(authz.Custom), roleID}},
			{`UPDATE access_assignments SET limited=true,set_by_user_id=$2,set_at=clock_timestamp() WHERE user_id=$1`, []any{userID, ownerID}},
			{`INSERT INTO access_assignment_groups(assignment_id,group_id) SELECT id,$2 FROM access_assignments WHERE user_id=$1`, []any{userID, groupID}},
			{`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`, []any{sid, userID, tokDigest[:], csrfDigest[:]}},
		} {
			if _, err := tx.Exec(ctx, stmt.sql, stmt.args...); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(ctx, t, h.MigrationPool(), sid)
	session := auth.Session{ID: sid.String(), UserID: userID.String(), Scope: authz.GeneralSession}

	// Positive in covered group.
	first := cancellationEnqueue(ctx, t, queue, enrolment, "RestartDevice", expires)
	out := httptest.NewRecorder()
	router.ServeHTTP(out, cancellationRequest(ctx, tok, csrf, enrolment, first))
	if out.Code != http.StatusOK {
		t.Fatalf("covered custom cancel = %d %s, want 200", out.Code, out.Body.String())
	}
	cancellationState(ctx, t, h, first, "cancelled", 0, false, true)

	// Move the enrolment out of the group: both HTTP and direct service refuse.
	if err := pgx.BeginFunc(ctx, h.MigrationPool(), func(tx pgx.Tx) error {
		for _, stmt := range []struct {
			sql  string
			args []any
		}{
			{`INSERT INTO device_group_revisions(group_id,revision,previous_revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,2,1,'Cancel group',$2,$3,clock_timestamp())`, []any{groupID, make([]byte, 32), ownerID}},
			{`UPDATE device_groups SET current_revision=2,updated_at=clock_timestamp() WHERE id=$1`, []any{groupID}},
			{`SELECT end_device_group_memberships($1,2,NULL,NULL)`, []any{groupID}},
		} {
			if _, err := tx.Exec(ctx, stmt.sql, stmt.args...); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	second := cancellationEnqueue(ctx, t, queue, enrolment, "RestartDevice", expires)
	out = httptest.NewRecorder()
	router.ServeHTTP(out, cancellationRequest(ctx, tok, csrf, enrolment, second))
	if out.Code != http.StatusNotFound && out.Code != http.StatusForbidden {
		t.Fatalf("out-of-scope custom HTTP cancel = %d %s, want 404 or 403", out.Code, out.Body.String())
	}
	if _, err := svc.Cancel(ctx, session, enrolment, uuid.MustParse(second)); !errors.Is(err, command.ErrCancelForbidden) {
		t.Fatalf("out-of-scope direct Cancel = %v, want forbidden", err)
	}
	if _, err := svc.CancelAll(ctx, session, enrolment); !errors.Is(err, command.ErrCancelForbidden) {
		t.Fatalf("out-of-scope direct CancelAll = %v, want forbidden", err)
	}
}
