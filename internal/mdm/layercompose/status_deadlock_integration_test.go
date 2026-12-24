package layercompose

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	mdm "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

// The production composer now waits at the common channel prefix, so it
// cannot reproduce the retired enrollment/FK cycle. Preserve real PostgreSQL
// victim/retry proof with a deliberately out-of-order session-lock adversary.
// The trigger only waits; it never raises a synthetic 40P01 or calls an observer.
func TestStatusPathDeadlockVictimRetries(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	e := layerEnrolment(t, h)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, e); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET os_version='15.0' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, e); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET supervised=true,ddm_client_capabilities=$2 WHERE id=$1`, e, []byte(`{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.legacy"]}}}`)); err != nil {
		t.Fatal(err)
	}
	capabilitySeed := layerCapabilityReport(ctx, t, h, e)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'test')`, e); err != nil {
		t.Fatal(err)
	}
	validator, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	author := NewAuthoring(h.ApplicationPool(), validator, nil)
	session := layerSession(t, h, "admin")
	if _, err := author.Create(ctx, session, AssignmentInput{SelectorKind: "device", EnrolmentID: e, DisplayName: "first", ProfileRaw: layerOpaqueProfile(t)}, "deadlock-first-claim-key"); err != nil {
		t.Fatal(err)
	}
	delivery := profiles.NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender(), profiles.RoutingConfig{DeclarativeEnabled: true, ProfileHostReady: true, ProfileOrigin: "https://mdm-assets.brewmdm.uk"})
	worker := NewWorker(h.ApplicationPool(), delivery, nil)
	if err := worker.Expand(ctx); err != nil {
		t.Fatal(err)
	}
	if err := worker.EvaluateEnrolment(ctx, e); err != nil {
		t.Fatal(err)
	}
	var assignment uuid.UUID
	var configID, configToken, activationID, activationToken string
	err = h.ApplicationPool().QueryRow(ctx, `SELECT a.id,c.identifier,cr.server_token,act.identifier,ar.server_token FROM mdm_profile_assignments a JOIN mdm_declarations c ON c.id=a.profile_declaration_id JOIN mdm_declaration_revisions cr ON cr.id=c.current_revision_id JOIN mdm_declarations act ON act.identifier=c.identifier||'.activation' JOIN mdm_declaration_revisions ar ON ar.id=act.current_revision_id WHERE a.enrolment_id=$1`, e).Scan(&assignment, &configID, &configToken, &activationID, &activationToken)
	if err != nil {
		t.Fatal(err)
	}
	// A second real claimant makes the composer traverse the declaration save.
	second := bytes.ReplaceAll(layerOpaqueProfile(t), []byte("com.example.legacy"), []byte("com.example.deadlock.second"))
	second = bytes.ReplaceAll(second, []byte("com.example.login"), []byte("com.example.deadlock.login.second"))
	if _, err := author.Create(ctx, session, AssignmentInput{SelectorKind: "device", EnrolmentID: e, DisplayName: "second", ProfileRaw: second}, "deadlock-second-claim-key"); err != nil {
		t.Fatal(err)
	}
	if err := worker.Expand(ctx); err != nil {
		t.Fatal(err)
	}
	barrier, err := h.ApplicationPool().Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer barrier.Release()
	var barrierPID int
	if err := barrier.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&barrierPID); err != nil {
		t.Fatal(err)
	}
	const key int64 = 62015340
	const composerKey int64 = 62015341
	if _, err = barrier.Exec(ctx, `SELECT pg_advisory_lock($1),pg_advisory_lock($2)`, key, composerKey); err != nil {
		t.Fatal(err)
	}
	held := true
	defer func() {
		if held {
			releaseCtx, done := context.WithTimeout(context.Background(), 3*time.Second)
			defer done()
			_, _ = barrier.Exec(releaseCtx, `SELECT pg_advisory_unlock($1),pg_advisory_unlock($2)`, key, composerKey)
		}
	}()
	if _, err = h.MigrationPool().Exec(ctx, `CREATE SEQUENCE test_status_fk_attempt;
 CREATE FUNCTION test_status_fk_barrier() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS $$
 BEGIN
  IF nextval('test_status_fk_attempt')=1 THEN PERFORM pg_advisory_xact_lock(62015340); END IF;
  RETURN NEW;
 END $$;
 CREATE TRIGGER test_status_fk_pause BEFORE INSERT ON mdm_declaration_status_reports FOR EACH ROW EXECUTE FUNCTION test_status_fk_barrier();
 CREATE FUNCTION test_composer_after_c3_barrier() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS $$
 BEGIN PERFORM pg_advisory_xact_lock(62015341); RETURN NEW; END $$;
 CREATE TRIGGER test_composer_pause BEFORE INSERT ON mdm_layer_evaluations FOR EACH ROW EXECUTE FUNCTION test_composer_after_c3_barrier()`); err != nil {
		t.Fatal(err)
	}
	report, _ := json.Marshal(map[string]any{"StatusItems": map[string]any{"management.declarations": map[string]any{"activations": []any{map[string]any{"identifier": activationID, "server-token": activationToken, "active": true, "valid": "valid"}}, "configurations": []any{map[string]any{"identifier": configID, "server-token": configToken, "active": true, "valid": "valid"}}}}, "Errors": []any{}})
	var channel string
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, e).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	// PostgreSQL counts SQLSTATE 40P01 victims in pg_stat_database. Pair
	// its increment with the exact backend cycle and two trigger attempts:
	// a 40001 retry or a stray waiter cannot satisfy this proof.
	var deadlocksBefore int64
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT deadlocks FROM pg_stat_database WHERE datname=current_database()`).Scan(&deadlocksBefore); err != nil {
		t.Fatal(err)
	}
	engine := declarative.NewPostgresEngine(h.ApplicationPool(), false).WithProfileStatusObserver(delivery.ObserveDeclarationStatus)
	statusDone := make(chan error, 1)
	composerDone := make(chan error, 1)
	go func() {
		_, serveErr := engine.Serve(ctx, declarative.Request{EnrolmentID: e, Channel: mdm.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: "device"}, Endpoint: "status", Data: report, SignerCertificateDER: layerStatusSignerDER})
		statusDone <- serveErr
	}()
	waitForPeer := func(label string, peer int, statement, lockType string) int {
		t.Helper()
		until := time.Now().Add(1500 * time.Millisecond)
		checkOutcomes := func() {
			t.Helper()
			select {
			case composerErr := <-composerDone:
				t.Fatalf("%s: composer exited before expected edge: %v", label, composerErr)
			default:
			}
			select {
			case statusErr := <-statusDone:
				t.Fatalf("%s: status exited before expected edge: %v", label, statusErr)
			default:
			}
		}
		for time.Now().Before(until) {
			checkOutcomes()
			var pid int
			queryErr := h.ApplicationPool().QueryRow(ctx, `SELECT a.pid FROM pg_stat_activity a
JOIN pg_locks l ON l.pid=a.pid AND NOT l.granted
WHERE $1 = ANY(pg_blocking_pids(a.pid)) AND a.query LIKE '%'||$2||'%'
AND l.locktype=$3 AND a.pid<>pg_backend_pid() LIMIT 1`, peer, statement, lockType).Scan(&pid)
			if queryErr == nil {
				t.Logf("%s: backend %d blocked by %d (%s)", label, pid, peer, lockType)
				return pid
			}
			if !errors.Is(queryErr, pgx.ErrNoRows) {
				t.Fatal(queryErr)
			}
			// Each database round trip yields to the workers; no scheduling sleep
			// consumes either transaction's real lock-timeout budget.
		}
		checkOutcomes()
		t.Logf("%s: composer and status result channels have no completed outcome", label)
		rows, diagErr := h.ApplicationPool().Query(ctx, `SELECT a.pid, a.query, l.locktype, pg_blocking_pids(a.pid) FROM pg_stat_activity a JOIN pg_locks l ON l.pid=a.pid AND NOT l.granted`)
		if diagErr == nil {
			for rows.Next() {
				var pid int
				var query, kind string
				var blockers []int32
				if scanErr := rows.Scan(&pid, &query, &kind, &blockers); scanErr == nil {
					t.Logf("blocked pid=%d type=%s blockers=%v query=%q", pid, kind, blockers, query)
				}
			}
			rows.Close()
		}
		t.Fatalf("%s: expected exact PostgreSQL blocking edge absent", label)
		return 0
	}
	statusPID := waitForPeer("status pre-FK barrier", barrierPID, "mdm_declaration_status_reports", "advisory")
	composerCtx, cancelComposer := context.WithCancel(ctx)
	defer cancelComposer()
	go func() { composerDone <- worker.EvaluateEnrolment(composerCtx, e) }()
	// The actual composer cannot take enrollment/head/manifest suffix locks
	// while status owns the channel. Observe its real prefix wait.
	waitForPeer("composer common prefix", statusPID, "pg_advisory_xact_lock", "advisory")
	cancelComposer()
	if err := <-composerDone; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled prefix=%v", err)
	}
	adversaryDone := make(chan error, 1)
	go func() {
		_, err := barrier.Exec(ctx, `SELECT pg_advisory_lock(hashtextextended($1,0))`, "brewmdm.mdm-device-channel/v1:"+channel)
		adversaryDone <- err
	}()
	if got := waitForPeer("deliberately out-of-order adversary", statusPID, "pg_advisory_lock", "advisory"); got != barrierPID {
		t.Fatalf("adversary backend=%d want=%d", got, barrierPID)
	}
	if err := <-adversaryDone; err != nil {
		t.Fatal(err)
	}
	if _, err := barrier.Exec(ctx, `SELECT pg_advisory_unlock($1),pg_advisory_unlock($2),pg_advisory_unlock(hashtextextended($3,0))`, key, composerKey, "brewmdm.mdm-device-channel/v1:"+channel); err != nil {
		t.Fatal(err)
	}
	held = false
	if err = <-statusDone; err != nil {
		t.Fatalf("status did not recover: %v", err)
	}
	if err = worker.EvaluateEnrolment(ctx, e); err != nil {
		t.Fatalf("fresh composer did not commit after cancelled prefix: %v", err)
	}
	var attempts, reports, facts, applied, replayed, effects, queues int
	err = h.MigrationPool().QueryRow(ctx, `SELECT (SELECT last_value FROM test_status_fk_attempt),(SELECT count(*) FROM mdm_declaration_status_reports WHERE enrolment_id=$1 AND id<>$3),(SELECT count(*) FROM mdm_declaration_status_facts WHERE enrolment_id=$1 AND report_id<>$3),ingest.applied_tally,ingest.replay_tally,(SELECT count(*) FROM mdm_profile_route_actions WHERE assignment_id=$2 AND action='declarative_observation'),(SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_profile_command_ownership o ON o.queue_id=q.id JOIN mdm_profile_route_actions a ON a.id=o.action_id WHERE a.assignment_id=$2 AND a.action='declarative_observation') FROM mdm_declaration_status_ingest ingest WHERE ingest.enrolment_id=$1`, e, assignment, capabilitySeed).Scan(&attempts, &reports, &facts, &applied, &replayed, &effects, &queues)
	if err != nil {
		t.Fatal(err)
	}
	// Assert the separately seeded capability identity still has current owned
	// provenance, then preserve exactly one tested management report and fact.
	assertLayerCapabilityReport(ctx, t, h, e, capabilitySeed)
	if attempts != 2 || reports != 1 || facts != 1 || applied != 1 || replayed != 0 || effects != 1 || queues != 1 {
		t.Fatalf("attempts=%d reports=%d facts=%d applied=%d replay=%d observerActions=%d observerQueues=%d", attempts, reports, facts, applied, replayed, effects, queues)
	}
	var deadlocksAfter int64
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT deadlocks FROM pg_stat_database WHERE datname=current_database()`).Scan(&deadlocksAfter); err != nil {
		t.Fatal(err)
	}
	if deadlocksAfter != deadlocksBefore+1 {
		t.Fatalf("PostgreSQL 40P01 deadlocks=%d before=%d; want exactly one victim", deadlocksAfter, deadlocksBefore)
	}
	t.Logf("real out-of-order adversary 40P01 deadlocks=%d attempts=%d committed report=%d facts=%d observer action=%d queue=%d", deadlocksAfter-deadlocksBefore, attempts, reports, facts, effects, queues)
}
