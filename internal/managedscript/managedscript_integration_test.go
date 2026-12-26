package managedscript

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type scriptFixture struct {
	harness    *testdb.Harness
	service    *Service
	ingress    *Ingress
	owner      auth.Session
	instanceID uuid.UUID
}

func startScriptFixture(t *testing.T) scriptFixture {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatalf("load schema: %v", err)
	}
	harness := testdb.StartWithSchema(t, source)
	ctx := t.Context()
	owner := seedScriptUserSession(ctx, t, harness, "owner")
	var instanceID uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instanceID); err != nil {
		t.Fatalf("read instance id: %v", err)
	}
	return scriptFixture{
		harness:    harness,
		service:    NewService(harness.ApplicationPool()),
		ingress:    NewIngress(harness.ApplicationPool()),
		owner:      owner,
		instanceID: instanceID,
	}
}

func seedScriptUserSession(ctx context.Context, t *testing.T, h *testdb.Harness, role string) auth.Session {
	t.Helper()
	userID, sessionID := uuid.New(), uuid.New()
	pool := h.ApplicationPool()
	if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',clock_timestamp()) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, userID, role); err != nil {
		t.Fatalf("seed %s: %v", role, err)
	}
	token := sha256.Sum256([]byte("ms-token-" + sessionID.String()))
	csrf := sha256.Sum256([]byte("ms-csrf-" + sessionID.String()))
	if _, err := pool.Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,created_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '3 hours')`,
		sessionID, userID, token[:], csrf[:]); err != nil {
		t.Fatalf("seed session: %v", err)
	}
	testdb.SignIn(ctx, t, pool, sessionID)
	return auth.Session{ID: sessionID.String(), UserID: userID.String(), Scope: authz.GeneralSession}
}

func seedScriptDevice(ctx context.Context, t *testing.T, h *testdb.Harness, owner auth.Session, name, platform string) (uuid.UUID, endpoint.SessionTokenDigest) {
	t.Helper()
	deviceID, keyID, challengeID, sessionID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	tokenDigest := sha256.Sum256([]byte("device-session-" + deviceID.String()))
	pool := h.ApplicationPool()
	prefix := "/opt/homebrew"
	if platform == "linux" {
		prefix = "/home/linuxbrew/.linuxbrew"
	}
	if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,authority_version,created_at,platform,homebrew_prefix)
		VALUES($1,$2,'test','active',$3,1,clock_timestamp(),$4,$5)`, deviceID, name, owner.UserID, platform, prefix); err != nil {
		t.Fatalf("seed device: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at) VALUES($1,$2,1,$3,'active',clock_timestamp())`,
		keyID, deviceID, bytes.Repeat([]byte{0x04}, 65)); err != nil {
		t.Fatalf("seed device key: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO device_authentication_challenges(id,device_id,key_id,challenge_digest,body_digest,reader_capabilities,purpose,status,issued_at,expires_at,consumed_at)
		VALUES($1,$2,$3,$4,$4,ARRAY[]::text[],'device-session','consumed',clock_timestamp(),clock_timestamp()+interval '5 minutes',clock_timestamp())`,
		challengeID, deviceID, keyID, bytes.Repeat([]byte{0x02}, 32)); err != nil {
		t.Fatalf("seed challenge: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO device_sessions(id,device_id,key_id,authentication_challenge_id,reader_capabilities,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at)
		VALUES($1,$2,$3,$4,ARRAY[]::text[],$5,'active',clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '3 hours')`,
		sessionID, deviceID, keyID, challengeID, tokenDigest[:]); err != nil {
		t.Fatalf("seed device session: %v", err)
	}
	return deviceID, endpoint.SessionTokenDigest(tokenDigest[:])
}

func seedScriptGroup(ctx context.Context, t *testing.T, h *testdb.Harness, owner auth.Session, name string, members ...uuid.UUID) uuid.UUID {
	t.Helper()
	groupID := uuid.New()
	digest := sha256.Sum256([]byte(fmt.Sprintf("%s-1", groupID)))
	if err := pgx.BeginFunc(ctx, h.MigrationPool(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,$2,0,$3,clock_timestamp(),clock_timestamp())`,
			groupID, name, owner.UserID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,$2,$3,$4,clock_timestamp())`,
			groupID, name, digest[:], owner.UserID); err != nil {
			return err
		}
		for _, member := range members {
			if _, err := tx.Exec(ctx, `INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2)`, groupID, member); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `UPDATE device_groups SET current_revision=1 WHERE id=$1`, groupID)
		return err
	}); err != nil {
		t.Fatalf("seed group %s: %v", name, err)
	}
	return groupID
}

func TestManagedScriptRevisionsAreImmutableAndAuditedWithoutLeakingBodies(t *testing.T) {
	t.Parallel()
	f := startScriptFixture(t)
	ctx := t.Context()

	// An Operator and an Auditor hold no scripts.manage.
	operator := seedScriptUserSession(ctx, t, f.harness, "operator")
	auditor := seedScriptUserSession(ctx, t, f.harness, "auditor")
	draft := Draft{
		Interpreter:          "zsh",
		ExecutionContext:     ContextRoot,
		Body:                 "echo $PARAM_TARGET_DIR",
		Parameters:           []Parameter{{Name: "PARAM_TARGET_DIR", Value: "/opt/homebrew"}},
		TimeoutMilliseconds:  15000,
		OutputBytesPerStream: 4096,
	}
	for role, session := range map[string]auth.Session{"operator": operator, "auditor": auditor} {
		if _, err := f.service.Create(ctx, session, CreateInput{Name: "Inspect prefix", Description: "Checks prefix", Draft: draft}); !errors.Is(err, ErrForbidden) {
			t.Fatalf("%s Create err = %v, want ErrForbidden", role, err)
		}
	}

	created, err := f.service.Create(ctx, f.owner, CreateInput{Name: "Inspect prefix", Description: "Checks prefix", Draft: draft})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if created.LatestRevision != 1 || len(created.Revisions) != 1 || created.Revisions[0].ExecutionContext != ContextRoot {
		t.Fatalf("created = %+v", created)
	}

	for _, retired := range []string{ContextCoordinatorRoot, ContextDaemonNonRoot} {
		old := draft
		old.ExecutionContext = retired
		if _, err := f.service.Revise(ctx, f.owner, created.ID, old); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s revision err = %v, want ErrInvalid", retired, err)
		}
	}

	// Secret-like parameter names are refused.
	badDraft := draft
	badDraft.Parameters = []Parameter{{Name: "PARAM_API_SECRET", Value: "nope"}}
	if _, err := f.service.Revise(ctx, f.owner, created.ID, badDraft); !errors.Is(err, ErrInvalid) {
		t.Fatalf("secret parameter Revise err = %v, want ErrInvalid", err)
	}

	// Adding revision 2 keeps revision 1 intact and immutable.
	rev2Draft := draft
	rev2Draft.Interpreter = "bash"
	rev2Draft.Body = "echo updated"
	revised, err := f.service.Revise(ctx, f.owner, created.ID, rev2Draft)
	if err != nil {
		t.Fatalf("Revise: %v", err)
	}
	if revised.LatestRevision != 2 || len(revised.Revisions) != 2 || revised.Revisions[0].Revision != 2 || revised.Revisions[1].Revision != 1 || revised.Revisions[1].Body != draft.Body {
		t.Fatalf("revised = %+v", revised)
	}

	// Database trigger refuses direct mutation or deletion of revisions.
	if _, err := f.harness.MigrationPool().Exec(ctx, `UPDATE managed_script_revisions SET body='tampered' WHERE script_id=$1 AND revision=1`, created.ID); err == nil {
		t.Fatal("UPDATE on managed_script_revisions must be refused")
	}
	if _, err := f.harness.MigrationPool().Exec(ctx, `DELETE FROM managed_script_revisions WHERE script_id=$1 AND revision=1`, created.ID); err == nil {
		t.Fatal("DELETE on managed_script_revisions must be refused")
	}

	// Both revisions were audited without recording body or parameter values.
	var auditCount int
	var leaked int
	if err := f.harness.ApplicationPool().QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE data::text LIKE '%/opt/homebrew%' OR data::text LIKE '%echo%')
		FROM audit_events WHERE event_type='managed-script.revision-created' AND subject_id=$1`, created.ID).Scan(&auditCount, &leaked); err != nil {
		t.Fatal(err)
	}
	if auditCount != 2 || leaked != 0 {
		t.Fatalf("auditCount=%d leaked=%d, want 2 and 0", auditCount, leaked)
	}
}

func TestManagedScriptRunsPageAcrossTiedResults(t *testing.T) {
	t.Parallel()
	f := startScriptFixture(t)
	ctx := t.Context()
	one, _ := seedScriptDevice(ctx, t, f.harness, f.owner, "Fixture one", "macos")
	two, _ := seedScriptDevice(ctx, t, f.harness, f.owner, "Fixture two", "macos")
	devices := []string{one.String(), two.String()}
	slices.Sort(devices)
	created, err := f.service.Create(ctx, f.owner, CreateInput{Name: "Fixture script", Draft: Draft{
		Interpreter: "zsh", ExecutionContext: ContextRoot, Body: "true",
		TimeoutMilliseconds: 10000, OutputBytesPerStream: 4096,
	}})
	if err != nil {
		t.Fatal(err)
	}

	// Seed only recorded rows and their required foreign keys; nothing is scheduled or executed.
	pool := f.harness.ApplicationPool()
	digest := bytes.Repeat([]byte{1}, 32)
	delivery := uuid.New()
	for _, device := range devices {
		if _, err := pool.Exec(ctx, `INSERT INTO managed_script_issuance_sets(device_id,effective_revision,entries_digest) VALUES($1,7,$2)`, device, digest); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO managed_script_issuances(device_id,effective_revision,delivery_id,wire_script_revision,script_id,script_revision,trigger)
			VALUES($1,7,$2,1,$3,1,'assignment')`, device, delivery, created.ID); err != nil {
			t.Fatal(err)
		}
	}
	at := time.Date(2026, 12, 13, 10, 0, 0, 123456000, time.UTC)
	older := at.Add(-time.Microsecond)
	if _, err := pool.Exec(ctx, `INSERT INTO managed_script_runs(run_id,device_id,effective_revision,delivery_id,script_id,script_revision,trigger,started_at,duration_milliseconds,
		outcome,exit_code,stdout_text,stdout_truncated,stderr_text,stderr_truncated,request_digest,received_at)
		SELECT ('00000000-0000-4000-8000-' || lpad(n::text, 12, '0'))::uuid, device, 7, $1, $2, 1, 'assignment', $3, 0,
		'exited', CASE WHEN n=103 THEN 0 ELSE 1 END, '[REDACTED]', false, '', false, $4, CASE WHEN n=102 THEN $5::timestamptz ELSE $3 END
		FROM (SELECT n, $6::uuid AS device FROM generate_series(1,103) AS g(n) UNION ALL SELECT 100, $7::uuid) AS fixture`,
		delivery, created.ID, at, digest, older, devices[0], devices[1]); err != nil {
		t.Fatal(err)
	}

	type runKey struct{ id, device string }
	key := func(n int, device string) runKey {
		return runKey{fmt.Sprintf("00000000-0000-4000-8000-%012d", n), device}
	}
	keys := func(runs []RunView) []runKey {
		result := make([]runKey, 0, len(runs))
		for _, run := range runs {
			result = append(result, runKey{run.RunID, run.DeviceID})
		}
		return result
	}
	firstKeys := make([]runKey, 0, 100)
	for n := 1; n <= 100; n++ {
		firstKeys = append(firstKeys, key(n, devices[0]))
	}
	for _, tc := range []struct {
		name   string
		filter RunFilter
		next   []runKey
	}{
		{"script", RunFilter{ScriptID: created.ID, FailedOnly: true}, []runKey{key(100, devices[1]), key(101, devices[0]), key(102, devices[0])}},
		{"device", RunFilter{DeviceID: devices[0], FailedOnly: true}, []runKey{key(101, devices[0]), key(102, devices[0])}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			filter := tc.filter
			first, err := f.service.Runs(ctx, f.owner, filter)
			if err != nil || !slices.Equal(keys(first), firstKeys) {
				t.Fatalf("first page = %v, %v, want the first 100 runs in order", keys(first), err)
			}
			boundary := first[len(first)-1]
			filter.Before = &boundary.ReceivedAt
			legacy, err := f.service.Runs(ctx, f.owner, filter)
			if err != nil || !slices.Equal(keys(legacy), []runKey{key(102, devices[0])}) {
				t.Fatalf("time-only before = %v, %v, want only the older timestamp", keys(legacy), err)
			}
			filter.BeforeRunID, filter.BeforeDeviceID = boundary.RunID, boundary.DeviceID
			next, err := f.service.Runs(ctx, f.owner, filter)
			if err != nil || !slices.Equal(keys(next), tc.next) {
				t.Fatalf("next page = %v, %v, want %v", keys(next), err, tc.next)
			}
			last := next[len(next)-1]
			filter.Before, filter.BeforeRunID, filter.BeforeDeviceID = &last.ReceivedAt, last.RunID, last.DeviceID
			end, err := f.service.Runs(ctx, f.owner, filter)
			if err != nil || len(end) != 0 {
				t.Fatalf("past last run = %v, %v, want no rows", keys(end), err)
			}
		})
	}
}

// issueLegacy records what an older policy carried. No policy carries a script
// any more, but the results of runs that one started are still accepted.
func (f scriptFixture) issueLegacy(t *testing.T, device uuid.UUID, head int64, delivery, script string, wire, revision int64, trigger string) {
	t.Helper()
	var request *string
	if delivery != script {
		request = &delivery
	}
	pool := f.harness.ApplicationPool()
	if _, err := pool.Exec(t.Context(), `INSERT INTO managed_script_issuance_sets(device_id,effective_revision,entries_digest) VALUES($1,$2,sha256('fixture')) ON CONFLICT DO NOTHING`, device, head); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(t.Context(), `INSERT INTO managed_script_issuances(device_id,effective_revision,delivery_id,wire_script_revision,script_id,script_revision,trigger,request_id)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, device, head, delivery, wire, script, revision, trigger, request); err != nil {
		t.Fatal(err)
	}
}

// openRequests returns the origin of each run that is still queued for a script.
func (f scriptFixture) openRequests(t *testing.T, script string) []string {
	t.Helper()
	rows, err := f.harness.ApplicationPool().Query(t.Context(), `SELECT origin FROM managed_script_run_requests WHERE script_id=$1 AND completed_at IS NULL ORDER BY origin,device_id`, script)
	if err != nil {
		t.Fatal(err)
	}
	origins, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return origins
}

// A revision written for a retired context is history: nobody can assign it or
// run it, and a new revision says who it runs as.
func TestRetiredContextRunsNowhere(t *testing.T) {
	t.Parallel()
	f := startScriptFixture(t)
	ctx := t.Context()
	device, _ := seedScriptDevice(ctx, t, f.harness, f.owner, "Fixture Mac", "macos")
	group := seedScriptGroup(ctx, t, f.harness, f.owner, "Fixture group", device)
	draft := Draft{Interpreter: "zsh", ExecutionContext: ContextRoot, Body: "# current", TimeoutMilliseconds: 10000, OutputBytesPerStream: 1024}
	for _, retired := range []string{ContextCoordinatorRoot, ContextDaemonNonRoot} {
		script, err := f.service.Create(ctx, f.owner, CreateInput{Name: "Written for " + retired, Draft: draft})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.harness.MigrationPool().Exec(ctx, `WITH added AS (
				INSERT INTO managed_script_revisions(script_id,revision,interpreter,execution_context,body,parameters,timeout_milliseconds,output_bytes_per_stream,created_by_user_id,created_at)
				SELECT script_id,2,interpreter,$2,body,parameters,timeout_milliseconds,output_bytes_per_stream,created_by_user_id,created_at
				FROM managed_script_revisions WHERE script_id=$1 AND revision=1 RETURNING script_id)
			UPDATE managed_scripts SET latest_revision=2 WHERE id=(SELECT script_id FROM added)`, script.ID, retired); err != nil {
			t.Fatal(err)
		}
		if read, err := f.service.Get(ctx, f.owner, script.ID); err != nil || read.ExecutionContext != retired {
			t.Fatalf("%s revision is not readable: %v", retired, err)
		}
		for _, approved := range []int64{0, 1, 2} {
			if _, err := f.service.RunNow(ctx, f.owner, script.ID, []string{device.String()}, approved); !errors.Is(err, ErrInvalid) {
				t.Errorf("%s Run now of revision %d: %v, want ErrInvalid", retired, approved, err)
			}
			if _, err := f.service.SetAssignments(ctx, f.owner, script.ID, []AssignmentInput{{ApprovedRevision: approved, GroupID: group.String(), Frequency: FrequencyOnce}}); !errors.Is(err, ErrInvalid) {
				t.Errorf("%s assignment of revision %d: %v, want ErrInvalid", retired, approved, err)
			}
		}
		if _, err := f.service.Revise(ctx, f.owner, script.ID, draft); err != nil {
			t.Fatal(err)
		}
		if _, err := f.service.SetAssignments(ctx, f.owner, script.ID, []AssignmentInput{{ApprovedRevision: 3, GroupID: group.String(), Frequency: FrequencyOnce}}); err != nil {
			t.Errorf("%s script with a new revision: %v", retired, err)
		}
	}
}

// A revision saved under an older parameter name rule would be left out of every
// Mac's work and wait until it expired, so nobody can run or approve it.
func TestUndeliverableRevisionIsRefused(t *testing.T) {
	t.Parallel()
	f := startScriptFixture(t)
	ctx := t.Context()
	device, _ := seedScriptDevice(ctx, t, f.harness, f.owner, "Fixture Mac", "macos")
	group := seedScriptGroup(ctx, t, f.harness, f.owner, "Fixture group", device)
	script, err := f.service.Create(ctx, f.owner, CreateInput{Name: "Older names", Draft: Draft{Interpreter: "zsh", ExecutionContext: ContextRoot, Body: ":", TimeoutMilliseconds: 10000, OutputBytesPerStream: 1024}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.harness.MigrationPool().Exec(ctx, `WITH added AS (
			INSERT INTO managed_script_revisions(script_id,revision,interpreter,execution_context,body,parameters,timeout_milliseconds,output_bytes_per_stream,created_by_user_id,created_at)
			SELECT script_id,2,interpreter,execution_context,body,'[{"name":"ERRNO","value":"x"}]'::jsonb,timeout_milliseconds,output_bytes_per_stream,created_by_user_id,created_at
			FROM managed_script_revisions WHERE script_id=$1 AND revision=1 RETURNING script_id)
		UPDATE managed_scripts SET latest_revision=2 WHERE id=(SELECT script_id FROM added)`, script.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.RunNow(ctx, f.owner, script.ID, []string{device.String()}, 2); !errors.Is(err, ErrInvalid) {
		t.Errorf("Run now = %v, want ErrInvalid", err)
	}
	if _, err := f.service.SetAssignments(ctx, f.owner, script.ID, []AssignmentInput{{ApprovedRevision: 2, GroupID: group.String(), Frequency: FrequencyOnce}}); !errors.Is(err, ErrInvalid) {
		t.Errorf("assignment = %v, want ErrInvalid", err)
	}
	if open := f.openRequests(t, script.ID); len(open) != 0 {
		t.Errorf("%d requests are queued for it", len(open))
	}
}

func TestManagedScriptRequestsKeepSourceRevision(t *testing.T) {
	t.Parallel()
	f := startScriptFixture(t)
	ctx := t.Context()
	device, token := seedScriptDevice(ctx, t, f.harness, f.owner, "Fixture Mac", "macos")
	draft := Draft{Interpreter: "zsh", ExecutionContext: ContextRoot, Body: "# first", TimeoutMilliseconds: 10000, OutputBytesPerStream: 1024}
	script, err := f.service.Create(ctx, f.owner, CreateInput{Name: "Revision fixture", Draft: draft})
	if err != nil {
		t.Fatal(err)
	}
	draft.Body = "# requested"
	if _, err := f.service.Revise(ctx, f.owner, script.ID, draft); err != nil {
		t.Fatal(err)
	}
	requests, err := f.service.RunNow(ctx, f.owner, script.ID, []string{device.String()}, 2)
	if err != nil || len(requests) != 1 || requests[0].ScriptRevision != 2 {
		t.Fatalf("Run now: %+v, %v", requests, err)
	}
	// A later publication does not move the queued request.
	draft.Body = "# later"
	if _, err := f.service.Revise(ctx, f.owner, script.ID, draft); err != nil {
		t.Fatal(err)
	}
	// Head 6 is a historical issuance with synthetic wire revision 1.
	f.issueLegacy(t, device, 6, requests[0].ID, script.ID, 1, 2, TriggerRunNow)
	f.issueLegacy(t, device, 7, requests[0].ID, script.ID, 2, 2, TriggerRunNow)
	report := func(head, revision uint64) error {
		t.Helper()
		exit := uint64(0)
		raw, err := protocol.EncodeManagedScriptResultV1(protocol.ManagedScriptResultV1{
			SchemaID: protocol.ManagedScriptResultV1SchemaID, InstanceID: f.instanceID.String(), DeviceID: device.String(),
			EffectiveRevision: head, ScriptID: requests[0].ID, ScriptRevision: revision, RunID: uuid.NewString(),
			Purpose: protocol.ManagedScriptV1PurposeAdmin, StartedAt: 1800000000, DurationMilliseconds: 100,
			Outcome: protocol.ManagedScriptOutcomeV1{Kind: protocol.ManagedScriptResultV1OutcomeExited, ExitCode: &exit},
			Stdout:  &protocol.ManagedScriptStreamV1{}, Stderr: &protocol.ManagedScriptStreamV1{},
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = f.ingress.Accept(ctx, token, raw)
		return err
	}
	for _, head := range []uint64{6, 7} {
		if err := report(head, 1); !errors.Is(err, ErrInvalid) {
			t.Errorf("head %d accepted synthetic revision 1 or returned wrong error: %v", head, err)
		}
	}
	if err := report(7, 2); err != nil {
		t.Errorf("Run now revision 2: %v", err)
	}
	if open := f.openRequests(t, script.ID); len(open) != 0 {
		t.Errorf("a reported request is still open: %v", open)
	}
}

func TestManagedScriptAssignmentsRunNowIngressRetriesAndFailureFilter(t *testing.T) {
	t.Parallel()
	f := startScriptFixture(t)
	ctx := t.Context()

	macOne, macOneToken := seedScriptDevice(ctx, t, f.harness, f.owner, "Studio Mac", "macos")
	macTwo, _ := seedScriptDevice(ctx, t, f.harness, f.owner, "Lab Mac", "macos")
	linuxBox, _ := seedScriptDevice(ctx, t, f.harness, f.owner, "Build Linux", "linux")

	groupFast := seedScriptGroup(ctx, t, f.harness, f.owner, "Canary Macs", macOne)
	groupSlow := seedScriptGroup(ctx, t, f.harness, f.owner, "All Macs", macOne, macTwo)

	created, err := f.service.Create(ctx, f.owner, CreateInput{
		Name:        "Verify Homebrew",
		Description: "Checks brew status",
		Draft: Draft{
			Interpreter:          "zsh",
			ExecutionContext:     ContextRoot,
			Body:                 "echo ok > /tmp/check && true",
			Parameters:           []Parameter{{Name: "PARAM_MODE", Value: "fast"}},
			TimeoutMilliseconds:  30000,
			OutputBytesPerStream: 1024,
		},
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	// A Mac in both groups takes the shortest interval; script work's own tests cover that.
	assignments, err := f.service.SetAssignments(ctx, f.owner, created.ID, []AssignmentInput{
		{ApprovedRevision: 1, GroupID: groupSlow.String(), Frequency: FrequencyRecurring, IntervalSeconds: 3600, RetryCount: 1},
		{ApprovedRevision: 1, GroupID: groupFast.String(), Frequency: FrequencyRecurring, IntervalSeconds: 600, RetryCount: 1},
	})
	if err != nil {
		t.Fatalf("SetAssignments: %v", err)
	}
	if len(assignments) != 2 || assignments[0].GroupName == "" {
		t.Fatalf("assignments = %+v, want 2 with group names", assignments)
	}

	// Run now refuses Linux endpoints and queues for a selection of Macs.
	if _, err := f.service.RunNow(ctx, f.owner, created.ID, []string{macOne.String(), linuxBox.String()}, 1); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "Linux") {
		t.Fatalf("RunNow with Linux device err = %v, want ErrInvalid", err)
	}
	reqs, err := f.service.RunNow(ctx, f.owner, created.ID, []string{macOne.String(), macTwo.String()}, 1)
	if err != nil || len(reqs) != 2 || !reqs[0].AgentUpdateNeeded || !reqs[1].AgentUpdateNeeded {
		t.Fatalf("RunNow = %+v, %v, want two Macs that need a newer agent", reqs, err)
	}
	// Duplicate RunNow while pending reuses the queued request ID.
	deduped, err := f.service.RunNow(ctx, f.owner, created.ID, []string{macOne.String()}, 1)
	if err != nil || len(deduped) != 1 || !slices.ContainsFunc(reqs, func(queued RunRequest) bool { return queued.ID == deduped[0].ID }) {
		t.Fatalf("RunNow dedupe = %+v, %v", deduped, err)
	}

	f.issueLegacy(t, macOne, 7, created.ID, created.ID, 1, 1, TriggerAssignment)
	f.issueLegacy(t, macOne, 7, deduped[0].ID, created.ID, 1, 1, TriggerRunNow)

	// Report a failing scheduled run (exit code 2) -> committed, queues 1 server-side retry.
	failRunID := uuid.NewString()
	exitFail := uint64(2)
	failWire, err := protocol.EncodeManagedScriptResultV1(protocol.ManagedScriptResultV1{
		SchemaID:             protocol.ManagedScriptResultV1SchemaID,
		InstanceID:           f.instanceID.String(),
		DeviceID:             macOne.String(),
		EffectiveRevision:    7,
		ScriptID:             created.ID,
		ScriptRevision:       1,
		RunID:                failRunID,
		Purpose:              protocol.ManagedScriptV1PurposeAdmin,
		StartedAt:            1800000000,
		DurationMilliseconds: 1500,
		Outcome:              protocol.ManagedScriptOutcomeV1{Kind: protocol.ManagedScriptResultV1OutcomeExited, ExitCode: &exitFail},
		Stdout:               &protocol.ManagedScriptStreamV1{MaskedText: "checking\n", Truncated: false},
		Stderr:               &protocol.ManagedScriptStreamV1{MaskedText: "permission denied\n", Truncated: true},
	})
	if err != nil {
		t.Fatalf("encode fail result: %v", err)
	}
	accepted, err := f.ingress.Accept(ctx, macOneToken, failWire)
	if err != nil || accepted.Status != "committed" || accepted.RunID != failRunID {
		t.Fatalf("Accept fail = %+v, %v", accepted, err)
	}
	// Exact replay returns status=replayed; mutated body with same runId returns ErrConflict.
	replayed, err := f.ingress.Accept(ctx, macOneToken, failWire)
	if err != nil || replayed.Status != "replayed" {
		t.Fatalf("Accept replay = %+v, %v", replayed, err)
	}
	conflictWire := bytes.Replace(failWire, []byte("checking"), []byte("changed!"), 1)
	if _, err := f.ingress.Accept(ctx, macOneToken, conflictWire); !errors.Is(err, ErrConflict) {
		t.Fatalf("Accept conflict err = %v, want ErrConflict", err)
	}

	// Report a passing run-now run (exit code 0) -> completes the pending run-now request.
	passRunID := uuid.NewString()
	exitZero := uint64(0)
	passWire, err := protocol.EncodeManagedScriptResultV1(protocol.ManagedScriptResultV1{
		SchemaID:             protocol.ManagedScriptResultV1SchemaID,
		InstanceID:           f.instanceID.String(),
		DeviceID:             macOne.String(),
		EffectiveRevision:    7,
		ScriptID:             deduped[0].ID,
		ScriptRevision:       1,
		RunID:                passRunID,
		Purpose:              protocol.ManagedScriptV1PurposeAdmin,
		StartedAt:            1800000100,
		DurationMilliseconds: 250,
		Outcome:              protocol.ManagedScriptOutcomeV1{Kind: protocol.ManagedScriptResultV1OutcomeExited, ExitCode: &exitZero},
		Stdout:               &protocol.ManagedScriptStreamV1{MaskedText: "all good\n", Truncated: false},
		Stderr:               &protocol.ManagedScriptStreamV1{MaskedText: "", Truncated: false},
	})
	if err != nil {
		t.Fatalf("encode pass result: %v", err)
	}
	if _, err := f.ingress.Accept(ctx, macOneToken, passWire); err != nil {
		t.Fatalf("Accept pass: %v", err)
	}

	// The failure queued one retry. The other Mac's Run now is the only one left.
	if open := f.openRequests(t, created.ID); !slices.Equal(open, []string{"retry", "run-now"}) {
		t.Fatalf("after a failure and a pass the open requests are %v", open)
	}

	// Runs read on script and on device returns DeviceName, EndedAt, stdout/stderr, and filters failures.
	allRuns, err := f.service.Runs(ctx, f.owner, RunFilter{ScriptID: created.ID})
	if err != nil || len(allRuns) != 2 {
		t.Fatalf("allRuns = %+v, %v", allRuns, err)
	}
	failedOnly, err := f.service.Runs(ctx, f.owner, RunFilter{DeviceID: macOne.String(), FailedOnly: true})
	if err != nil || len(failedOnly) != 1 || failedOnly[0].RunID != failRunID || failedOnly[0].DeviceName != "Studio Mac" ||
		!failedOnly[0].EndedAt.Equal(failedOnly[0].StartedAt.Add(1500*time.Millisecond)) ||
		failedOnly[0].Stderr == nil || !failedOnly[0].Stderr.Truncated {
		t.Fatalf("failedOnly = %+v, %v", failedOnly, err)
	}
	if _, err := f.service.Runs(ctx, f.owner, RunFilter{ScriptID: uuid.NewString()}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown script runs err = %v, want ErrNotFound", err)
	}

	// Archiving withdraws live assignments & pending requests, leaving revisions and runs intact.
	if err := f.service.Archive(ctx, f.owner, created.ID); err != nil {
		t.Fatalf("Archive: %v", err)
	}
	list, err := f.service.List(ctx, f.owner)
	if err != nil || len(list) != 0 {
		t.Fatalf("List after Archive = %+v, %v", list, err)
	}
	archived, err := f.service.Get(ctx, f.owner, created.ID)
	if err != nil || archived.ArchivedAt == nil || len(archived.Revisions) != 1 || len(archived.AssignmentList) != 0 {
		t.Fatalf("Get after Archive = %+v, %v", archived, err)
	}
}

// A legacy failure reported while a withdrawal commits waits for it, so it
// cannot queue a retry that the withdrawal never saw.
func TestManagedScriptLegacyReportWaitsForAWithdrawal(t *testing.T) {
	t.Parallel()
	f := startScriptFixture(t)
	ctx, app := t.Context(), f.harness.ApplicationPool()
	device, token := seedScriptDevice(ctx, t, f.harness, f.owner, "Studio Mac", "macos")
	group := seedScriptGroup(ctx, t, f.harness, f.owner, "All Macs", device)
	script, err := f.service.Create(ctx, f.owner, CreateInput{Name: "Legacy fixture", Draft: Draft{
		Interpreter: "zsh", ExecutionContext: ContextRoot, Body: "false", TimeoutMilliseconds: 30000, OutputBytesPerStream: 1024,
	}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.SetAssignments(ctx, f.owner, script.ID, []AssignmentInput{{ApprovedRevision: 1, GroupID: group.String(), Frequency: FrequencyOnce, RetryCount: 1}}); err != nil {
		t.Fatal(err)
	}
	f.issueLegacy(t, device, 7, script.ID, script.ID, 1, 1, TriggerAssignment)
	exit := uint64(2)
	report, err := protocol.EncodeManagedScriptResultV1(protocol.ManagedScriptResultV1{
		SchemaID: protocol.ManagedScriptResultV1SchemaID, InstanceID: f.instanceID.String(), DeviceID: device.String(), EffectiveRevision: 7,
		ScriptID: script.ID, ScriptRevision: 1, RunID: uuid.NewString(), Purpose: protocol.ManagedScriptV1PurposeAdmin,
		StartedAt: 1800000000, DurationMilliseconds: 100, Outcome: protocol.ManagedScriptOutcomeV1{Kind: protocol.ManagedScriptResultV1OutcomeExited, ExitCode: &exit},
		Stdout: &protocol.ManagedScriptStreamV1{}, Stderr: &protocol.ManagedScriptStreamV1{},
	})
	if err != nil {
		t.Fatal(err)
	}

	withdrawal, err := app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = withdrawal.Rollback(context.WithoutCancel(ctx)) }()
	if _, err := withdrawal.Exec(ctx, `SELECT 1 FROM managed_scripts WHERE id=$1 FOR UPDATE`, script.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := withdrawal.Exec(ctx, `UPDATE managed_script_assignments SET removed_at=clock_timestamp() WHERE script_id=$1 AND removed_at IS NULL`, script.ID); err != nil {
		t.Fatal(err)
	}
	reported := make(chan error, 1)
	go func() {
		_, err := f.ingress.Accept(ctx, token, report)
		reported <- err
	}()
	// Commit once the report waits for this transaction, or has not waited.
	finished := false
	for blocked := false; !blocked && !finished; {
		select {
		case err = <-reported:
			finished = true
		case <-time.After(10 * time.Millisecond):
			if err := app.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1::int=ANY(pg_blocking_pids(pid)))`, withdrawal.Conn().PgConn().PID()).Scan(&blocked); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := withdrawal.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if !finished {
		err = <-reported
	}
	if err != nil {
		t.Fatalf("report during a withdrawal: %v", err)
	}
	var queued int
	if err := app.QueryRow(ctx, `SELECT count(*) FROM managed_script_run_requests WHERE script_id=$1 AND origin='retry' AND completed_at IS NULL`, script.ID).Scan(&queued); err != nil || queued != 0 {
		t.Fatalf("a legacy report during a withdrawal left %d open retries, want 0: %v", queued, err)
	}
}

func TestManagedScriptPreviousAssignmentsTrackPublishEndedBatch(t *testing.T) {
	t.Parallel()
	f := startScriptFixture(t)
	ctx := t.Context()

	mac, _ := seedScriptDevice(ctx, t, f.harness, f.owner, "Studio Mac", "macos")
	alpha := seedScriptGroup(ctx, t, f.harness, f.owner, "Alpha Macs", mac)
	beta := seedScriptGroup(ctx, t, f.harness, f.owner, "Beta Macs", mac)
	gamma := seedScriptGroup(ctx, t, f.harness, f.owner, "Gamma Macs", mac)

	draft := Draft{
		Interpreter: "zsh", ExecutionContext: ContextRoot, Body: "echo r1",
		TimeoutMilliseconds: 10000, OutputBytesPerStream: 4096,
	}
	script, err := f.service.Create(ctx, f.owner, CreateInput{Name: "Revision carryover", Draft: draft})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if len(script.PreviousAssignments) != 0 {
		t.Fatalf("new script PreviousAssignments = %+v, want empty", script.PreviousAssignments)
	}

	if _, err := f.service.SetAssignments(ctx, f.owner, script.ID, []AssignmentInput{
		{ApprovedRevision: 1, GroupID: alpha.String(), Frequency: FrequencyRecurring, IntervalSeconds: 600, RetryCount: 2},
		{ApprovedRevision: 1, GroupID: beta.String(), Frequency: FrequencyOnce, RetryCount: 1},
	}); err != nil {
		t.Fatalf("SetAssignments r1: %v", err)
	}
	// Replacing Alpha+Beta with Beta+Gamma ends Alpha+Beta via SetAssignments, not Revise.
	if _, err := f.service.SetAssignments(ctx, f.owner, script.ID, []AssignmentInput{
		{ApprovedRevision: 1, GroupID: beta.String(), Frequency: FrequencyOnce, RetryCount: 1},
		{ApprovedRevision: 1, GroupID: gamma.String(), Frequency: FrequencyRecurring, IntervalSeconds: 900, RetryCount: 3},
	}); err != nil {
		t.Fatalf("SetAssignments replacement: %v", err)
	}
	// While live assignments exist, PreviousAssignments stays empty.
	live, err := f.service.Get(ctx, f.owner, script.ID)
	if err != nil || len(live.AssignmentList) != 2 || len(live.PreviousAssignments) != 0 {
		t.Fatalf("live Get = %+v, %v", live, err)
	}

	// Publishing r2 ends Beta+Gamma with removed_at = r2.created_at, clears live assignments and approval.
	draft.Body = "echo r2"
	revised, err := f.service.Revise(ctx, f.owner, script.ID, draft)
	if err != nil {
		t.Fatalf("Revise r2: %v", err)
	}
	if revised.LatestRevision != 2 || revised.LatestRevisionApproved || revised.Assignments != 0 || len(revised.AssignmentList) != 0 {
		t.Fatalf("revised r2 must have 0 live assignments and no approval: %+v", revised)
	}
	if len(revised.PreviousAssignments) != 2 ||
		revised.PreviousAssignments[0].GroupID != beta.String() || revised.PreviousAssignments[0].GroupName != "Beta Macs" ||
		revised.PreviousAssignments[0].Frequency != FrequencyOnce || revised.PreviousAssignments[0].RetryCount != 1 ||
		revised.PreviousAssignments[1].GroupID != gamma.String() || revised.PreviousAssignments[1].GroupName != "Gamma Macs" ||
		revised.PreviousAssignments[1].Frequency != FrequencyRecurring || revised.PreviousAssignments[1].IntervalSeconds == nil ||
		*revised.PreviousAssignments[1].IntervalSeconds != 900 || revised.PreviousAssignments[1].RetryCount != 3 {
		t.Fatalf("revised r2 PreviousAssignments = %+v, want Beta (once) and Gamma (recurring 900s, 3 retries)", revised.PreviousAssignments)
	}

	// A fresh Get (as on page reload) returns the same publish-ended batch and still zero live assignments.
	reloaded, err := f.service.Get(ctx, f.owner, script.ID)
	if err != nil {
		t.Fatalf("Get r2: %v", err)
	}
	if reloaded.LatestRevisionApproved || len(reloaded.AssignmentList) != 0 || !slices.EqualFunc(reloaded.PreviousAssignments, revised.PreviousAssignments, func(a, b Assignment) bool {
		return a.ID == b.ID && a.GroupID == b.GroupID && a.Frequency == b.Frequency && a.RetryCount == b.RetryCount
	}) {
		t.Fatalf("reloaded r2 = %+v, want PreviousAssignments preserved and 0 live assignments", reloaded)
	}

	// Publishing r3 before approving r2 still exposes the most recent publish-ended batch (Beta+Gamma).
	draft.Body = "echo r3"
	r3, err := f.service.Revise(ctx, f.owner, script.ID, draft)
	if err != nil {
		t.Fatalf("Revise r3: %v", err)
	}
	if r3.LatestRevisionApproved || len(r3.AssignmentList) != 0 || len(r3.PreviousAssignments) != 2 {
		t.Fatalf("r3 = %+v, want 0 live assignments and 2 previous assignments", r3)
	}

	// Explicit empty save directly after a publish (affecting zero live rows)
	// invalidates the publish-ended batch so reloading does not offer it again.
	if _, err := f.service.SetAssignments(ctx, f.owner, script.ID, nil); err != nil {
		t.Fatalf("explicit empty Clear r3: %v", err)
	}
	clearedEmpty, err := f.service.Get(ctx, f.owner, script.ID)
	if err != nil || len(clearedEmpty.PreviousAssignments) != 0 {
		t.Fatalf("after explicit empty Clear PreviousAssignments = %+v, %v, want empty", clearedEmpty.PreviousAssignments, err)
	}

	// Publishing r4 after an empty Clear still sees empty PreviousAssignments.
	draft.Body = "echo r4"
	r4, err := f.service.Revise(ctx, f.owner, script.ID, draft)
	if err != nil || len(r4.PreviousAssignments) != 0 {
		t.Fatalf("r4 after explicit empty Clear PreviousAssignments = %+v, %v, want empty", r4.PreviousAssignments, err)
	}

	// Explicit Clear after live assignments (SetAssignments nil) does NOT expose Clear rows or resurrect older publish rows.
	if _, err := f.service.SetAssignments(ctx, f.owner, script.ID, []AssignmentInput{
		{ApprovedRevision: 4, GroupID: alpha.String(), Frequency: FrequencyOnDemand},
	}); err != nil {
		t.Fatalf("SetAssignments r4: %v", err)
	}
	if _, err := f.service.SetAssignments(ctx, f.owner, script.ID, nil); err != nil {
		t.Fatalf("Clear r4: %v", err)
	}
	cleared, err := f.service.Get(ctx, f.owner, script.ID)
	if err != nil || len(cleared.PreviousAssignments) != 0 {
		t.Fatalf("after Clear PreviousAssignments = %+v, %v, want empty", cleared.PreviousAssignments, err)
	}

	// Publishing r5 after Clear still sees empty PreviousAssignments (Clear rows are not publish-ended).
	draft.Body = "echo r5"
	r5, err := f.service.Revise(ctx, f.owner, script.ID, draft)
	if err != nil || len(r5.PreviousAssignments) != 0 {
		t.Fatalf("r5 after Clear PreviousAssignments = %+v, %v, want empty", r5.PreviousAssignments, err)
	}

	// Archiving clears PreviousAssignments even when the latest removal had been a publish.
	if _, err := f.service.SetAssignments(ctx, f.owner, script.ID, []AssignmentInput{
		{ApprovedRevision: 5, GroupID: alpha.String(), Frequency: FrequencyOnce},
	}); err != nil {
		t.Fatalf("SetAssignments r5: %v", err)
	}
	draft.Body = "echo r6"
	if _, err := f.service.Revise(ctx, f.owner, script.ID, draft); err != nil {
		t.Fatalf("Revise r6: %v", err)
	}
	if err := f.service.Archive(ctx, f.owner, script.ID); err != nil {
		t.Fatalf("Archive: %v", err)
	}
	archived, err := f.service.Get(ctx, f.owner, script.ID)
	if err != nil || len(archived.PreviousAssignments) != 0 {
		t.Fatalf("archived PreviousAssignments = %+v, %v, want empty", archived.PreviousAssignments, err)
	}
}
