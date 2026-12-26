package retention

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

// Expiry removes a run's output after 90 days whatever the command output window
// is, but keeps the fact that a once-only assignment has run.
func TestScriptWorkExpiryKeepsTheAnswerToAOnceOnlyAssignment(t *testing.T) {
	h := startTransientRetentionSchema(t)
	ctx, app := t.Context(), h.ApplicationPool()
	device, owner := uuid.New(), uuid.New()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, owner)
	exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
		VALUES($1,'Expiry Mac','test','active',$2,clock_timestamp(),'macos','/opt/homebrew')`, device, owner)
	document := func(days int) uuid.UUID {
		id := uuid.New()
		exec(`INSERT INTO script_work_documents(id,device_id,issued_at,expires_at,signed_at,signing_key_epoch,device_key_sha256,content_digest,payload_digest,left_out,superseded_at)
			SELECT $1,$2,at,at+interval '1 day',at,1,sha256('key'),sha256('content'),sha256('payload'),'{}',at+interval '1 hour'
			FROM (SELECT clock_timestamp()-make_interval(days=>$3) AS at) x`, id, device, days)
		return id
	}
	run := func(document uuid.UUID, days int, trigger string, once bool) uuid.UUID {
		id, entry := uuid.New(), uuid.New()
		exec(`INSERT INTO script_work_entries(document_id,entry_id,script_id,script_revision,purpose,trigger_kind,run_as,once,not_after)
			VALUES($1,$2,$2,1,'library',$3,'root',$4,clock_timestamp())`, document, entry, trigger, once)
		exec(`INSERT INTO script_work_runs(run_id,device_id,document_id,entry_id,script_id,script_revision,purpose,trigger_kind,run_as,spent,outcome,exit_code,started_at,finished_at,
				may_still_be_running,stdout_text,stdout_truncated,stderr_text,stderr_truncated,record,record_digest,received_at)
			SELECT $1,$2,$3,$4,$4,1,'library',$5,'root',$6,'exited',0,at,at,false,'output',false,'',false,'record',sha256('record'),at
			FROM (SELECT clock_timestamp()-make_interval(days=>$7) AS at) x`, id, device, document, entry, trigger, once, days)
		return id
	}
	old, recent, idle, young := document(95), document(40), document(31), document(29)
	kept, recurring, requested := run(old, 91, "assignment", true), run(old, 91, "assignment", false), run(old, 91, "run-now", true)
	current := run(recent, 39, "assignment", true)

	appender := &recordingAppender{}
	service := NewService(app, appender)
	sweep := func(batch int) int64 {
		t.Helper()
		result, err := service.Run(ctx, RunInput{RunID: uuid.NewString(), Class: CommandOutput, Policy: testPolicy{window: 365 * 24 * time.Hour, batch: batch}})
		if err != nil {
			t.Fatal(err)
		}
		return result.AffectedCount()
	}
	// The batch bounds the sweep: two runs, then the third with one document.
	if first, second, third := sweep(2), sweep(2), sweep(10); first != 2 || second != 2 || third != 1 {
		t.Fatalf("sweeps affected %d, %d and %d rows, want 2, 2 and 1", first, second, third)
	}
	if again := sweep(10); again != 0 {
		t.Fatalf("a drained sweep affected %d rows", again)
	}
	var audited int64
	for _, record := range appender.records {
		if record.Class != CommandOutput {
			t.Fatalf("audited class %s", record.Class)
		}
		audited += record.AffectedCount
	}
	if audited != 5 {
		t.Fatalf("audited %d rows, want 5", audited)
	}
	present := func(sql string, id uuid.UUID) bool {
		t.Helper()
		var found bool
		if err := app.QueryRow(ctx, `SELECT EXISTS(`+sql+`)`, id).Scan(&found); err != nil {
			t.Fatal(err)
		}
		return found
	}
	if !present(`SELECT FROM script_work_runs WHERE run_id=$1 AND spent AND expired_at IS NOT NULL AND record IS NULL AND stdout_text IS NULL AND document_id IS NULL AND outcome='exited'`, kept) {
		t.Error("the once-only assignment lost its answer, or kept its output")
	}
	if !present(`SELECT FROM script_work_runs WHERE run_id=$1 AND expired_at IS NULL AND record IS NOT NULL`, current) {
		t.Error("a recent run expired")
	}
	for name, gone := range map[string]bool{
		"recurring run":              !present(`SELECT FROM script_work_runs WHERE run_id=$1`, recurring),
		"requested run":              !present(`SELECT FROM script_work_runs WHERE run_id=$1`, requested),
		"document with expired runs": !present(`SELECT FROM script_work_documents WHERE id=$1`, old),
		"unanswered document":        !present(`SELECT FROM script_work_documents WHERE id=$1`, idle),
	} {
		if !gone {
			t.Errorf("%s was kept", name)
		}
	}
	for name, id := range map[string]uuid.UUID{"answered document": recent, "young document": young} {
		if !present(`SELECT FROM script_work_documents WHERE id=$1`, id) {
			t.Errorf("%s was removed", name)
		}
	}
}
