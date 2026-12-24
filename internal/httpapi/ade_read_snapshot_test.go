package httpapi

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/aderead"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
)

func TestADEReadHTTPConflictHistoryDeletionAndPagination(t *testing.T) {
	t.Parallel()
	f := newADEReadFixture(t)
	f.register("ACTIVE", "OTHER", "TERMINAL")
	f.lineage("ACTIVE", "private-active-channel", "active")
	terminal, terminalCertificate := f.lineage("TERMINAL", "private-terminal-channel", "active")
	// A different current origin claiming an active channel is not a same-origin
	// pending coexistence and cannot win by reservation timestamp.
	f.lineage("OTHER", "private-active-channel", "reserved")
	for _, serial := range []string{"ACTIVE", "OTHER"} {
		d := f.device(serial)
		if d.Enrollment.State != "conflict" || d.Enrollment.Active != nil || d.Enrollment.Pending != nil {
			t.Fatalf("competing origin selected winner=%+v", d)
		}
	}

	failed, err := f.sync.BeginSync(f.ctx, adesync.Binding{ServerID: "read-server", CredentialVersion: f.version})
	if err != nil {
		t.Fatal(err)
	}
	failed.Close(f.ctx)
	if d := f.device("ACTIVE"); d.Enrollment.State != "active" || d.Enrollment.Active == nil {
		t.Fatalf("ineligible pending displaced current active=%+v", d)
	}
	f.observe(true, "ACTIVE", "OTHER", "TERMINAL")

	// Positive provider deletion does not retire independently current MDM
	// lineage, and removing the current projection does not erase that history.
	syncTx, err := f.sync.BeginSync(f.ctx, adesync.Binding{ServerID: "read-server", CredentialVersion: f.version})
	if err != nil {
		t.Fatal(err)
	}
	op, at := ade.OperationType("deleted"), time.Now().UTC()
	if err = syncTx.Apply(f.ctx, []ade.Device{{SerialNumber: "TERMINAL", OpType: &op, OpDate: &at}}, at); err != nil {
		t.Fatal(err)
	}
	if err = syncTx.Commit(f.ctx, adesync.Cursor{Value: "deleted-active", ObservedAt: at}); err != nil {
		t.Fatal(err)
	}
	syncTx.Close(f.ctx)
	d := f.device("TERMINAL")
	if d.AssignmentState != "no-longer-assigned" || d.Enrollment.State != "active" || d.Enrollment.Active == nil || d.Enrollment.Active.EnrolmentID != terminal.String() {
		t.Fatalf("assignment deletion retired active=%+v", d)
	}
	f.observe(true, "ACTIVE", "OTHER")
	d = f.device("TERMINAL")
	if d.AssignmentState != "no-longer-assigned" || d.Enrollment.Active == nil {
		t.Fatalf("reset erased active origin/deletion=%+v", d)
	}

	// Persist a terminal read precondition through the real projection/ledger
	// constraints. This is not a production signed-CheckOut acceptance test.
	tx, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, e := tx.Exec(f.ctx, sql, args...); e != nil {
			t.Fatal(e)
		}
	}
	var ended time.Time
	if err = tx.QueryRow(f.ctx, `SELECT clock_timestamp()`).Scan(&ended); err != nil {
		t.Fatal(err)
	}
	exec(`UPDATE mdm_enrolments SET enabled=false,checked_out=true,topic=NULL,push_magic=NULL,token_hex=NULL,token_update_tally=0 WHERE id=$1`, terminal)
	exec(`INSERT INTO mdm_ade_bridge_events(challenge_sha256,revision,previous_revision,kind,state,initial_certificate_sha256,current_certificate_sha256,device_channel_id,actual_enrolment_id,occurred_at,reason)
 SELECT challenge_sha256,revision+1,revision,'checked-out','checked-out',initial_certificate_sha256,current_certificate_sha256,device_channel_id,actual_enrolment_id,$2,'signed-checkout' FROM mdm_ade_enrolment_bridges WHERE current_certificate_sha256=$1`, terminalCertificate[:], ended)
	exec(`UPDATE mdm_ade_enrolment_bridges SET revision=revision+1,state='checked-out',updated_at=$2 WHERE current_certificate_sha256=$1`, terminalCertificate[:], ended)
	if err = tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	d = f.device("TERMINAL")
	if d.Enrollment.State != "history" || d.Enrollment.Active != nil || len(d.Enrollment.History) != 1 || d.Enrollment.History[0].State != "checked-out" || d.Enrollment.History[0].EnrolmentID == nil || *d.Enrollment.History[0].EnrolmentID != terminal.String() {
		t.Fatalf("lost terminal history=%+v", d)
	}
	reverse := f.page("/api/v1/mdm/enrolments/" + terminal.String() + "/ade")
	if len(reverse.Devices) != 1 || reverse.Devices[0].Enrollment.State != "history" {
		t.Fatalf("terminal detail lost ADE history=%+v", reverse)
	}

	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	limits.PageItems = 1
	bound, err := osAssignmentAge()
	if err != nil {
		t.Fatal(err)
	}
	small, err := aderead.NewService(f.h.ApplicationPool(), limits, 10000, bound)
	if err != nil {
		t.Fatal(err)
	}
	first, err := small.List(f.ctx, f.session, "")
	if err != nil || len(first.Devices) != 1 || first.NextCursor == nil {
		t.Fatalf("first page=%+v err=%v", first, err)
	}
	second, err := small.List(f.ctx, f.session, *first.NextCursor)
	if err != nil || len(second.Devices) != 1 || first.Devices[0].ID == second.Devices[0].ID || second.NextCursor == nil {
		t.Fatalf("second page=%+v err=%v", second, err)
	}
	third, err := small.List(f.ctx, f.session, *second.NextCursor)
	if err != nil || len(third.Devices) != 1 || third.NextCursor != nil {
		t.Fatalf("third page=%+v err=%v", third, err)
	}
	for _, p := range []aderead.Page{first, second, third} {
		encoded, _ := json.Marshal(p)
		if bytes.Contains(encoded, []byte("private-")) {
			t.Fatal("private channel in page")
		}
	}
	// A current selector's absence is a true 404, not a successful no-match.
	if w := f.get("/api/v1/mdm/ade-devices/" + aderead.RecordID("NEVER-OBSERVED")); w.Code != 404 {
		t.Fatalf("unknown selector=%d", w.Code)
	}
	if _, err := f.service.ForEnrolment(f.ctx, f.session, uuid.NewString()); err != aderead.ErrNotFound { //nolint:errorlint // An unknown enrolment must return the exact unwrapped sentinel.
		t.Fatalf("unknown enrollment=%v", err)
	}
}

func TestADEReadHTTPRegisteredEmptyAndBudgets(t *testing.T) {
	t.Parallel()
	f := newADEReadFixture(t)
	f.register()
	p := f.page("/api/v1/mdm/ade-devices")
	if p.Status != "observed" || len(p.Devices) != 0 || p.Devices == nil || p.Sync.Status != "current" {
		t.Fatalf("registered empty=%+v", p)
	}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	limits.ResponseBytes = 1
	age, err := osAssignmentAge()
	if err != nil {
		t.Fatal(err)
	}
	small, err := aderead.NewService(f.h.ApplicationPool(), limits, 10000, age)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = small.List(f.ctx, f.session, ""); err != aderead.ErrUnavailable { //nolint:errorlint // The bound must fail with the exact unwrapped sentinel.
		t.Fatalf("response budget did not refuse=%v", err)
	}
	// Response budget is checked before returning any oversized observed wrapper,
	// not translated into a successful empty response.
}
