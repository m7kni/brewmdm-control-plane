package filevault

import (
	"fmt"
	"github.com/google/uuid"
	"sync"
	"testing"
	"time"
)

func TestSecurityInfoSchedulerSkipsMissingAndInsufficientIssuedRights(t *testing.T) {
	t.Parallel()
	f := newRepairFixture(t)
	if issued, err := EnqueueSecurityInfo(f.ctx, f.h.ApplicationPool(), f.enrolment, time.Now().UTC(), true); err != nil || issued {
		t.Fatalf("missing rights issued=%t err=%v", issued, err)
	}
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,0)`, f.enrolment); err != nil {
		t.Fatal(err)
	}
	if issued, err := EnqueueSecurityInfo(f.ctx, f.h.ApplicationPool(), f.enrolment, time.Now().UTC(), true); err != nil || issued {
		t.Fatalf("insufficient rights issued=%t err=%v", issued, err)
	}
}

func TestSecurityInfoSchedulerRequiresSelectedEffectiveMaterialAtBothEntryPoints(t *testing.T) {
	t.Parallel()
	f := newRepairFixture(t)
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, f.enrolment); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if issued, err := EnqueueSecurityInfo(f.ctx, f.h.ApplicationPool(), f.enrolment, now, true); err != nil || issued {
		t.Fatalf("caller hint authorized missing policy: issued=%t err=%v", issued, err)
	}
	p := seedSelectedFileVaultPolicy(t, f)
	if count, err := SweepSecurityInfo(f.ctx, f.h.ApplicationPool(), now, 10); err != nil || count != 1 {
		t.Fatalf("selected layer sweep count=%d err=%v", count, err)
	}
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_enrolment_queue SET state='acknowledged' WHERE enrolment_id=$1`, f.enrolment); err != nil {
		t.Fatal(err)
	}
	future := now.Add(25 * time.Hour)
	reject := func() {
		t.Helper()
		if issued, err := EnqueueSecurityInfo(f.ctx, f.h.ApplicationPool(), f.enrolment, future, true); err != nil || issued {
			t.Fatalf("invalid material issued=%t err=%v", issued, err)
		}
		if count, err := SweepSecurityInfo(f.ctx, f.h.ApplicationPool(), future, 10); err != nil || count != 0 {
			t.Fatalf("invalid material sweep=%d err=%v", count, err)
		}
	}
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_profile_assignments SET effective_profile_id=$2 WHERE id=$1`, p.assignment, p.source); err != nil {
		t.Fatal(err)
	}
	reject()
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_profile_assignments SET effective_profile_id=$2 WHERE id=$1`, p.assignment, p.profile); err != nil {
		t.Fatal(err)
	}
	// A rejected newer evaluation does not replace the accepted material.
	rejected := uuid.New()
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_layer_evaluations(id,enrolment_id,sequence,status,targeting,adapter_version,retained_generation,claim_inputs,causing_revisions,trigger_kinds,evaluated_at) VALUES($1,$2,2,'rejected-compile-invalid','none','filevault.v1',1,'[]','[]','{}',clock_timestamp())`, rejected, f.enrolment); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_layer_device_state SET latest_evaluation_id=$2,status='rejected-compile-invalid' WHERE enrolment_id=$1`, f.enrolment, rejected); err != nil {
		t.Fatal(err)
	}
	if issued, err := EnqueueSecurityInfo(f.ctx, f.h.ApplicationPool(), f.enrolment, future, true); err != nil || !issued {
		t.Fatalf("rejected newer hid retained material: issued=%t err=%v", issued, err)
	}
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_enrolment_queue SET state='acknowledged' WHERE enrolment_id=$1`, f.enrolment); err != nil {
		t.Fatal(err)
	}
	future = future.Add(25 * time.Hour)
	if _, err := f.h.AdminPool().Exec(f.ctx, `UPDATE mdm_layer_generation_entries SET desired='absent',value=NULL,compile_unit=NULL WHERE enrolment_id=$1 AND generation=1`, f.enrolment); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.AdminPool().Exec(f.ctx, `UPDATE mdm_layer_assignment_revisions SET profile_id=NULL,absent_keys=ARRAY['filevault']::text[] WHERE assignment_id=$1 AND revision=1`, p.layer); err != nil {
		t.Fatal(err)
	}
	reject()
	var commands int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND c.request_type='SecurityInfo'`, f.enrolment).Scan(&commands); err != nil || commands != 2 {
		t.Fatalf("issuance command count=%d err=%v", commands, err)
	}
}

func TestSecurityInfoSchedulerConcurrentEnqueueAtMostOne(t *testing.T) {
	t.Parallel()
	f := newRepairFixture(t)
	// Issuance now requires effective policy independently of the caller hint.
	// Keep the concurrency assertion while supplying its real policy authority.
	f.first("ABCD-EFGH-IJKL-MNOP-QRST-UVWX")
	seedSelectedFileVaultPolicy(t, f)
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, f.enrolment); err != nil {
		t.Fatal(err)
	}
	var group sync.WaitGroup
	errCh := make(chan error, 2)
	for i := 0; i < 2; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			_, err := EnqueueSecurityInfo(f.ctx, f.h.ApplicationPool(), f.enrolment, time.Now().UTC(), true)
			errCh <- err
		}()
	}
	group.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatal(err)
		}
	}
	var queued int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND c.request_type='SecurityInfo' AND q.state IN('queued','in_flight')`, f.enrolment).Scan(&queued); err != nil {
		t.Fatal(err)
	}
	if queued != 1 {
		t.Fatalf("expected one active SecurityInfo, got %d", queued)
	}
	if _, err := SweepSecurityInfo(f.ctx, f.h.ApplicationPool(), time.Now().UTC(), 10); err != nil {
		t.Fatal(err)
	}
}

func TestSweepSecurityInfoContinuesPastFailingEnrolment(t *testing.T) {
	t.Parallel()
	f := newRepairFixture(t)
	other := *f
	other.device, other.enrolment = "repair-"+uuid.NewString(), uuid.New()
	f.addDevice(other.device, other.enrolment)
	seedSelectedFileVaultPolicy(t, f)
	seedSelectedFileVaultPolicy(t, &other)
	for _, enrolment := range []uuid.UUID{f.enrolment, other.enrolment} {
		if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, enrolment); err != nil {
			t.Fatal(err)
		}
	}
	// The sweep walks enrolments in id order: fail the first so the second is
	// only reached if the sweep continues.
	first, second := f.enrolment, other.enrolment
	if second.String() < first.String() {
		first, second = second, first
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, fmt.Sprintf(`CREATE FUNCTION security_info_queue_fault() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.enrolment_id = '%s'::uuid THEN RAISE EXCEPTION 'synthetic queue failure'; END IF; RETURN NEW; END $$; CREATE TRIGGER security_info_queue_fault BEFORE INSERT ON mdm_enrolment_queue FOR EACH ROW EXECUTE FUNCTION security_info_queue_fault()`, first)); err != nil {
		t.Fatal(err)
	}
	count, err := SweepSecurityInfo(f.ctx, f.h.ApplicationPool(), time.Now().UTC(), 10)
	if err == nil {
		t.Fatal("sweep hid the failing enrolment")
	}
	if count != 1 {
		t.Fatalf("sweep queued %d, want the later enrolment queued", count)
	}
	queued := func(enrolment uuid.UUID) int {
		t.Helper()
		var n int
		if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND c.request_type='SecurityInfo' AND q.state='queued'`, enrolment).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if got := queued(first); got != 0 {
		t.Fatalf("failing enrolment queued %d", got)
	}
	if got := queued(second); got != 1 {
		t.Fatalf("later enrolment queued %d, want 1", got)
	}
}
