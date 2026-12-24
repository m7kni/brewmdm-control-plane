package filevault

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestEraseAcknowledgementShredsHeldAndCurrentDespiteAnomaly(t *testing.T) {
	t.Parallel()
	f := newRepairFixture(t)
	for _, prk := range []string{"ABCD-EFGH-IJKL-MNOP-QRST-UVWX", "BCDE-FGHI-JKLM-NOPQ-RSTU-VWXY", "CDEF-GHIJ-KLMN-OPQR-STUV-WXYZ"} {
		f.first(prk)
	}
	tx, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = ShredAfterEraseAcknowledgement(f.ctx, tx, f.device, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	var rows, shreds int
	err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1),(SELECT count(*) FROM audit_events WHERE subject_id=$2 AND event_type='mdm.filevault.prk-shredded' AND data->>'reason'='erase_acknowledged')`, f.device, fileVaultDeviceSubject(f.device)).Scan(&rows, &shreds)
	if err != nil {
		t.Fatal(err)
	}
	if rows != 0 || shreds != 3 {
		t.Fatalf("rows=%d shred audits=%d", rows, shreds)
	}
}

func TestRetentionRunsWithEscrowSwitchOff(t *testing.T) {
	t.Parallel()
	f := newRepairFixture(t)
	for _, prk := range []string{"ABCD-EFGH-IJKL-MNOP-QRST-UVWX", "BCDE-FGHI-JKLM-NOPQ-RSTU-VWXY", "CDEF-GHIJ-KLMN-OPQR-STUV-WXYZ"} {
		f.first(prk)
	}
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_filevault_status SET retained_after_unenrolment_since=clock_timestamp()-interval '91 days' WHERE device_channel_id=$1`, f.device); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_enrolments SET enabled=false,checked_out=true,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`, f.enrolment); err != nil {
		t.Fatal(err)
	}
	count, err := SweepRetiredPRKs(f.ctx, f.h.ApplicationPool(), time.Now().UTC(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if count != 3 {
		t.Fatalf("shredded %d instead of current, previous and held", count)
	}
	var rows, shreds int
	err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1),(SELECT count(*) FROM audit_events WHERE subject_id=$2 AND event_type='mdm.filevault.prk-shredded' AND data->>'reason'='retention_expired')`, f.device, fileVaultDeviceSubject(f.device)).Scan(&rows, &shreds)
	if err != nil {
		t.Fatal(err)
	}
	if rows != 0 || shreds != 3 {
		t.Fatalf("rows=%d audit=%d", rows, shreds)
	}
}

func TestRetentionFailedCommitDoesNotBlockLaterDevice(t *testing.T) {
	t.Parallel()
	f := newRepairFixture(t)
	other := *f
	other.device, other.enrolment = f.device+"-later", uuid.New()
	f.addDevice(other.device, other.enrolment)
	for _, item := range []*repairFixture{f, &other} {
		item.first("ABCD-EFGH-IJKL-MNOP-QRST-UVWX")
	}
	pool := f.h.ApplicationPool()
	if _, err := pool.Exec(f.ctx, `UPDATE mdm_filevault_status SET retained_after_unenrolment_since=clock_timestamp()-interval '91 days' WHERE device_channel_id IN ($1,$2)`, f.device, other.device); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(f.ctx, `UPDATE mdm_enrolments SET enabled=false,checked_out=true,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id IN ($1,$2)`, f.enrolment, other.enrolment); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `CREATE FUNCTION fail_first_retention() RETURNS trigger LANGUAGE plpgsql AS $$
	BEGIN RAISE EXCEPTION 'failed retention commit'; END $$;
	CREATE CONSTRAINT TRIGGER fail_first_retention AFTER DELETE ON mdm_filevault_prk_escrow
	DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (OLD.device_channel_id NOT LIKE '%-later') EXECUTE FUNCTION fail_first_retention()`); err != nil {
		t.Fatal(err)
	}
	count, err := SweepRetiredPRKs(f.ctx, pool, time.Now().UTC(), 10)
	const remaining = `SELECT count(*) FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1`
	if err == nil || count != 1 || f.count(remaining, f.device) != 1 || f.count(remaining, other.device) != 0 {
		t.Fatalf("committed shreds=%d, failed device remaining=%d, later remaining=%d, err=%v", count, f.count(remaining, f.device), f.count(remaining, other.device), err)
	}
}
