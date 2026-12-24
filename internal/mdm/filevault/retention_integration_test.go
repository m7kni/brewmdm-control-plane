package filevault

import (
	"testing"
	"time"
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
