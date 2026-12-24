package filevault

import (
	"errors"
	"fmt"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestMissingStatusAnomalyResolutionRefusesWithoutCustodyEffects(t *testing.T) {
	t.Parallel()
	f := newRepairFixture(t)
	f.first("ABCD-EFGH-IJKL-MNOP-QRST-UVWX")
	f.first("BCDE-FGHI-JKLM-NOPQ-RSTU-VWXY")
	f.first("CDEF-GHIJ-KLMN-OPQR-STUV-WXYZ")
	anomaly := f.openAnomalyForResolution("third_prk")
	session := uuid.New()
	now := time.Now().UTC()
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',decode(repeat('01',32),'hex'),decode(repeat('02',32),'hex'),$3::timestamptz,$3::timestamptz,$3::timestamptz+interval '1 hour',$3::timestamptz+interval '1 hour')`, session, f.owner, now); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(f.ctx, t, f.h.ApplicationPool(), session)
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `DELETE FROM mdm_filevault_status WHERE device_channel_id=$1`, f.device); err != nil {
		t.Fatal(err)
	}
	for _, fresh := range []bool{true, false} {
		if !fresh {
			if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE sessions SET fresh_at=$2 WHERE id=$1`, session, now.Add(-time.Hour)); err != nil {
				t.Fatal(err)
			}
		}
		result, err := ResolveAnomaly(f.ctx, f.h.ApplicationPool(), f.device, anomaly, f.owner, session, 1, now)
		want := ErrAnomalyNotOpen
		if !fresh {
			want = auth.ErrSessionUnavailable
		}
		if !errors.Is(err, want) || result != (AnomalyResolution{}) {
			t.Errorf("fresh=%t result=%+v err=%v want=%v", fresh, result, err, want)
		}
	}
	var held, active, effects int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1 AND state='held'),(SELECT count(*) FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1 AND state IN ('current','previous')),(SELECT count(*) FROM audit_events WHERE subject_id=$2 AND event_type IN ('mdm.filevault.anomaly-resolved','mdm.filevault.prk-shredded'))`, f.device, fileVaultDeviceSubject(f.device)).Scan(&held, &active, &effects); err != nil || held != 1 || active != 2 || effects != 0 {
		t.Fatalf("held=%d active=%d effects=%d err=%v", held, active, effects, err)
	}
}

func TestResolvingOtherAnomalyKeepsHeld(t *testing.T) {
	t.Parallel()
	f := newRepairFixture(t)
	first := f.anomalyForResolution("unexpected_secret_key")
	f.first("ABCD-EFGH-IJKL-MNOP-QRST-UVWX")
	f.first("BCDE-FGHI-JKLM-NOPQ-RSTU-VWXY")
	f.first("CDEF-GHIJ-KLMN-OPQR-STUV-WXYZ")
	second := f.openAnomalyForResolution("third_prk")
	if second == uuid.Nil {
		t.Fatal("missing third PRK anomaly")
	}
	var held int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1 AND state='held'`, f.device).Scan(&held); err != nil {
		t.Fatal(err)
	}
	if held != 1 {
		t.Fatalf("expected one held row; got %d", held)
	}
	result, err := f.resolveAnomaly(first, held)
	if err != nil {
		t.Fatal(err)
	}
	if result.Shredded != 0 || result.HeldCount != 1 || result.OpenCount != 1 {
		t.Fatalf("first resolution %+v", result)
	}
	result, err = f.resolveAnomaly(second, held)
	if err != nil {
		t.Fatal(err)
	}
	if result.Shredded != 1 || result.OpenCount != 0 {
		t.Fatalf("last resolution %+v", result)
	}
	f.assertResolutionRows(1, 0, 2)
}

func TestAnomalyResolutionShredsHeldOnly(t *testing.T) {
	t.Parallel()
	f := newRepairFixture(t)
	f.first("ABCD-EFGH-IJKL-MNOP-QRST-UVWX")
	f.first("BCDE-FGHI-JKLM-NOPQ-RSTU-VWXY")
	f.first("CDEF-GHIJ-KLMN-OPQR-STUV-WXYZ")
	anomaly := f.openAnomalyForResolution("third_prk")
	if anomaly == uuid.Nil {
		t.Fatal("missing third PRK anomaly")
	}
	result, err := f.resolveAnomaly(anomaly, 1)
	if err != nil {
		t.Fatal(err)
	}
	if result.Shredded != 1 || result.HeldCount != 1 {
		t.Fatalf("resolution %+v", result)
	}
	f.assertResolutionRows(1, 0, 2)
}

func (f *repairFixture) resolveAnomaly(anomaly uuid.UUID, held int) (AnomalyResolution, error) {
	tx, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		return AnomalyResolution{}, err
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	result, err := resolveAnomalyTx(f.ctx, tx, f.device, anomaly, f.owner, held, time.Now().UTC())
	if err != nil {
		return result, err
	}
	return result, tx.Commit(f.ctx)
}

func (f *repairFixture) anomalyForResolution(reason string) uuid.UUID {
	f.t.Helper()
	id := uuid.New()
	_, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO audit_events(id,event_type,subject_id,occurred_at,data) VALUES($1,'mdm.filevault.escrow-anomaly',$2,clock_timestamp(),$3::jsonb)`, id, fileVaultDeviceSubject(f.device), fmt.Sprintf(`{"schemaVersion":1,"reason":%q}`, reason))
	if err != nil {
		f.t.Fatal(err)
	}
	return id
}
func (f *repairFixture) openAnomalyForResolution(reason string) uuid.UUID {
	f.t.Helper()
	var id uuid.UUID
	err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT id FROM audit_events WHERE subject_id=$1 AND event_type='mdm.filevault.escrow-anomaly' AND data->>'reason'=$2 ORDER BY occurred_at DESC LIMIT 1`, fileVaultDeviceSubject(f.device), reason).Scan(&id)
	if err != nil {
		f.t.Fatal(err)
	}
	return id
}
func (f *repairFixture) assertResolutionRows(shreds, held, active int) {
	f.t.Helper()
	var gotShreds, gotHeld, gotActive int
	var open bool
	var state string
	err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM audit_events WHERE subject_id=$1 AND event_type='mdm.filevault.prk-shredded' AND data->>'reason'='anomaly_resolved'),(SELECT count(*) FROM mdm_filevault_prk_escrow WHERE device_channel_id=$2 AND state='held'),(SELECT count(*) FROM mdm_filevault_prk_escrow WHERE device_channel_id=$2 AND state IN ('current','previous')),(SELECT anomaly_open FROM mdm_filevault_status WHERE device_channel_id=$2),(SELECT state FROM mdm_filevault_status WHERE device_channel_id=$2)`, fileVaultDeviceSubject(f.device), f.device).Scan(&gotShreds, &gotHeld, &gotActive, &open, &state)
	if err != nil {
		f.t.Fatal(err)
	}
	if gotShreds != shreds || gotHeld != held || gotActive != active || open || state != "not_targeted" {
		f.t.Fatalf("shreds=%d held=%d active=%d open=%t", gotShreds, gotHeld, gotActive, open)
	}
}
