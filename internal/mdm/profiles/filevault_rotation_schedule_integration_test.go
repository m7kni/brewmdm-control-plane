package profiles

import (
	"encoding/json"
	"errors"
	"testing"
)

// TestFileVaultRotationScheduleIsOwnerSetOnTheDocument is BMC-0385 AC1: a
// freshly proved Owner sets a rotation interval in months on a FileVault
// document, bounded by the limits file, and clears it; the document read and
// save carry it, and every change writes one value-free audit fact.
func TestFileVaultRotationScheduleIsOwnerSetOnTheDocument(t *testing.T) {
	t.Parallel()
	x := newFirstEpochFixture(t)
	owner := seedProfileOwner(x.ctx, t, x.h)
	enrolment := seedProfileDeliveryTarget(x.ctx, t, x.h)
	saved, err := x.service.SaveFileVaultEditor(x.ctx, owner, firstEpochRequest(enrolment), "filevault-rotation-schedule-create")
	if err != nil {
		t.Fatal(err)
	}
	document := saved.Document.ID
	if saved.Document.RotationIntervalMonths != nil {
		t.Fatalf("a new document has interval %d", *saved.Document.RotationIntervalMonths)
	}
	encoded, err := json.Marshal(saved.Document)
	if err != nil || !json.Valid(encoded) {
		t.Fatal(err)
	}
	var fields map[string]any
	if err = json.Unmarshal(encoded, &fields); err != nil {
		t.Fatal(err)
	}
	if value, ok := fields["rotationIntervalMonths"]; !ok || value != nil {
		t.Fatalf("document JSON %s, want rotationIntervalMonths null", encoded)
	}
	audits := func() int {
		t.Helper()
		var n int
		if err := x.h.ApplicationPool().QueryRow(x.ctx, `SELECT count(*) FROM audit_events WHERE event_type='mdm.filevault.rotation-schedule-set'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	months := func(n int) *int { return &n }

	// Issue #93 AC1: rotation schedule requires fresh operations.create, and only
	// inside the limits file's bounds; an Auditor is refused.
	auditor := seedProfileOwnerWithRole(x.ctx, t, x.h, "auditor")
	if _, err = x.service.SetFileVaultRotationSchedule(x.ctx, auditor, document, months(3)); !errors.Is(err, ErrForbidden) {
		t.Fatalf("auditor set err=%v", err)
	}
	for _, refused := range []int{0, 13, -1} {
		if _, err = x.service.SetFileVaultRotationSchedule(x.ctx, owner, document, months(refused)); !errors.Is(err, ErrInvalidProfile) {
			t.Fatalf("interval %d err=%v", refused, err)
		}
	}
	if _, err = x.service.SetFileVaultRotationSchedule(x.ctx, owner, "00000000-0000-4000-8000-000000000000", months(3)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown document err=%v", err)
	}
	if audits() != 0 {
		t.Fatal("a refused set wrote an audit fact")
	}

	set, err := x.service.SetFileVaultRotationSchedule(x.ctx, owner, document, months(3))
	if err != nil || set.DocumentID != document || set.IntervalMonths == nil || *set.IntervalMonths != 3 {
		t.Fatalf("set %+v err=%v", set, err)
	}
	read, err := x.service.GetFileVaultEditor(x.ctx, owner, document)
	if err != nil || read.RotationIntervalMonths == nil || *read.RotationIntervalMonths != 3 {
		t.Fatalf("read after set %+v err=%v", read.RotationIntervalMonths, err)
	}
	var actor, data string
	if err = x.h.ApplicationPool().QueryRow(x.ctx, `SELECT actor_user_id::text,data::text FROM audit_events WHERE event_type='mdm.filevault.rotation-schedule-set'`).Scan(&actor, &data); err != nil {
		t.Fatal(err)
	}
	if actor != owner.UserID || data != `{"documentId": "`+document+`", "schemaVersion": 1, "intervalMonths": 3}` {
		t.Fatalf("schedule-set audit actor=%s data=%s", actor, data)
	}
	// The same interval again changes nothing.
	if _, err = x.service.SetFileVaultRotationSchedule(x.ctx, owner, document, months(3)); err != nil || audits() != 1 {
		t.Fatalf("repeat set err=%v audits=%d", err, audits())
	}
	// A later editor save keeps the schedule and reports it.
	request := firstEpochRequest(enrolment)
	request.DocumentID = document
	request.DisplayName = "FileVault custody renamed"
	resaved, err := x.service.SaveFileVaultEditor(x.ctx, owner, request, "filevault-rotation-schedule-revise")
	if err != nil || resaved.Document.RotationIntervalMonths == nil || *resaved.Document.RotationIntervalMonths != 3 {
		t.Fatalf("revised document %+v err=%v", resaved.Document.RotationIntervalMonths, err)
	}
	if _, err = x.service.SetFileVaultRotationSchedule(x.ctx, owner, document, months(12)); err != nil || audits() != 2 {
		t.Fatalf("change err=%v audits=%d", err, audits())
	}
	cleared, err := x.service.SetFileVaultRotationSchedule(x.ctx, owner, document, nil)
	if err != nil || cleared.IntervalMonths != nil || audits() != 3 {
		t.Fatalf("clear %+v err=%v audits=%d", cleared, err, audits())
	}
	var rows int
	if err = x.h.ApplicationPool().QueryRow(x.ctx, `SELECT count(*) FROM mdm_filevault_rotation_schedules`).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("schedule rows after clear %d err=%v", rows, err)
	}
	if read, err = x.service.GetFileVaultEditor(x.ctx, owner, document); err != nil || read.RotationIntervalMonths != nil {
		t.Fatalf("read after clear %+v err=%v", read.RotationIntervalMonths, err)
	}
	if err = x.h.ApplicationPool().QueryRow(x.ctx, `SELECT data::text FROM audit_events WHERE event_type='mdm.filevault.rotation-schedule-set' ORDER BY occurred_at DESC,id DESC LIMIT 1`).Scan(&data); err != nil || data != `{"documentId": "`+document+`", "schemaVersion": 1, "intervalMonths": null}` {
		t.Fatalf("clear audit %s err=%v", data, err)
	}
}

// Saving a document as an exclusion clears its schedule in the save
// transaction (an exclusion carries none), with the clearing audited as the
// saving Owner; a document without a schedule writes nothing.
func TestFileVaultExclusionClearsTheRotationSchedule(t *testing.T) {
	t.Parallel()
	x := newFirstEpochFixture(t)
	owner := seedProfileOwner(x.ctx, t, x.h)
	enrolment := seedProfileDeliveryTarget(x.ctx, t, x.h)
	saved, err := x.service.SaveFileVaultEditor(x.ctx, owner, firstEpochRequest(enrolment), "filevault-rotation-exclusion-create")
	if err != nil {
		t.Fatal(err)
	}
	document := saved.Document.ID
	months := 6
	if _, err = x.service.SetFileVaultRotationSchedule(x.ctx, owner, document, &months); err != nil {
		t.Fatal(err)
	}
	clearSchedule := func() {
		t.Helper()
		tx, err := x.h.ApplicationPool().Begin(x.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(x.ctx) }()
		if err = clearFileVaultRotationScheduleTx(x.ctx, tx, mustUUID(document), owner); err != nil {
			t.Fatal(err)
		}
		if err = tx.Commit(x.ctx); err != nil {
			t.Fatal(err)
		}
	}
	clearSchedule()
	var rows, cleared int
	if err = x.h.ApplicationPool().QueryRow(x.ctx, `SELECT (SELECT count(*) FROM mdm_filevault_rotation_schedules),(SELECT count(*) FROM audit_events WHERE event_type='mdm.filevault.rotation-schedule-set' AND actor_user_id::text=$1 AND data->'intervalMonths'='null'::jsonb AND data->>'documentId'=$2)`, owner.UserID, document).Scan(&rows, &cleared); err != nil || rows != 0 || cleared != 1 {
		t.Fatalf("after clearing rows=%d cleared facts=%d err=%v", rows, cleared, err)
	}
	clearSchedule()
	if err = x.h.ApplicationPool().QueryRow(x.ctx, `SELECT count(*) FROM audit_events WHERE event_type='mdm.filevault.rotation-schedule-set'`).Scan(&cleared); err != nil || cleared != 2 {
		t.Fatalf("a clear with nothing to clear wrote a fact: %d err=%v", cleared, err)
	}
}
