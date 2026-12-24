package layercompose

import (
	"context"
	"testing"
)

// BMC-0385: saving a FileVault document as an exclusion through the editor
// (the production layer adapter) clears its rotation schedule in the save,
// reports no interval and audits the clearing as the saving Owner.
func TestFileVaultExclusionSaveClearsTheRotationSchedule(t *testing.T) {
	t.Parallel()
	h, service, _, _, _, _, request, first, owner := fileVaultLayerFixture(t)
	ctx := context.Background()
	months := 6
	if _, err := service.SetFileVaultRotationSchedule(ctx, owner, first.Document.ID, &months); err != nil {
		t.Fatal(err)
	}
	request.DocumentID = first.Document.ID
	request.Payload = []byte(`{"mode":"exclude","location":"IT"}`)
	excluded, err := service.SaveFileVaultEditor(ctx, owner, request, "filevault-exclude-clears-schedule")
	if err != nil {
		t.Fatalf("exclusion save: %v", err)
	}
	if excluded.Document.RotationIntervalMonths != nil {
		t.Fatalf("excluded document still reports interval %d", *excluded.Document.RotationIntervalMonths)
	}
	var rows, cleared int
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_filevault_rotation_schedules WHERE document_id::text=$1),(SELECT count(*) FROM audit_events WHERE event_type='mdm.filevault.rotation-schedule-set' AND actor_user_id::text=$2 AND data->>'documentId'=$1 AND data->'intervalMonths'='null'::jsonb)`, first.Document.ID, owner.UserID).Scan(&rows, &cleared); err != nil {
		t.Fatal(err)
	}
	if rows != 0 || cleared != 1 {
		t.Fatalf("after the exclusion save schedule rows=%d clearing facts=%d, want 0 and 1", rows, cleared)
	}
	read, err := service.GetFileVaultEditor(ctx, owner, first.Document.ID)
	if err != nil || read.RotationIntervalMonths != nil {
		t.Fatalf("read after exclusion %+v err=%v", read.RotationIntervalMonths, err)
	}
}
