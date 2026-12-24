package schema_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestFileVaultRotationRefusalNotificationMigration112ExtendsExact111(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, s := range current.Steps {
		if s.ID == "112" {
			index = i
			break
		}
	}
	if index < 1 || current.Steps[index-1].ID != "111" {
		t.Fatal("112 must follow immutable 111")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	const predecessor = "073e33236e0df669487429d8c9608ba992363a1b38e8d733a8b6f1d662f71632"
	if prior.HexDigest() != predecessor || current.Steps[index-1].ToDigest != predecessor || current.Steps[index].FromDigest != predecessor || target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("112 is not bound to exact parent 111")
	}
	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	var present bool
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM notification_event_catalogue WHERE event_type='mdm.filevault.rotation-failed')`).Scan(&present); err != nil || present {
		t.Fatal("111 unexpectedly catalogues refusals")
	}
	fact := uuid.New()
	if _, err = h.ApplicationPool().Exec(ctx, `INSERT INTO audit_events(id,event_type,subject_id,occurred_at,data) VALUES($1,'mdm.filevault.rotation-failed',$2,clock_timestamp(),jsonb_build_object('schemaVersion',1,'rotationId',$3::text,'fromGeneration',1,'failure','command_failed'))`, fact, uuid.New(), uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	fpApply(ctx, t, h, target)
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("migrated 112 differs from fresh install")
	}
	var count int
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE id=$1 AND data->>'failure'='command_failed'`, fact).Scan(&count); err != nil || count != 1 {
		t.Fatal("migration lost the existing refusal audit fact")
	}
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM notification_event_catalogue WHERE event_type='mdm.filevault.rotation-failed')`).Scan(&present); err != nil || !present {
		t.Fatal("112 did not catalogue refusals")
	}
}
