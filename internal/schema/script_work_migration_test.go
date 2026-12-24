package schema_test

import (
	"bytes"
	"slices"
	"testing"

	"github.com/google/uuid"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

const (
	scriptWorkStep        = "296"
	scriptWorkPredecessor = "7164fd620500a5416a97eab43bc50d268f17b8bf06d9e5222572101ff0cd03a2"
)

// The script work tables start empty, and an attribute script that exists
// already has nobody to run as, so the upgrade cannot sign it.
func TestScriptWorkMigration(t *testing.T) {
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == scriptWorkStep })
	if index < 1 || current.Steps[index].FromDigest != scriptWorkPredecessor {
		t.Fatalf("missing script work transition %s", scriptWorkStep)
	}
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	ctx := t.Context()
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, fingerprinttest.SnapshotSource(t, current, index))
	conn, err := h.AdminPool().Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`SET session_replication_role = replica`,
		`INSERT INTO custom_attribute_scripts(definition_id,revision,script_id,set_id,interpreter,body,interval_seconds,timeout_milliseconds,output_bytes_per_stream,created_at)
			VALUES(gen_random_uuid(),1,gen_random_uuid(),gen_random_uuid(),'zsh','echo 17',3600,1000,1024,now())`,
		`SET session_replication_role = DEFAULT`,
	} {
		if _, err := conn.Exec(ctx, statement); err != nil {
			conn.Release()
			t.Fatal(err)
		}
	}
	conn.Release()

	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Fatal("fresh and upgraded catalogues differ")
	}
	var scripts, unset, documents int
	if err := h.AdminPool().QueryRow(ctx, `SELECT count(*),count(*) FILTER (WHERE run_as IS NULL),(SELECT count(*) FROM script_work_documents) FROM custom_attribute_scripts`).Scan(&scripts, &unset, &documents); err != nil || scripts != 1 || unset != 1 || documents != 0 {
		t.Fatalf("after the upgrade: scripts=%d without a user=%d documents=%d err=%v", scripts, unset, documents, err)
	}
	// The application may expire a run but never rewrite what it reported.
	for column, allowed := range map[string]bool{"stdout_text": true, "expired_at": true, "outcome": false, "exit_code": false, "record_digest": false, "spent": false} {
		var granted bool
		if err := h.AdminPool().QueryRow(ctx, `SELECT has_column_privilege('brewmdm_app','script_work_runs',$1,'UPDATE')`, column).Scan(&granted); err != nil || granted != allowed {
			t.Errorf("application may update %s = %v, want %v (%v)", column, granted, allowed, err)
		}
	}
	if _, err := h.AdminPool().Exec(ctx, `INSERT INTO script_work_devices(device_id) VALUES($1)`, uuid.New()); err == nil {
		t.Error("script work was stored for a Mac that does not exist")
	}
}
