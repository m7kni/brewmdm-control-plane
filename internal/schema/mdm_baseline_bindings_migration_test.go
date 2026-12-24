package schema_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

// 086 starts at the exact 085 schema and adds the sealed tenant binding
// revision table and wraps the central audit_events constraints for the four
// mdm.baseline.* facts. The application role gets SELECT and INSERT only, so a
// stored revision can never be rewritten.
func TestMDMBaselineBindingsMigration086AddsSealedRevisionsAndAuditVocabulary(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if step.ID == "086" {
			index = i
			break
		}
	}
	if index < 1 || current.Steps[index-1].ID != "085" {
		t.Fatal("086 requires immutable 085 immediately before it")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	if prior.HexDigest() != current.Steps[index-1].ToDigest || current.Steps[index].FromDigest != prior.HexDigest() || target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("086 predecessor is not the exact 085 schema")
	}
	if bytes.Contains(prior.SQL, []byte("mdm_baseline_binding_revisions")) || !bytes.Contains(target.SQL, []byte("CREATE TABLE mdm_baseline_binding_revisions")) {
		t.Fatal("086 is not the baseline binding step")
	}

	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	var present bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT to_regclass('public.mdm_baseline_binding_revisions') IS NOT NULL OR to_regclass('public.mdm_baseline_audit_events') IS NOT NULL`).Scan(&present); err != nil || present {
		t.Fatalf("085 already has the baseline tables: %v, %v", present, err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO audit_events (event_type, occurred_at) VALUES ('foundation.started', clock_timestamp())`); err != nil {
		t.Fatal(err)
	}
	fpApply(ctx, t, h, target)
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatalf("upgraded catalog differs from fresh schema\n got: %x\nwant: %x", got, fresh)
	}
	// The prior vocabulary is wrapped verbatim: it still passes, the new facts pass,
	// and an unlisted baseline event does not.
	pool := h.MigrationPool()
	userID := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, role, state) VALUES ($1, 'owner', 'active')`, userID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO audit_events (event_type, actor_user_id, occurred_at, data) VALUES ('mdm.baseline.binding-saved', $1, clock_timestamp(), '{"schemaVersion":1,"bindingRevision":1}'::jsonb)`, userID); err != nil {
		t.Fatalf("new baseline fact refused: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO audit_events (event_type, actor_user_id, occurred_at, data) VALUES ('mdm.baseline.binding-saved', $1, clock_timestamp(), '{"schemaVersion":1,"bindingRevision":1,"value":"x"}'::jsonb)`, userID); err == nil {
		t.Fatal("baseline fact with an extra key accepted")
	}
	if _, err := pool.Exec(ctx, `INSERT INTO audit_events (event_type, occurred_at) VALUES ('mdm.baseline.unlisted', clock_timestamp())`); err == nil {
		t.Fatal("unlisted baseline event accepted")
	}
	var kept int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type = 'foundation.started'`).Scan(&kept); err != nil || kept != 1 {
		t.Fatalf("prior audit rows = %d, %v", kept, err)
	}
	for _, table := range []string{"mdm_baseline_binding_revisions"} {
		var selectOK, insertOK, updateOK, deleteOK, publicOK bool
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT has_table_privilege('brewmdm_app',$1,'SELECT'), has_table_privilege('brewmdm_app',$1,'INSERT'), has_table_privilege('brewmdm_app',$1,'UPDATE'), has_table_privilege('brewmdm_app',$1,'DELETE'), has_table_privilege('public',$1,'SELECT')`, table).Scan(&selectOK, &insertOK, &updateOK, &deleteOK, &publicOK); err != nil {
			t.Fatal(err)
		}
		if !selectOK || !insertOK || updateOK || deleteOK || publicOK {
			t.Errorf("%s privileges select=%v insert=%v update=%v delete=%v public=%v", table, selectOK, insertOK, updateOK, deleteOK, publicOK)
		}
	}
}
