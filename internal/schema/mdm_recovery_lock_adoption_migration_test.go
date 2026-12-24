package schema_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

// The Recovery Lock retirement and adoption step (BMC-0443) starts at the
// exact preceding schema, keeps every Recovery Lock audit fact the
// predecessor admitted, and widens the closed vocabulary only by the adopt
// operation, the superseded outcome and the retiring reveal state. The step is
// found by the constraint it adds, so the test survives renumbering.
func TestMDMRecoveryLockAdoptionMigrationUpgradesToTheFreshSchema(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if bytes.Contains(step.SQL, []byte("ADD CONSTRAINT mdm_recovery_lock_custody_adopt_check")) {
			index = i
			break
		}
	}
	if index < 1 {
		t.Fatal("no immutable predecessor precedes the Recovery Lock adoption step")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	if prior.HexDigest() != current.Steps[index-1].ToDigest || current.Steps[index].FromDigest != prior.HexDigest() || target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("the Recovery Lock adoption step predecessor is not the exact preceding schema")
	}
	if !bytes.Contains(prior.SQL, []byte("CREATE TABLE mdm_recovery_lock_custody")) || bytes.Contains(prior.SQL, []byte("mdm_recovery_lock_custody_adopt_check")) {
		t.Fatal("the step is not the Recovery Lock adoption step")
	}

	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO audit_events (event_type, occurred_at) VALUES ('foundation.started', clock_timestamp())`); err != nil {
		t.Fatal(err)
	}
	pool := h.MigrationPool()
	userID, subject := uuid.New(), uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, role, state) VALUES ($1, 'owner', 'active')`, userID); err != nil {
		t.Fatal(err)
	}
	insert := func(event, data string, actor any) error {
		_, err := pool.Exec(ctx, `INSERT INTO audit_events (event_type, actor_user_id, subject_id, occurred_at, data) VALUES ($1, $2, $3, clock_timestamp(), $4::jsonb)`, event, actor, subject, data)
		return err
	}
	credential, command := uuid.NewString(), uuid.NewString()
	kept := `{"schemaVersion":1,"credentialId":"` + credential + `","operation":"clear","outcome":"cleared"}`
	if err := insert("mdm.recovery-lock.change-resolved", kept, nil); err != nil {
		t.Fatalf("the predecessor refused a Recovery Lock fact: %v", err)
	}
	adopted := `{"schemaVersion":1,"credentialId":"` + credential + `","operation":"adopt","commandUuid":"` + command + `"}`
	if insert("mdm.recovery-lock.change-requested", adopted, userID) == nil {
		t.Fatal("the predecessor already admits the adopt operation")
	}
	fpApply(ctx, t, h, target)
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatalf("upgraded catalog differs from fresh schema\n got: %x\nwant: %x", got, fresh)
	}
	for name, accepted := range map[string]error{
		"adopt requested":     insert("mdm.recovery-lock.change-requested", adopted, userID),
		"adopt resolved":      insert("mdm.recovery-lock.change-resolved", `{"schemaVersion":1,"credentialId":"`+credential+`","operation":"adopt","outcome":"failed"}`, nil),
		"retirement resolved": insert("mdm.recovery-lock.change-resolved", `{"schemaVersion":1,"credentialId":"`+credential+`","operation":"rotate","outcome":"superseded"}`, nil),
		"retiring revealed":   insert("mdm.recovery-lock.password-revealed", `{"schemaVersion":1,"credentialId":"`+credential+`","credentialState":"retiring","generationCurrent":true,"reasonCode":"device_recovery","stepUp":"fresh-native-owner"}`, userID),
	} {
		if accepted != nil {
			t.Errorf("%s refused: %v", name, accepted)
		}
	}
	for name, refused := range map[string]error{
		"password key":        insert("mdm.recovery-lock.change-requested", `{"schemaVersion":1,"credentialId":"`+credential+`","operation":"adopt","commandUuid":"`+command+`","password":"x"}`, userID),
		"unknown operation":   insert("mdm.recovery-lock.change-requested", `{"schemaVersion":1,"credentialId":"`+credential+`","operation":"erase","commandUuid":"`+command+`"}`, userID),
		"adopt without actor": insert("mdm.recovery-lock.change-requested", adopted, nil),
		"verify outcome":      insert("mdm.recovery-lock.change-resolved", `{"schemaVersion":1,"credentialId":"`+credential+`","operation":"verify","outcome":"current"}`, nil),
		"unknown outcome":     insert("mdm.recovery-lock.change-resolved", `{"schemaVersion":1,"credentialId":"`+credential+`","operation":"adopt","outcome":"retiring"}`, nil),
		"superseded reveal":   insert("mdm.recovery-lock.password-revealed", `{"schemaVersion":1,"credentialId":"`+credential+`","credentialState":"superseded","generationCurrent":true,"reasonCode":"other","stepUp":"fresh-native-owner"}`, userID),
	} {
		if refused == nil {
			t.Errorf("%s accepted", name)
		}
	}
	var rows int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type = 'foundation.started' OR (event_type = 'mdm.recovery-lock.change-resolved' AND data = $1::jsonb)`, kept).Scan(&rows); err != nil || rows != 2 {
		t.Fatalf("prior audit rows = %d, %v", rows, err)
	}
}
