package schema_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

// The Recovery Lock custody step starts at the exact preceding schema, adds
// the custody table and the VerifyRecoveryLock sealed-body constraint, and
// wraps the central audit constraints for the three mdm.recovery-lock.*
// facts. The step is found by the constraint it adds, so the test survives the
// renumbering a composition does.
func TestMDMRecoveryLockCustodyMigrationUpgradesToTheFreshSchema(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if bytes.Contains(step.SQL, []byte("ADD CONSTRAINT audit_events_mdm_recovery_lock_check")) {
			index = i
			break
		}
	}
	if index < 1 {
		t.Fatal("no immutable predecessor precedes the Recovery Lock custody step")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	if prior.HexDigest() != current.Steps[index-1].ToDigest || current.Steps[index].FromDigest != prior.HexDigest() || target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("the Recovery Lock custody step predecessor is not the exact preceding schema")
	}
	if bytes.Contains(prior.SQL, []byte("mdm_recovery_lock_custody")) || !bytes.Contains(target.SQL, []byte("CREATE TABLE mdm_recovery_lock_custody")) {
		t.Fatal("the step is not the Recovery Lock custody step")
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
	requested := `{"schemaVersion":1,"credentialId":"` + credential + `","operation":"rotate","commandUuid":"` + command + `"}`
	if insert("mdm.recovery-lock.change-requested", requested, userID) == nil {
		t.Fatal("the predecessor already admits the Recovery Lock fact")
	}
	fpApply(ctx, t, h, target)
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatalf("upgraded catalog differs from fresh schema\n got: %x\nwant: %x", got, fresh)
	}
	for name, accepted := range map[string]error{
		"requested": insert("mdm.recovery-lock.change-requested", requested, userID),
		"verify":    insert("mdm.recovery-lock.change-requested", `{"schemaVersion":1,"credentialId":"`+credential+`","operation":"verify","commandUuid":"`+command+`"}`, userID),
		"resolved":  insert("mdm.recovery-lock.change-resolved", `{"schemaVersion":1,"credentialId":"`+credential+`","operation":"set","outcome":"uncertain"}`, nil),
		"revealed":  insert("mdm.recovery-lock.password-revealed", `{"schemaVersion":1,"credentialId":"`+credential+`","credentialState":"current","generationCurrent":false,"reasonCode":"device_recovery","stepUp":"fresh-native-owner"}`, userID),
	} {
		if accepted != nil {
			t.Errorf("%s refused: %v", name, accepted)
		}
	}
	for name, refused := range map[string]error{
		"password key":      insert("mdm.recovery-lock.change-requested", `{"schemaVersion":1,"credentialId":"`+credential+`","operation":"set","commandUuid":"`+command+`","password":"x"}`, userID),
		"unknown operation": insert("mdm.recovery-lock.change-requested", `{"schemaVersion":1,"credentialId":"`+credential+`","operation":"erase","commandUuid":"`+command+`"}`, userID),
		"no actor":          insert("mdm.recovery-lock.change-requested", requested, nil),
		"resolved by user":  insert("mdm.recovery-lock.change-resolved", `{"schemaVersion":1,"credentialId":"`+credential+`","operation":"set","outcome":"current"}`, userID),
		"verify outcome":    insert("mdm.recovery-lock.change-resolved", `{"schemaVersion":1,"credentialId":"`+credential+`","operation":"verify","outcome":"current"}`, nil),
		"free reason":       insert("mdm.recovery-lock.password-revealed", `{"schemaVersion":1,"credentialId":"`+credential+`","credentialState":"current","generationCurrent":true,"reasonCode":"because","stepUp":"fresh-native-owner"}`, userID),
		"failed reveal":     insert("mdm.recovery-lock.password-revealed", `{"schemaVersion":1,"credentialId":"`+credential+`","credentialState":"failed","generationCurrent":true,"reasonCode":"other","stepUp":"fresh-native-owner"}`, userID),
		"bad credential":    insert("mdm.recovery-lock.change-resolved", `{"schemaVersion":1,"credentialId":"x","operation":"set","outcome":"current"}`, nil),
	} {
		if refused == nil {
			t.Errorf("%s accepted", name)
		}
	}
	var kept int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type = 'foundation.started'`).Scan(&kept); err != nil || kept != 1 {
		t.Fatalf("prior audit rows = %d, %v", kept, err)
	}
}
