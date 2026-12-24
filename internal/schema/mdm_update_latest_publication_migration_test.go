package schema_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

// The enforce-latest publication step (BMC-0404 AC3, BMC-0440) starts at the
// exact preceding schema. It flips the major_upgrades default to include
// without touching a stored row, adds the group link table as a cohort source,
// and admits mdm.update-latest.major-withdrawn as a closed fact. The step is
// found by the constraint it adds, so the test survives renumbering.
func TestMDMUpdateLatestPublicationMigrationFromExactPredecessor(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if bytes.Contains(step.SQL, []byte("ADD CONSTRAINT audit_events_mdm_update_latest_withdrawal_check")) {
			index = i
			break
		}
	}
	if index < 1 {
		t.Fatal("no immutable predecessor precedes the enforce-latest publication step")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	if prior.HexDigest() != current.Steps[index-1].ToDigest || current.Steps[index].FromDigest != prior.HexDigest() || target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("the enforce-latest publication step predecessor is not the exact preceding schema")
	}

	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	pool := h.MigrationPool()
	userID := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, role, state) VALUES ($1, 'owner', 'active')`, userID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_update_latest_intents(role,delay_days,deadline_local_time,major_upgrades,intent_revision,set_at)VALUES('server',1,'17:00:00','exclude',1,clock_timestamp())`); err != nil {
		t.Fatal(err)
	}
	insert := func(event, data string, actor any) error {
		_, err := pool.Exec(ctx, `INSERT INTO audit_events (event_type, actor_user_id, occurred_at, data) VALUES ($1, $2, clock_timestamp(), $3::jsonb)`, event, actor, data)
		return err
	}
	device := uuid.NewString()
	withdrawn := `{"schemaVersion":1,"role":"server","groupKey":"28.0.1","deviceIds":["` + device + `"],"resolutionRevision":2}`
	if insert("mdm.update-latest.major-withdrawn", withdrawn, userID) == nil {
		t.Fatal("the predecessor already admits the withdrawal fact")
	}
	fpApply(ctx, t, h, target)
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatalf("upgraded catalog differs from fresh schema\n got: %x\nwant: %x", got, fresh)
	}
	// BMC-0440: the stored exclude row keeps its value; a new row with no mode
	// takes the include default.
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_update_latest_intents(role,delay_days,deadline_local_time,intent_revision,set_at)VALUES('laptop',1,'17:00:00',1,clock_timestamp())`); err != nil {
		t.Fatal(err)
	}
	modes := map[string]string{}
	rows, err := pool.Query(ctx, `SELECT role,major_upgrades FROM mdm_update_latest_intents`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var role, mode string
		if err := rows.Scan(&role, &mode); err != nil {
			t.Fatal(err)
		}
		modes[role] = mode
	}
	rows.Close()
	if modes["server"] != "exclude" || modes["laptop"] != "include" {
		t.Fatalf("major_upgrades after the step = %v", modes)
	}
	if err := insert("mdm.update-latest.major-withdrawn", withdrawn, userID); err != nil {
		t.Fatalf("withdrawal fact refused: %v", err)
	}
	if err := insert("mdm.update-latest.major-withdrawn", `{"schemaVersion":1,"role":"server","groupKey":"26.7.1.2","deviceIds":["`+device+`"],"resolutionRevision":2}`, userID); err != nil {
		t.Fatalf("a four-part stored group key refused: %v", err)
	}
	for name, refused := range map[string]error{
		"extra key":      insert("mdm.update-latest.major-withdrawn", `{"schemaVersion":1,"role":"server","groupKey":"28.0.1","deviceIds":["`+device+`"],"resolutionRevision":2,"reason":"x"}`, userID),
		"no devices":     insert("mdm.update-latest.major-withdrawn", `{"schemaVersion":1,"role":"server","groupKey":"28.0.1","deviceIds":[],"resolutionRevision":2}`, userID),
		"device text":    insert("mdm.update-latest.major-withdrawn", `{"schemaVersion":1,"role":"server","groupKey":"28.0.1","deviceIds":["Sam's Mac"],"resolutionRevision":2}`, userID),
		"device number":  insert("mdm.update-latest.major-withdrawn", `{"schemaVersion":1,"role":"server","groupKey":"28.0.1","deviceIds":[7],"resolutionRevision":2}`, userID),
		"bad key":        insert("mdm.update-latest.major-withdrawn", `{"schemaVersion":1,"role":"server","groupKey":"latest","deviceIds":["`+device+`"],"resolutionRevision":2}`, userID),
		"zero revision":  insert("mdm.update-latest.major-withdrawn", `{"schemaVersion":1,"role":"server","groupKey":"28.0.1","deviceIds":["`+device+`"],"resolutionRevision":0}`, userID),
		"unknown role":   insert("mdm.update-latest.major-withdrawn", `{"schemaVersion":1,"role":"kiosk","groupKey":"28.0.1","deviceIds":["`+device+`"],"resolutionRevision":2}`, userID),
		"no actor":       insert("mdm.update-latest.major-withdrawn", withdrawn, nil),
		"still unlisted": insert("mdm.update-latest.unlisted", `{"schemaVersion":1}`, userID),
	} {
		if refused == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// The publication fence locks the three new sources.
	var fence string
	if err := pool.QueryRow(ctx, `SELECT prosrc FROM pg_proc WHERE oid='lock_mdm_cohort_sources()'::regprocedure`).Scan(&fence); err != nil {
		t.Fatal(err)
	}
	for _, source := range []string{"public.mdm_update_latest_group_links,", "public.mdm_update_latest_group_resolutions,", "public.mdm_update_latest_intents,"} {
		if !bytes.Contains([]byte(fence), []byte(source)) {
			t.Fatalf("the source fence does not lock %s", source)
		}
	}
	// The link table is a cohort source the application cannot delete from.
	var registered int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_cohort_source_registry WHERE source_name IN ('mdm_update_latest_group_links','mdm_update_latest_group_resolutions','mdm_update_latest_intents')`).Scan(&registered); err != nil || registered != 3 {
		t.Fatalf("registered cohort sources = %d (%v)", registered, err)
	}
	var deletable bool
	if err := pool.QueryRow(ctx, `SELECT has_table_privilege('brewmdm_app','mdm_update_latest_group_links','DELETE')`).Scan(&deletable); err != nil || deletable {
		t.Fatalf("the application can delete links: %v (%v)", deletable, err)
	}
}
