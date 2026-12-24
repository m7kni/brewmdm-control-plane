package schema_test

import (
	"bytes"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

func TestAdvisoryTransitionRetentionUpgradeKeepsLegacyDetectionUnknown(t *testing.T) {
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool {
		return bytes.Contains(step.SQL, []byte("-- Advisory transition retention (#1742)."))
	})
	if index < 0 {
		t.Fatal("the advisory transition retention migration is missing")
	}
	ctx := t.Context()
	h := startEmptyParallel(t)
	predecessor := fingerprinttest.SnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	fingerprinttest.Apply(ctx, t, h, predecessor)
	app := h.ApplicationPool()
	owner, device, refresh := uuid.New(), uuid.New(), uuid.New()
	at := time.Date(2026, time.January, 10, 0, 0, 0, 0, time.UTC)
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, []any{owner}},
		{`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id) VALUES($1,'retention-mac','test','active',$2,$3)`, []any{device, at, owner}},
		{`INSERT INTO advisory_refreshes(id,provider,provider_state,inventory_as_of,provider_as_of,completed_at) VALUES($1,'osv','available',$2,$2,$2)`, []any{refresh, at}},
		{`INSERT INTO advisory_finding_transitions(refresh_id,device_id,kind,tap_key,token,advisory_id,transition_kind,installed_versions,occurred_at) VALUES($1,$2,'formula','homebrew/core','curl','OSV-A','detected','["8.0"]',$3)`, []any{refresh, device, at}},
	} {
		if _, err := app.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	var swept int64
	if err := app.QueryRow(ctx, `SELECT sweep_advisory_finding_transitions($1, 1)`, at.Add(time.Hour)).Scan(&swept); err != nil || swept != 0 {
		t.Fatalf("swept %d legacy open detections: %v", swept, err)
	}
	var known, protected bool
	var occurred time.Time
	if err := app.QueryRow(ctx, `SELECT first_detection_known, transition_retention_protected, occurred_at
		FROM advisory_finding_transitions JOIN advisory_refreshes ON id = refresh_id
		WHERE refresh_id = $1 AND device_id = $2 AND transition_kind = 'detected'`, refresh, device).Scan(&known, &protected, &occurred); err != nil || known || protected || !occurred.Equal(at) {
		t.Fatalf("legacy evidence = known %t, protected %t, occurred %s, error %v", known, protected, occurred, err)
	}
}
