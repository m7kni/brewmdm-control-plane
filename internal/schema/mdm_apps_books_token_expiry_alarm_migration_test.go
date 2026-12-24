package schema_test

import (
	"bytes"
	"context"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
)

const appsBooksTokenAlarmMigration = "175"

// The Apps and Books token alarm step (#328) only widens the alarm kinds: the
// predecessor refuses an Apps and Books claim, existing claims are carried, the
// upgrade matches a fresh install, and the vocabulary stays closed.
func TestAppsBooksTokenExpiryAlarmMigrationWidensTheAlarmKinds(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(current.Steps, func(s appschema.Step) bool { return s.ID == appsBooksTokenAlarmMigration })
	if index < 1 {
		t.Fatal("missing Apps and Books token alarm migration " + appsBooksTokenAlarmMigration)
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	const insert = `INSERT INTO mdm_credential_expiry_alarms(id,credential_kind,expires_at,alarm_window,recorded_at) VALUES($1,$2,$3,'30d',clock_timestamp())`
	expiry := time.Date(2031, time.June, 1, 12, 0, 0, 0, time.UTC)
	kinds := []string{"push-certificate", "ade-token", "tls-chain", "apple-business-api"}
	app := h.ApplicationPool()
	for _, kind := range kinds {
		if _, err := app.Exec(ctx, insert, uuid.New(), kind, expiry); err != nil {
			t.Fatalf("predecessor %s: %v", kind, err)
		}
	}
	if _, err := app.Exec(ctx, insert, uuid.New(), "apps-and-books-token", expiry); err == nil {
		t.Fatal("the predecessor already admits an Apps and Books token claim")
	}
	fpApply(ctx, t, h, target)
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("migrated catalog differs from a fresh install")
	}
	app = h.ApplicationPool()
	var carried int
	if err := app.QueryRow(ctx, `SELECT count(DISTINCT credential_kind) FROM mdm_credential_expiry_alarms WHERE expires_at=$1`, expiry).Scan(&carried); err != nil || carried != len(kinds) {
		t.Fatalf("carried=%d err=%v, want %d", carried, err, len(kinds))
	}
	for _, kind := range append(kinds, "apps-and-books-token") {
		if _, err := app.Exec(ctx, insert, uuid.New(), kind, expiry.Add(time.Hour)); err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
	}
	for _, kind := range []string{"apps-books-token", ""} {
		if _, err := app.Exec(ctx, insert, uuid.New(), kind, expiry.Add(time.Hour)); err == nil {
			t.Fatalf("kind %q admitted", kind)
		}
	}
	for _, statement := range []string{`UPDATE mdm_credential_expiry_alarms SET alarm_window='7d'`, `DELETE FROM mdm_credential_expiry_alarms`} {
		if _, err := app.Exec(ctx, statement); err == nil {
			t.Fatalf("application role may run %q", statement)
		}
	}
}
