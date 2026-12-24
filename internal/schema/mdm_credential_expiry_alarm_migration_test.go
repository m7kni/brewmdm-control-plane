package schema_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

// 062 starts at the exact 061 schema and adds only the credential expiry
// alarm claims. It backfills nothing, matches a fresh install, keeps one
// claim per (credential, expiry, window), and grants no UPDATE or DELETE.
func TestCredentialExpiryAlarmMigration062ExtendsExact061(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if step.ID == "062" {
			index = i
			break
		}
	}
	if index < 1 || current.Steps[index-1].ID != "061" {
		t.Fatal("062 requires immutable 061 immediately before it")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	const predecessor = "2e91cb9e8b176d28b901a64e8ceedfe288d5aab42ff84d680e142d137f13279e"
	if prior.HexDigest() != predecessor || current.Steps[index-1].ToDigest != predecessor || current.Steps[index].FromDigest != predecessor || target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("062 predecessor is not the exact 061 schema")
	}
	if bytes.Contains(prior.SQL, []byte("mdm_credential_expiry_alarms")) || !bytes.Contains(target.SQL, []byte("CREATE TABLE mdm_credential_expiry_alarms")) {
		t.Fatal("062 is not the credential expiry alarm step")
	}
	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	fpApply(ctx, t, h, target)
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("migrated 062 catalog differs from a fresh install")
	}
	app := h.ApplicationPool()
	var claims int
	if err = app.QueryRow(ctx, `SELECT count(*) FROM mdm_credential_expiry_alarms`).Scan(&claims); err != nil || claims != 0 {
		t.Fatalf("062 backfilled claims=%d err=%v", claims, err)
	}
	expiry := time.Date(2031, time.June, 1, 12, 0, 0, 0, time.UTC)
	if _, err = app.Exec(ctx, `INSERT INTO mdm_credential_expiry_alarms(id,credential_kind,expires_at,alarm_window,recorded_at) VALUES($1,'ade-token',$2,'30d',clock_timestamp())`, uuid.New(), expiry); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_credential_expiry_alarms(id,credential_kind,expires_at,alarm_window,recorded_at) VALUES($1,'ade-token',$2,'30d',clock_timestamp())`, []any{uuid.New(), expiry}},
		{`INSERT INTO mdm_credential_expiry_alarms(id,credential_kind,expires_at,alarm_window,recorded_at) VALUES($1,'apps-and-books-token',$2,'30d',clock_timestamp())`, []any{uuid.New(), expiry}},
		{`INSERT INTO mdm_credential_expiry_alarms(id,credential_kind,expires_at,alarm_window,recorded_at) VALUES($1,'ade-token',$2,'45d',clock_timestamp())`, []any{uuid.New(), expiry}},
		{`INSERT INTO mdm_credential_expiry_alarms(id,credential_kind,expires_at,alarm_window,recorded_at) VALUES($1,'ade-token','infinity','7d',clock_timestamp())`, []any{uuid.New()}},
		{`UPDATE mdm_credential_expiry_alarms SET alarm_window='7d'`, nil},
		{`DELETE FROM mdm_credential_expiry_alarms`, nil},
	} {
		if _, err = app.Exec(ctx, statement.sql, statement.args...); err == nil {
			t.Fatalf("application role may run %q", statement.sql)
		}
	}
}
