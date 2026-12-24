package schema_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

// 110 starts at the exact 109 schema, widens the credential expiry alarm
// kinds to the TLS chain and adds the single current TLS chain observation.
// It keeps existing claims, matches a fresh install, admits one observation
// row only, and grants no DELETE.
func TestTLSChainExpiryAlarmMigration110ExtendsExact109(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if step.ID == "110" {
			index = i
			break
		}
	}
	if index < 1 || current.Steps[index-1].ID != "109" {
		t.Fatal("110 requires immutable 109 immediately before it")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	const predecessor = "3f4a19c8b830da707acf068a67b337b18aa64831e8f3e56caf1f79cfe1886027"
	if prior.HexDigest() != predecessor || current.Steps[index-1].ToDigest != predecessor || current.Steps[index].FromDigest != predecessor || target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("110 predecessor is not the exact 109 schema")
	}
	if bytes.Contains(prior.SQL, []byte("mdm_tls_chain_observations")) || !bytes.Contains(target.SQL, []byte("CREATE TABLE mdm_tls_chain_observations")) {
		t.Fatal("110 is not the TLS chain expiry alarm step")
	}
	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	app := h.ApplicationPool()
	expiry := time.Date(2031, time.June, 1, 12, 0, 0, 0, time.UTC)
	if _, err = app.Exec(ctx, `INSERT INTO mdm_credential_expiry_alarms(id,credential_kind,expires_at,alarm_window,recorded_at) VALUES($1,'ade-token',$2,'30d',clock_timestamp())`, uuid.New(), expiry); err != nil {
		t.Fatal(err)
	}
	if _, err = app.Exec(ctx, `INSERT INTO mdm_credential_expiry_alarms(id,credential_kind,expires_at,alarm_window,recorded_at) VALUES($1,'tls-chain',$2,'30d',clock_timestamp())`, uuid.New(), expiry); err == nil {
		t.Fatal("109 already admits a TLS chain claim")
	}
	// The 109 claim row is carried through 110 on the same database.
	fpApply(ctx, t, h, target)
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("migrated 110 catalog differs from a fresh install")
	}
	app = h.ApplicationPool()
	var carried int
	if err = app.QueryRow(ctx, `SELECT count(*) FROM mdm_credential_expiry_alarms WHERE credential_kind='ade-token' AND expires_at=$1 AND alarm_window='30d'`, expiry).Scan(&carried); err != nil || carried != 1 {
		t.Fatalf("109 claim carried=%d err=%v, want 1", carried, err)
	}
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_credential_expiry_alarms(id,credential_kind,expires_at,alarm_window,recorded_at) VALUES($1,'tls-chain',$2,'30d',clock_timestamp())`, []any{uuid.New(), expiry}},
		{`INSERT INTO mdm_credential_expiry_alarms(id,credential_kind,expires_at,alarm_window,recorded_at) VALUES($1,'push-certificate',$2,'30d',clock_timestamp())`, []any{uuid.New(), expiry}},
		{`INSERT INTO mdm_tls_chain_observations(expires_at,observed_at) VALUES($1,clock_timestamp())`, []any{expiry}},
		{`UPDATE mdm_tls_chain_observations SET expires_at=$1`, []any{expiry.Add(time.Hour)}},
	} {
		if _, err = app.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatalf("%q: %v", statement.sql, err)
		}
	}
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_credential_expiry_alarms(id,credential_kind,expires_at,alarm_window,recorded_at) VALUES($1,'apps-and-books-token',$2,'30d',clock_timestamp())`, []any{uuid.New(), expiry}},
		{`INSERT INTO mdm_tls_chain_observations(singleton,expires_at,observed_at) VALUES(false,$1,clock_timestamp())`, []any{expiry}},
		{`INSERT INTO mdm_tls_chain_observations(expires_at,observed_at) VALUES($1,clock_timestamp())`, []any{expiry}},
		{`INSERT INTO mdm_tls_chain_observations(expires_at,observed_at) VALUES('infinity',clock_timestamp())`, nil},
		{`UPDATE mdm_tls_chain_observations SET singleton=false`, nil},
		{`DELETE FROM mdm_tls_chain_observations`, nil},
		{`DELETE FROM mdm_credential_expiry_alarms`, nil},
	} {
		if _, err = app.Exec(ctx, statement.sql, statement.args...); err == nil {
			t.Fatalf("application role may run %q", statement.sql)
		}
	}
	var claims int
	if err = app.QueryRow(ctx, `SELECT count(*) FROM mdm_credential_expiry_alarms`).Scan(&claims); err != nil || claims != 3 {
		t.Fatalf("claims=%d err=%v, want 3", claims, err)
	}
}
