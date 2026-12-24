package auth

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"io"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	migrations "github.com/m7kni/brewmdm-control-plane/db/migrations"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestSignInSummaryMigrationUsesLatestGeneralCreationNotActivity(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := testdb.StartEmpty(t)
	current, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	stepIndex := -1
	for i, candidate := range current.Steps {
		if candidate.ID == "034" {
			stepIndex = i
			break
		}
	}
	if stepIndex < 0 {
		t.Fatal("sign-in summary migration 034 is missing")
	}
	step := current.Steps[stepIndex]
	raw, err := fs.ReadFile(migrations.Files, "snapshots/"+step.FromDigest+".sql.gz")
	if err != nil {
		t.Fatal(err)
	}
	reader, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	sql, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = reader.Close(); err != nil {
		t.Fatal(err)
	}
	prior := appschema.Source{SQL: sql, Digest: sha256.Sum256(sql)}
	if prior.HexDigest() != step.FromDigest {
		t.Fatal("snapshot digest mismatch")
	}
	prefix := fstest.MapFS{}
	entries, err := fs.ReadDir(migrations.Files, ".")
	if err != nil {
		t.Fatal(err)
	}
	earlierSteps := make(map[string]bool, stepIndex)
	for _, earlier := range current.Steps[:stepIndex] {
		earlierSteps[earlier.ID] = true
	}
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".sql") && earlierSteps[strings.SplitN(entry.Name(), "_", 2)[0]] {
			data, readErr := fs.ReadFile(migrations.Files, entry.Name())
			if readErr != nil {
				t.Fatal(readErr)
			}
			prefix[entry.Name()] = &fstest.MapFile{Data: data}
		}
	}
	prior, err = appschema.WithMigrations(prior, prefix)
	if err != nil {
		t.Fatal(err)
	}
	if err = appschema.Apply(ctx, h.MigrationPool(), prior); err != nil {
		t.Fatal(err)
	}
	user := uuid.New()
	credential := uuid.New()
	known, unknown, recovery := uuid.New(), uuid.New(), uuid.New()
	if _, err = h.ApplicationPool().Exec(ctx, `INSERT INTO users(id,role,state) VALUES($1,'owner','active');`, user); err != nil {
		t.Fatal(err)
	}
	if _, err = h.ApplicationPool().Exec(ctx, `INSERT INTO user_credentials(id,user_id,credential_kind,credential_id,public_key,native_owner) VALUES($1,$2,'passkey',$3,$4,true)`, credential, user, []byte("credential"), []byte("key")); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i, row := range []struct {
		id    uuid.UUID
		scope string
		bound any
	}{{known, "general", credential}, {unknown, "general", nil}, {recovery, "recovery", nil}} {
		token, csrf := secretDigest("token", []byte(row.id.String())), secretDigest("csrf", []byte(row.id.String()))
		if _, err = h.ApplicationPool().Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,created_at,last_seen_at,fresh_at,idle_expires_at,absolute_expires_at,fresh_credential_id,revoked_at) VALUES($1,$2,$3,$4,$5,$6,clock_timestamp(),clock_timestamp(),'infinity','infinity',$7,clock_timestamp())`, row.id, user, row.scope, token[:], csrf[:], at.Add(time.Duration(i)*time.Hour), row.bound); err != nil {
			t.Fatal(err)
		}
	}
	// Stop at 034: a later step refuses a database that holds a local credential.
	if err = appschema.Apply(ctx, h.MigrationPool(), fingerprinttest.SnapshotSource(t, current, stepIndex+1)); err != nil {
		t.Fatal(err)
	}
	var source uuid.UUID
	var method *string
	var signedAt time.Time
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT session_id,method,signed_in_at FROM auth_user_sign_in_summaries WHERE user_id=$1`, user).Scan(&source, &method, &signedAt); err != nil || source != unknown || method != nil || !signedAt.Equal(at.Add(time.Hour)) {
		t.Fatalf("backfill source=%s method=%v at=%v err=%v", source, method, signedAt, err)
	}
}
