package ade

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/db/migrations"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func onboardingSchema206(t *testing.T, current appschema.Source) appschema.Source {
	t.Helper()
	const predecessor = "51b8d9da330de98b47549a10ad389ec60e39d739894c3ea4a97cb7a84542ca19"
	if len(current.Steps) < 207 || current.Steps[205].ToDigest != predecessor || current.Steps[206].FromDigest != predecessor {
		t.Fatal("207 is not chained to landed 206")
	}
	compressed, err := migrations.Files.ReadFile("snapshots/" + predecessor + ".sql.gz")
	if err != nil {
		t.Fatal(err)
	}
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		t.Fatal(err)
	}
	priorSQL, err := io.ReadAll(reader)
	if closeErr := reader.Close(); err != nil || closeErr != nil {
		t.Fatal("read predecessor SQL", err, closeErr)
	}
	prior := appschema.Source{SQL: priorSQL, Digest: sha256.Sum256(priorSQL), Steps: current.Steps[:206]}
	if prior.HexDigest() != predecessor {
		t.Fatal("206 snapshot digest differs from the landed digest")
	}
	return prior
}

func TestADEOnboardingDebitMigration207Admission(t *testing.T) {
	t.Parallel()
	const fragment = "000000001615_ade_onboarding_key_debits.sql"
	current, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	prior := onboardingSchema206(t, current)
	priorSQL := prior.SQL
	fragmentSQL, err := os.ReadFile("../../../db/schema/" + fragment)
	if err != nil {
		t.Fatal(err)
	}
	nextSQL := bytes.Join([][]byte{priorSQL, []byte("-- brewmdm-schema-fragment: " + fragment + "\n"), fragmentSQL}, nil)
	next := appschema.Source{SQL: nextSQL, Digest: sha256.Sum256(nextSQL), Steps: current.Steps[:207]}
	h := testdb.StartEmpty(t)
	ctx := t.Context()
	if err := appschema.Apply(ctx, h.MigrationPool(), prior); err != nil {
		t.Fatal("apply 206", err)
	}
	pool := h.ApplicationPool()
	insertKey := func() string {
		t.Helper()
		id := uuid.NewString()
		if _, err := pool.Exec(ctx, `INSERT INTO mdm_ade_onboarding_key_custody(key_id,dek_generation,aad_version,nonce,ciphertext,tag,created_at)
			VALUES($1,1,1,decode(repeat('00',12),'hex'),decode('00','hex'),decode(repeat('00',16),'hex'),clock_timestamp())`, id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	retainedKey := insertKey()
	legacyAttempt, legacySession := uuid.NewString(), uuid.NewString()
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_ade_onboarding_attempts(attempt_id,attempt_kind,session_id) VALUES($1,'validate',$2)`, legacyAttempt, legacySession); err != nil {
		t.Fatal("seed unattributed 206 evidence", err)
	}
	if err := appschema.Apply(ctx, h.MigrationPool(), next); err != nil {
		t.Fatal("apply 207", err)
	}
	var retained bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_ade_onboarding_attempts
		WHERE attempt_id=$1 AND session_id=$2 AND attempt_kind='validate' AND validate_key_id IS NULL AND validate_policy IS NULL)`, legacyAttempt, legacySession).Scan(&retained); err != nil || !retained {
		t.Fatal("207 discarded or reassigned unattributed evidence", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_ade_onboarding_attempts(attempt_kind,session_id) VALUES('validate',$1)`, uuid.NewString()); err == nil {
		t.Fatal("207 admitted a new unattributed Validate")
	} else {
		var rejected *pgconn.PgError
		if !errors.As(err, &rejected) || rejected.Code != "23514" || rejected.ConstraintName != "mdm_ade_onboarding_attempts_validate_identity" {
			t.Fatal("new unattributed Validate was refused by the wrong boundary", err)
		}
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_ade_onboarding_attempts(attempt_kind) VALUES('start')`); err != nil {
		t.Fatal("207 refused unkeyed Start", err)
	}
	freshKey := insertKey()
	instance := uuid.NewString()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, tc := range []struct {
		id   string
		want error
	}{{retainedKey, ErrCustodyUnavailable}, {freshKey, nil}} {
		key := onboardingKeyPayload{KeyID: tc.id, InstanceID: instance, CertificateDigest: digest([]byte(tc.id)), PublicKeyDigest: digest([]byte("public:" + tc.id))}
		intent := onboardingIntent{KeyID: key.KeyID, InstanceID: key.InstanceID, CertificateDigest: key.CertificateDigest}
		if err := checkValidationDebitKey(ctx, tx, intent, key); !errors.Is(err, tc.want) {
			t.Fatalf("legacy-at-upgrade admission: want %v, got %v", tc.want, err)
		}
	}
}
