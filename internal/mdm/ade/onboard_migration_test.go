package ade

import (
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"io"
	"io/fs"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// This fixture reconstructs exact040 from 041's immutable predecessor snapshot
// and adds only 041's own fragment. Legacy pre-seeding similarly uses exact038
// from039's predecessor snapshot. Numeric prefixes may admit later reserved
// ordinals, and must not redefine this proof's historical custody.
func onboardingMigrationSchema(t *testing.T, version string) appschema.Source {
	t.Helper()
	if version != "038" && version != "040" && version != "041" {
		t.Fatal("unsupported immutable onboarding schema version")
	}
	priorDigest := "8b956323587b9e32d3377cec7b70fc6ff1558470e383ed0c44a723487647b3eb"
	if version == "038" {
		priorDigest = "55737daae59eabd2b79a1da8ed09f91e8ece17aa26768655bddda05d923b592b"
	}
	const targetDigest = "3bf54823256320ae132bb22bcbbb064d8a8b5070314f3831b49e62d794352ec5"
	compressed, err := fs.ReadFile(os.DirFS("../../../db/migrations"), "snapshots/"+priorDigest+".sql.gz")
	if err != nil {
		t.Fatal(err)
	}
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		t.Fatal(err)
	}
	priorSQL, err := io.ReadAll(reader)
	closeErr := reader.Close()
	if err != nil || closeErr != nil {
		t.Fatal("read immutable predecessor snapshot", err, closeErr)
	}
	files := fstest.MapFS{}
	parts := strings.Split(string(priorSQL), "-- brewmdm-schema-fragment: ")
	if len(parts) < 2 || parts[0] != "" {
		t.Fatal("immutable predecessor snapshot missing canonical fragment headers")
	}
	for _, part := range parts[1:] {
		name, body, ok := strings.Cut(part, "\n")
		if _, duplicate := files[name]; !ok || duplicate {
			t.Fatal("immutable predecessor snapshot has malformed or duplicate fragment")
		}
		files[name] = &fstest.MapFile{Data: []byte(body)}
	}
	source, err := appschema.Build(files)
	if err != nil || source.HexDigest() != priorDigest || !bytes.Equal(source.SQL, priorSQL) {
		t.Fatal("immutable snapshot is not exact canonical predecessor", err)
	}
	if version == "041" {
		const targetFragment = "000000001004_ade_onboarding.sql"
		if _, exists := files[targetFragment]; exists {
			t.Fatal("041 fragment already in040 predecessor")
		}
		fragment, err := fs.ReadFile(os.DirFS("../../../db/schema"), targetFragment)
		if err != nil {
			t.Fatal(err)
		}
		files[targetFragment] = &fstest.MapFile{Data: fragment}
		source, err = appschema.Build(files)
		if err != nil || source.HexDigest() != targetDigest {
			t.Fatal("041 canonical target digest mismatch", err)
		}
	}
	migrationFiles := fstest.MapFS{}
	entries, err := fs.ReadDir(os.DirFS("../../../db/migrations"), ".")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".sql") || name[:3] > version {
			continue
		}
		raw, e := fs.ReadFile(os.DirFS("../../../db/migrations"), name)
		if e != nil {
			t.Fatal(e)
		}
		migrationFiles[name] = &fstest.MapFile{Data: raw}
	}
	source, err = appschema.WithMigrations(source, migrationFiles)
	if err != nil {
		t.Fatal(err)
	}
	return source
}

func TestADEOnboardingMigration041Custody(t *testing.T) {
	t.Parallel()
	prior := onboardingMigrationSchema(t, "040")
	next := onboardingMigrationSchema(t, "041")
	if prior.HexDigest() != "8b956323587b9e32d3377cec7b70fc6ff1558470e383ed0c44a723487647b3eb" {
		t.Fatal("041 predecessor is not exact landed040")
	}
	step := next.Steps[40]
	if step.ID != "041" || step.FromDigest != prior.HexDigest() || step.ToDigest != next.HexDigest() {
		t.Fatal("041 immutable headers do not bind predecessor/successor")
	}
	compressed, err := fs.ReadFile(os.DirFS("../../../db/migrations"), "snapshots/"+prior.HexDigest()+".sql.gz")
	if err != nil {
		t.Fatal(err)
	}
	gz, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := io.ReadAll(gz)
	if err != nil {
		t.Fatal(err)
	}
	if err = gz.Close(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(snapshot, prior.SQL) || sha256.Sum256(snapshot) != prior.Digest {
		t.Fatal("snapshot is not exact predecessor executable bytes")
	}

	for _, legacy := range []struct{ name, reference, version string }{
		{"canonical-file", "/private/operator/token", "sha256:" + strings.Repeat("a", 64)},
		{"unsupported", "unsupported:retained", "opaque-version"},
		{"reserved", TokenCustodyReference, "22222222-2222-4222-8222-222222222222"},
	} {
		t.Run(legacy.name, func(t *testing.T) {
			h := testdb.StartEmpty(t)
			if err := appschema.Apply(t.Context(), h.MigrationPool(), onboardingMigrationSchema(t, "038")); err != nil {
				t.Fatal(err)
			}
			if _, err := h.ApplicationPool().Exec(t.Context(), `INSERT INTO mdm_instance_credentials(credential_kind,secret_reference,secret_version_locator,ade_cursor,ade_cursor_observed_at) VALUES('ade-token',$1,$2,'retained-cursor','2030-01-01T00:00:00.123456Z')`, legacy.reference, legacy.version); err != nil {
				t.Fatal(err)
			}
			if err := appschema.Apply(t.Context(), h.MigrationPool(), prior); err != nil {
				t.Fatal(err)
			}
			var before string
			if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT to_jsonb(c)::text FROM mdm_instance_credentials c WHERE credential_kind='ade-token'`).Scan(&before); err != nil {
				t.Fatal(err)
			}
			if _, err := h.ApplicationPool().Exec(t.Context(), `INSERT INTO mdm_ade_sync_state(server_id,credential_version,cursor_value,cursor_observed_at) VALUES('retained-server','retained-version','retained-sync-cursor','2030-01-01T00:00:00.123456Z')`); err != nil {
				t.Fatal(err)
			}
			if err := appschema.Apply(t.Context(), h.MigrationPool(), next); err != nil {
				t.Fatal(err)
			}
			var after string
			if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT to_jsonb(c)::text FROM mdm_instance_credentials c WHERE credential_kind='ade-token'`).Scan(&after); err != nil || after != before {
				t.Fatal("041 altered predecessor coordinate/metadata/cursor bytes")
			}
			var cursor string
			if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT cursor_value FROM mdm_ade_sync_state WHERE server_id='retained-server'`).Scan(&cursor); err != nil || cursor != "retained-sync-cursor" {
				t.Fatal("041 altered landed040 sync state")
			}
			var recorded int
			if err := h.MigrationPool().QueryRow(t.Context(), `SELECT count(*) FROM brewmdm_schema_migrations WHERE id='041'`).Scan(&recorded); err != nil || recorded != 1 {
				t.Fatal("041 ledger missing")
			}
			if err := CheckImportState(t.Context(), h.ApplicationPool()); !errors.Is(err, ErrConversionRequired) {
				t.Fatal("041 removed quarantine")
			}
			for _, table := range []string{"mdm_ade_onboarding_key_custody", "mdm_ade_onboarding_records", "mdm_ade_onboarding_candidates", "mdm_ade_onboarding_attempts"} {
				var count int
				if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT count(*) FROM `+table).Scan(&count); err != nil || count != 0 {
					t.Fatal("migration fabricated onboarding custody")
				}
				for _, statement := range []string{`UPDATE ` + table + ` SET ciphertext=ciphertext`, `DELETE FROM ` + table, `TRUNCATE ` + table + ` CASCADE`} {
					if table == "mdm_ade_onboarding_attempts" && strings.HasPrefix(statement, "UPDATE") {
						statement = `UPDATE mdm_ade_onboarding_attempts SET attempted_at=attempted_at`
					}
					if _, err := h.ApplicationPool().Exec(t.Context(), statement); err == nil {
						t.Fatalf("application immutable rewrite/deletion admitted: %s", statement)
					}
				}
			}
			for _, statement := range []string{
				`UPDATE mdm_ade_onboarding_head SET singleton=singleton`,
				`DELETE FROM mdm_ade_onboarding_head`,
				`TRUNCATE mdm_ade_onboarding_head`,
				`UPDATE mdm_instance_credentials SET server_uuid='invented' WHERE credential_kind='ade-token'`,
				`UPDATE mdm_instance_credentials SET secret_version_locator='changed' WHERE credential_kind='ade-token'`,
				`INSERT INTO mdm_instance_credentials(credential_kind,secret_reference,secret_version_locator) VALUES('ade-token','unsupported:new','new')`,
			} {
				if _, err := h.ApplicationPool().Exec(t.Context(), statement); err == nil {
					t.Fatal("041 widened old-shape or mutable-head authority")
				}
			}
		})
	}
}

func TestADEOnboardingMigration041PreservesSealedActive(t *testing.T) {
	prior, next := onboardingMigrationSchema(t, "040"), onboardingMigrationSchema(t, "041")
	h := testdb.StartEmpty(t)
	if err := appschema.Apply(t.Context(), h.MigrationPool(), prior); err != nil {
		t.Fatal(err)
	}
	var instance string
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT instance_id::text FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	wrapping := sha256.Sum256([]byte("synthetic immutable041 predecessor"))
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: wrapping[:]})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(h.ApplicationPool()), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = manager.Prepare(t.Context()); err != nil {
		t.Fatal(err)
	}
	custody, err := NewPostgresTokenCustody(h.ApplicationPool(), manager)
	if err != nil {
		t.Fatal(err)
	}
	expiry := time.Now().UTC().Add(time.Hour).Truncate(time.Second).Add(123456789 * time.Nanosecond)
	raw := constructedADEToken(t, expiry)
	defer clear(raw)
	if err = custody.Import(t.Context(), raw, "", custodyAccountFixture(t, "retained-server", time.Now, nil)); err != nil {
		t.Fatal(err)
	}
	if _, err = h.ApplicationPool().Exec(t.Context(), `UPDATE mdm_instance_credentials SET ade_cursor='sealed-cursor',ade_cursor_observed_at='2030-01-01T00:00:00.123456Z' WHERE credential_kind='ade-token'`); err != nil {
		t.Fatal(err)
	}
	read := func() string {
		t.Helper()
		var s string
		if e := h.ApplicationPool().QueryRow(t.Context(), `SELECT jsonb_build_array((SELECT to_jsonb(c) FROM mdm_instance_credentials c WHERE credential_kind='ade-token'),(SELECT jsonb_agg(to_jsonb(t) ORDER BY custody_id) FROM mdm_ade_token_custody t),(SELECT to_jsonb(e) FROM instance_dek_envelopes e WHERE singleton))::text`).Scan(&s); e != nil {
			t.Fatal(e)
		}
		return s
	}
	before := read()
	if err = appschema.Apply(t.Context(), h.MigrationPool(), next); err != nil {
		t.Fatal(err)
	}
	if read() != before {
		t.Fatal("041 altered sealed active/cursor/envelope predecessor bytes")
	}
	coords, err := custody.Coordinates(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	token, err := custody.Load(t.Context(), coords)
	if err != nil {
		t.Fatal("041 broke strict retained token reader")
	}
	defer token.Clear()
	if !token.expiresAt.Equal(expiry) {
		t.Fatal("041 rounded encrypted expiry")
	}
	var records int
	if err = h.ApplicationPool().QueryRow(t.Context(), `SELECT (SELECT count(*) FROM mdm_ade_onboarding_key_custody)+(SELECT count(*) FROM mdm_ade_onboarding_records)+(SELECT count(*) FROM mdm_ade_onboarding_candidates)`).Scan(&records); err != nil || records != 0 {
		t.Fatal("migration fabricated key provenance")
	}
	if _, err = h.ApplicationPool().Exec(t.Context(), `UPDATE mdm_instance_credentials SET expires_at=NULL,account_hint=NULL,server_uuid=NULL,server_name=NULL WHERE credential_kind='ade-token'`); err == nil {
		t.Fatal("041 admitted sealed-to-quarantine downgrade")
	}
}
