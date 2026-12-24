package assetdelivery

import (
	"context"
	"crypto/sha256"
	"errors"
	"io/fs"
	"os"
	"testing"
	"testing/fstest"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type assetRepositoryFixture struct {
	repository    *PostgresRepository
	declarationID uuid.UUID
	certificate   []byte
	digest        [sha256.Size]byte
	harness       *testdb.Harness
	device        string
}

func newAssetRepositoryFixture(t *testing.T) assetRepositoryFixture {
	t.Helper()
	return newAssetRepositoryFixtureForType(t, "com.apple.asset.data")
}

func newAssetRepositoryFixtureForType(t *testing.T, declarationType string) assetRepositoryFixture {
	t.Helper()
	harness := testdb.StartWithSchema(t, currentAssetSchemaSource(t))
	return seedAssetRepositoryFixture(t, harness, declarationType, []byte("test certificate DER"), []byte("asset bytes"))
}

func seedAssetRepositoryFixture(t *testing.T, harness *testdb.Harness, declarationType string, certificate, content []byte) assetRepositoryFixture {
	t.Helper()
	ctx := t.Context()
	device := "asset-device"
	enrolmentID, declarationID, revisionID := uuid.New(), uuid.New(), uuid.New()
	digest := sha256.Sum256(certificate)
	payload := `{"Reference":{"DataURL":"https://assets.example.test/mdm/v1/assets/` + declarationID.String() + `","ContentType":"text/plain"},"Authentication":{"Type":"MDM"}}`
	statements := []struct {
		query string
		args  []any
	}{
		{`INSERT INTO mdm_devices (device_channel_id, operating_system, os_version) VALUES ($1,'macOS','26.0')`, []any{device}},
		{`INSERT INTO mdm_enrolments (id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised) VALUES ($1,$2,$2,'device','topic','magic','aa',true,1,true)`, []any{enrolmentID, device}},
		{`INSERT INTO mdm_enrolment_declarative_state (enrolment_id,enabled_by) VALUES ($1,'test')`, []any{enrolmentID}},
		{`INSERT INTO mdm_declarations (id,declaration_class,declaration_type,identifier) VALUES ($1,'asset',$2,$3)`, []any{declarationID, declarationType, "com.example.asset." + declarationID.String()}},
		{`INSERT INTO mdm_declaration_revisions (id,declaration_id,payload,payload_digest,server_token) VALUES ($1,$2,$3::jsonb,decode(repeat('00',32),'hex'),'')`, []any{revisionID, declarationID, payload}},
		{`UPDATE mdm_declarations SET current_revision_id=$1 WHERE id=$2`, []any{revisionID, declarationID}},
		{`INSERT INTO mdm_declaration_assets (declaration_id,content_type,content,content_length,content_sha256) VALUES ($1,'text/plain',$2::bytea,octet_length($2::bytea),sha256($2::bytea))`, []any{declarationID, content}},
		{`INSERT INTO mdm_declaration_assignments (id,declaration_id,enrolment_id) VALUES ($1,$2,$3)`, []any{uuid.New(), declarationID, enrolmentID}},
		{`INSERT INTO mdm_scep_identities (certificate_sha256,certificate_der,expires_at,device_channel_id) VALUES ($1,$2,clock_timestamp()+interval '1 hour',$3)`, []any{digest[:], certificate, device}},
		{`INSERT INTO mdm_certificate_auth_associations (device_channel_id,certificate_sha256) VALUES ($1,$2)`, []any{device, digest[:]}},
	}
	for _, statement := range statements {
		if _, err := harness.MigrationPool().Exec(ctx, statement.query, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	return assetRepositoryFixture{repository: NewPostgresRepository(harness.AssetPool()), declarationID: declarationID, certificate: certificate, digest: digest, harness: harness, device: device}
}

func currentAssetSchemaSource(t *testing.T) appschema.Source {
	t.Helper()
	// Read the schema files themselves, not the generated embed.
	files := fstest.MapFS{}
	root := os.DirFS("../../../db/schema")
	entries, err := fs.ReadDir(root, ".")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() || entry.Name() == "embed.go" || entry.Name() == "schema.sha256" {
			continue
		}
		data, err := fs.ReadFile(root, entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		files[entry.Name()] = &fstest.MapFile{Data: data}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	return source
}

func (fixture assetRepositoryFixture) read(t *testing.T, declarationID uuid.UUID) error {
	t.Helper()
	_, err := fixture.repository.Asset(context.Background(), declarationID, fixture.certificate, fixture.digest)
	return err
}

func TestAssetRepositoryServesAssignedAssetForBoundIdentity(t *testing.T) {
	t.Parallel()
	fixture := newAssetRepositoryFixture(t)
	asset, err := fixture.repository.Asset(context.Background(), fixture.declarationID, fixture.certificate, fixture.digest)
	if err != nil || asset.ContentType != "text/plain" || string(asset.Bytes) != "asset bytes" || asset.Length != 11 {
		t.Fatalf("Asset() = %#v, %v", asset, err)
	}
}

func TestAssetDatabaseRoleReadsAssetAndCannotWrite(t *testing.T) {
	t.Parallel()
	fixture := newAssetRepositoryFixture(t)
	ctx := context.Background()
	var currentUser string
	if err := fixture.harness.AssetPool().QueryRow(ctx, "SELECT current_user").Scan(&currentUser); err != nil {
		t.Fatal(err)
	}
	if currentUser != "brewmdm_mdm_assets" {
		t.Fatalf("current_user=%q, want brewmdm_mdm_assets", currentUser)
	}
	asset, err := fixture.repository.Asset(ctx, fixture.declarationID, fixture.certificate, fixture.digest)
	if err != nil || string(asset.Bytes) != "asset bytes" {
		t.Fatalf("Asset() = %#v, %v", asset, err)
	}
	for _, statement := range []string{
		"INSERT INTO mdm_declaration_assets (declaration_id,content_type,content,content_length,content_sha256) SELECT id,'text/plain','denied',6,sha256('denied'::bytea) FROM mdm_declarations WHERE false",
		"UPDATE mdm_declaration_assets SET content=content",
		"DELETE FROM mdm_declaration_assets",
		"CREATE TABLE mdm_asset_delivery_write_denied (id integer)",
		"UPDATE brewmdm_instance_identity SET instance_id=instance_id",
		"SELECT singleton FROM brewmdm_instance_identity",
	} {
		if _, err := fixture.harness.AssetPool().Exec(ctx, statement); err == nil {
			t.Fatalf("asset role unexpectedly wrote with %q", statement)
		}
	}
	var superuser, inherit, createRole, createDB, replication, bypassRLS bool
	if err := fixture.harness.AdminPool().QueryRow(ctx, `SELECT rolsuper, rolinherit, rolcreaterole, rolcreatedb, rolreplication, rolbypassrls FROM pg_roles WHERE rolname='brewmdm_mdm_assets'`).Scan(&superuser, &inherit, &createRole, &createDB, &replication, &bypassRLS); err != nil {
		t.Fatal(err)
	}
	if superuser || inherit || createRole || createDB || replication || bypassRLS {
		t.Fatalf("asset role flags superuser=%t inherit=%t createrole=%t createdb=%t replication=%t bypassrls=%t", superuser, inherit, createRole, createDB, replication, bypassRLS)
	}
}

func TestAssetRepositoryDeniesAfterUnassignmentCommits(t *testing.T) {
	t.Parallel()
	fixture := newAssetRepositoryFixture(t)
	if _, err := fixture.harness.ApplicationPool().Exec(context.Background(), `DELETE FROM mdm_declaration_assignments WHERE declaration_id=$1`, fixture.declarationID); err != nil {
		t.Fatal(err)
	}
	if err := fixture.read(t, fixture.declarationID); !errors.Is(err, ErrRefused) {
		t.Fatalf("error=%v", err)
	}
}

func TestAssetRepositoryDeniesDisabledCheckedOutAndNonDDMEnrolment(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name  string
		query string
	}{
		{name: "disabled", query: `UPDATE mdm_enrolments SET enabled=false,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE device_channel_id=$1`},
		{name: "checked out", query: `UPDATE mdm_enrolments SET enabled=false,checked_out=true,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE device_channel_id=$1`},
		{name: "non DDM", query: `DELETE FROM mdm_enrolment_declarative_state WHERE enrolment_id=(SELECT id FROM mdm_enrolments WHERE device_channel_id=$1)`},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newAssetRepositoryFixture(t)
			if _, err := fixture.harness.AdminPool().Exec(context.Background(), test.query, fixture.device); err != nil {
				t.Fatal(err)
			}
			if err := fixture.read(t, fixture.declarationID); !errors.Is(err, ErrRefused) {
				t.Fatalf("error=%v", err)
			}
		})
	}
}

func TestAssetRepositoryDeniesUserChannelEnrolment(t *testing.T) {
	t.Parallel()
	fixture := newAssetRepositoryFixture(t)
	userChannelID := fixture.device + "-user"
	ctx := context.Background()
	if _, err := fixture.harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_users(user_channel_id,device_channel_id) VALUES($1,$2)`, userChannelID, fixture.device); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.harness.AdminPool().Exec(ctx, `UPDATE mdm_enrolments SET user_channel_id=$1,enrolment_type='user',normalised_id=device_channel_id || ':' || $1::varchar WHERE device_channel_id=$2`, userChannelID, fixture.device); err != nil {
		t.Fatal(err)
	}
	if err := fixture.read(t, fixture.declarationID); !errors.Is(err, ErrRefused) {
		t.Fatalf("error=%v", err)
	}
}

func TestAssetRepositoryDeniesMatchingDigestWithDifferentDER(t *testing.T) {
	t.Parallel()
	fixture := newAssetRepositoryFixture(t)
	_, err := fixture.repository.Asset(context.Background(), fixture.declarationID, []byte("different DER"), fixture.digest)
	if !errors.Is(err, ErrRefused) {
		t.Fatalf("error=%v", err)
	}
}

func TestAssetRepositoryDeniesAfterAssociationDeleteOnAuthenticate(t *testing.T) {
	t.Parallel()
	fixture := newAssetRepositoryFixture(t)
	if _, err := fixture.harness.ApplicationPool().Exec(context.Background(), `DELETE FROM mdm_certificate_auth_associations WHERE certificate_sha256=$1`, fixture.digest[:]); err != nil {
		t.Fatal(err)
	}
	if err := fixture.read(t, fixture.declarationID); !errors.Is(err, ErrRefused) {
		t.Fatalf("error=%v", err)
	}
}

func TestAssetRepositoryDeniesUnknownDeclaration(t *testing.T) {
	t.Parallel()
	fixture := newAssetRepositoryFixture(t)
	if err := fixture.read(t, uuid.New()); !errors.Is(err, ErrRefused) {
		t.Fatalf("error=%v", err)
	}
}

func TestAssetRepositoryDeniesNonAssetClass(t *testing.T) {
	t.Parallel()
	fixture := newAssetRepositoryFixture(t)
	if _, err := fixture.harness.MigrationPool().Exec(context.Background(), `UPDATE mdm_declarations SET declaration_class='configuration' WHERE id=$1`, fixture.declarationID); err != nil {
		t.Fatal(err)
	}
	if err := fixture.read(t, fixture.declarationID); !errors.Is(err, ErrRefused) {
		t.Fatalf("error=%v", err)
	}
}

func TestAssetRepositoryDeniesExpiredUnboundAndHandWrittenRevokedIdentity(t *testing.T) {
	t.Parallel()
	for _, test := range []struct{ name, update string }{
		{name: "expired", update: `UPDATE mdm_scep_identities SET expires_at=clock_timestamp()-interval '1 second' WHERE certificate_sha256=$1`},
		{name: "unbound", update: `UPDATE mdm_scep_identities SET device_channel_id=NULL WHERE certificate_sha256=$1`},
		{name: "revoked", update: `UPDATE mdm_scep_identities SET revoked_at=clock_timestamp() WHERE certificate_sha256=$1`},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newAssetRepositoryFixture(t)
			if _, err := fixture.harness.MigrationPool().Exec(context.Background(), test.update, fixture.digest[:]); err != nil {
				t.Fatal(err)
			}
			if err := fixture.read(t, fixture.declarationID); !errors.Is(err, ErrRefused) {
				t.Fatalf("error=%v", err)
			}
		})
	}
}

func TestAssetRepositoryDeniesDigestWithTwoLiveAssociations(t *testing.T) {
	t.Parallel()
	fixture := newAssetRepositoryFixture(t)
	second := "asset-device-second"
	if _, err := fixture.harness.MigrationPool().Exec(context.Background(), `INSERT INTO mdm_devices(device_channel_id) VALUES($1)`, second); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.harness.MigrationPool().Exec(context.Background(), `INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES($1,$2)`, second, fixture.digest[:]); err != nil {
		t.Fatal(err)
	}
	if err := fixture.read(t, fixture.declarationID); !errors.Is(err, ErrRefused) {
		t.Fatalf("error=%v", err)
	}
}

func TestAssetRepositoryRejectsInvalidStoredTriple(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name, constraintPattern, update string
	}{
		{"length", "%content_length%", `UPDATE mdm_declaration_assets SET content_length=999 WHERE declaration_id=$1`},
		{"digest", "%content_sha256%", `UPDATE mdm_declaration_assets SET content_sha256=sha256('different bytes'::bytea) WHERE declaration_id=$1`},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newAssetRepositoryFixtureForType(t, "com.apple.asset.data")
			if err := fixture.read(t, fixture.declarationID); err != nil {
				t.Fatalf("valid asset read: %v", err)
			}
			ctx := context.Background()
			admin := fixture.harness.AdminPool()
			var constraint string
			if err := admin.QueryRow(ctx, `SELECT conname FROM pg_constraint WHERE conrelid='mdm_declaration_assets'::regclass AND contype='c' AND pg_get_constraintdef(oid) LIKE $1`, test.constraintPattern).Scan(&constraint); err != nil {
				t.Fatal(err)
			}
			if _, err := admin.Exec(ctx, `ALTER TABLE mdm_declaration_assets DROP CONSTRAINT `+pgx.Identifier{constraint}.Sanitize()); err != nil {
				t.Fatal(err)
			}
			if _, err := admin.Exec(ctx, test.update, fixture.declarationID); err != nil {
				t.Fatal(err)
			}
			if err := fixture.read(t, fixture.declarationID); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("corrupt asset read error = %v, want %v", err, ErrUnavailable)
			}
		})
	}
}

func TestAssetRepositoryRefusesTemplatedDataAsset(t *testing.T) {
	t.Parallel()
	harness := testdb.StartWithSchema(t, currentAssetSchemaSource(t))
	fixture := seedAssetRepositoryFixture(t, harness, "com.apple.asset.data", []byte("templated-asset-cert"), []byte("user={{serial_number}}"))
	if err := fixture.read(t, fixture.declarationID); !errors.Is(err, ErrRefused) {
		t.Fatalf("templated data asset error = %v, want %v", err, ErrRefused)
	}
}
