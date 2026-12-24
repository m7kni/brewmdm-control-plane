package schema_test

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

// The revision source step (#1606) is migration 163, applied to the exact
// schema migration 162 produced.
const (
	revisionSourcesMigrationID       = "163"
	revisionSourcesPredecessorDigest = "f7a7b3c0b07b615b503c3391ea6e95651c070dd16656f442563b050ae4953545"
)

// The step adds the nullable source_url column to existing revisions, which
// keep no source, and the two vendor fetch refusal reasons to the catalogue
// audit fact, and an upgrade matches a fresh schema. The column holds
// only an HTTPS URL with a host and a path, and no query or fragment.
func TestRevisionSourcesMigrationAddsTheVendorURLColumn(t *testing.T) {
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == revisionSourcesMigrationID })
	if index < 0 {
		t.Fatalf("migration %s is missing", revisionSourcesMigrationID)
	}
	if step := current.Steps[index]; step.FromDigest != revisionSourcesPredecessorDigest {
		t.Fatalf("migration %s starts from %s, want %s", step.ID, step.FromDigest, revisionSourcesPredecessorDigest)
	}
	ctx := t.Context()
	h := startEmptyParallel(t)
	predecessor := fingerprinttest.SnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, predecessor)
	migration, app := h.MigrationPool(), h.ApplicationPool()

	user, item, existing := uuid.New(), uuid.New(), uuid.New()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, []any{user}},
		{`INSERT INTO mdm_package_catalogue_items(id,display_name,installer_identifier,publisher_team_id,target_bundle_identifier,target_version_field,created_by_user_id,created_at)
VALUES($1,'Example','com.example.tool.pkg','ABCDE12345','com.example.tool','CFBundleShortVersionString',$2,clock_timestamp())`, []any{item, user}},
	} {
		if _, err := migration.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	revision := func(id uuid.UUID, number int, source any) error {
		digest := sha256.Sum256([]byte(id.String()))
		_, err := app.Exec(ctx, `INSERT INTO mdm_package_catalogue_revisions(id,item_id,revision_number,package_sha256,package_size,installer_version,target_version,signer_team_id,signer_common_name,
 signer_leaf_sha256,toc_checksum,verification_policy_version,verifier_version,verified_at,admitted_by_user_id,admitted_at`+map[bool]string{true: ",source_url", false: ""}[source != nil]+`)
VALUES($1,$2,$3,$4,10,'1.2.3','1.2.3','ABCDE12345','Example',$4,'sha1','policy.v1','flatpkg.v1',clock_timestamp(),$5,clock_timestamp()`+map[bool]string{true: ",$6", false: ""}[source != nil]+`)`,
			append([]any{id, item, number, digest[:], user}, map[bool][]any{true: {source}, false: nil}[source != nil]...)...)
		return err
	}
	if err := revision(existing, 1, nil); err != nil {
		t.Fatal(err)
	}
	refusal := func(reason string) error {
		_, err := app.Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES('mdm.package-catalogue.revision-refused',$1,$2,clock_timestamp(),
 jsonb_build_object('schemaVersion',1,'itemId',$3::text,'sessionId',$4::text,'reason',$5::text))`, user, item, item.String(), uuid.NewString(), reason)
		return err
	}
	for _, reason := range []string{"source-unavailable", "source-address"} {
		var pgErr *pgconn.PgError
		if err := refusal(reason); !errors.As(err, &pgErr) || pgErr.Code != "23514" {
			t.Fatalf("predecessor accepted a %s refusal: %v", reason, err)
		}
	}
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if got := fingerprinttest.CatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("upgraded catalog differs from a fresh schema")
	}
	for _, reason := range []string{"source-unavailable", "source-address", "declared-digest"} {
		if err := refusal(reason); err != nil {
			t.Fatalf("upgraded schema refused a %s refusal: %v", reason, err)
		}
	}
	var pgErr *pgconn.PgError
	if err := refusal("source-elsewhere"); !errors.As(err, &pgErr) || pgErr.Code != "23514" {
		t.Fatalf("upgraded schema accepted an unknown reason: %v", err)
	}
	var source *string
	if err := migration.QueryRow(ctx, `SELECT source_url FROM mdm_package_catalogue_revisions WHERE id=$1`, existing).Scan(&source); err != nil || source != nil {
		t.Fatalf("an existing revision's source = %v, %v; want none", source, err)
	}
	if err := revision(uuid.New(), 2, "https://vendor.example.test/downloads/1.2.3/Example%201.2.3.pkg"); err != nil {
		t.Fatalf("a vendor HTTPS URL is refused: %v", err)
	}
	for number, bad := range []string{"http://vendor.example.test/1.2.3/Example.pkg", "https://vendor.example.test/1.2.3/Example.pkg?token=1",
		"https://vendor.example.test/1.2.3/Example.pkg#f", "https://vendor.example.test/", "https://user@vendor.example.test/1.2.3/Example.pkg"} {
		var pgErr *pgconn.PgError
		if err := revision(uuid.New(), number+3, bad); !errors.As(err, &pgErr) || pgErr.Code != "23514" {
			t.Errorf("%q: %v; want SQLSTATE 23514", bad, err)
		}
	}
}
