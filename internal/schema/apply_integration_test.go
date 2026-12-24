package schema_test

import (
	"context"
	"errors"
	"testing"
	"testing/fstest"

	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestApplyFromEmptyPersistsDigestAndStableInstanceIdentity(t *testing.T) {
	harness := startEmptyParallel(t)
	ctx := context.Background()

	source := currentSchemaCached(t)
	if err := appschema.Apply(ctx, harness.MigrationPool(), source); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}

	firstIdentity := readInstanceIdentity(ctx, t, harness)
	if err := appschema.Apply(ctx, harness.MigrationPool(), source); err != nil {
		t.Fatalf("Apply() exact recheck error = %v", err)
	}
	if secondIdentity := readInstanceIdentity(ctx, t, harness); secondIdentity != firstIdentity {
		t.Fatalf("instance identity changed: %q -> %q", firstIdentity, secondIdentity)
	}

	var digest string
	if err := harness.ApplicationPool().QueryRow(ctx, "SELECT digest FROM brewmdm_schema_state WHERE singleton").Scan(&digest); err != nil {
		t.Fatalf("restricted digest read-back: %v", err)
	}
	if digest != source.HexDigest() {
		t.Fatalf("stored digest = %q, want %q", digest, source.HexDigest())
	}
}

func TestApplyRefusesDigestMismatchWithoutChangingIdentity(t *testing.T) {
	harness := startEmptyParallel(t)
	ctx := context.Background()
	source := currentSchemaCached(t)
	if err := appschema.Apply(ctx, harness.MigrationPool(), source); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	identity := readInstanceIdentity(ctx, t, harness)

	drift, err := appschema.Build(fstest.MapFS{"000000000000_common.sql": {Data: []byte("SELECT 1;\n")}})
	if err != nil {
		t.Fatalf("Build(drift) error = %v", err)
	}
	err = appschema.Apply(ctx, harness.MigrationPool(), drift)
	if !errors.Is(err, appschema.ErrSchemaMismatch) {
		t.Fatalf("Apply(drift) error = %v, want ErrSchemaMismatch", err)
	}
	if got := readInstanceIdentity(ctx, t, harness); got != identity {
		t.Fatalf("mismatch path changed instance identity: %q -> %q", identity, got)
	}
}

func TestApplyRefusesNonRelationObjectsInPublicSchema(t *testing.T) {
	harness := startEmptyParallel(t)
	ctx := context.Background()
	source := currentSchemaCached(t)

	objects := []struct {
		name string
		sql  string
	}{
		{name: "function", sql: "CREATE FUNCTION public.preexisting() RETURNS integer LANGUAGE SQL AS 'SELECT 1'"},
		{name: "domain", sql: "CREATE DOMAIN public.preexisting_domain AS text"},
	}
	for _, object := range objects {
		t.Run(object.name, func(t *testing.T) {
			harness.Reset(t)
			if _, err := harness.MigrationPool().Exec(ctx, object.sql); err != nil {
				t.Fatalf("create pre-existing %s: %v", object.name, err)
			}
			if err := appschema.Apply(ctx, harness.MigrationPool(), source); !errors.Is(err, appschema.ErrSchemaMismatch) {
				t.Fatalf("Apply() error = %v, want ErrSchemaMismatch", err)
			}
		})
	}
}

func readInstanceIdentity(ctx context.Context, t *testing.T, harness *testdb.Harness) string {
	t.Helper()
	var identity string
	if err := harness.ApplicationPool().QueryRow(ctx, "SELECT instance_id::text FROM brewmdm_instance_identity WHERE singleton").Scan(&identity); err != nil {
		t.Fatalf("restricted instance identity read-back: %v", err)
	}
	return identity
}
