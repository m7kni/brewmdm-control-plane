package versionlock

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestServicePersistsImmutableAssignmentAndSeparateReceipt(t *testing.T) {
	harness := testdb.Start(t)
	ctx := context.Background()
	applyVisibilitySchema(ctx, t, harness)
	actor, brewfile, endpoint := uuid.New(), uuid.New(), uuid.New()
	sourceBytes := make([]byte, 32)
	for i := range sourceBytes {
		sourceBytes[i] = 0xaa
	}
	for _, seed := range []struct {
		statement string
		arguments []any
	}{
		{`INSERT INTO users(id) VALUES($1)`, []any{actor}},
		{`INSERT INTO brewfiles(id,source_digest) VALUES($1,$2)`, []any{brewfile, sourceBytes}},
		{`INSERT INTO managed_endpoints(id) VALUES($1)`, []any{endpoint}},
	} {
		if _, err := harness.MigrationPool().Exec(ctx, seed.statement, seed.arguments...); err != nil {
			t.Fatalf("seed visibility authority: %v", err)
		}
	}
	raw, err := os.ReadFile("testdata/manifest-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := DecodeManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	service := NewService(harness.ApplicationPool())
	stored, err := service.Generate(ctx, GenerateInput{BrewfileID: brewfile.String(), ActorID: actor.String(), Manifest: manifest})
	if err != nil {
		t.Fatalf("Generate() = %v", err)
	}
	loaded, err := service.LoadManifest(ctx, stored.Digest)
	if err != nil || loaded.Digest != stored.Digest {
		t.Fatalf("LoadManifest() = %#v, %v", loaded, err)
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	assignment, err := SignAssignment(Assignment{SchemaID: AssignmentSchemaID, SchemaVersion: 1, Semantic: AdvisoryDesiredState, RequiredConsumerCapability: VisibilityCapabilityV1, EffectiveRevision: 3, ManifestDigest: stored.Digest, SnapshotID: manifest.Snapshot.ID, IssuedAt: manifest.CreatedAt}, "integration-test-key", private)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Assign(ctx, endpoint.String(), assignment); err != nil {
		t.Fatalf("Assign() = %v", err)
	}
	if err := service.Assign(ctx, endpoint.String(), assignment); err != nil {
		t.Fatalf("Assign replay = %v", err)
	}
	replacement, err := SignAssignment(Assignment{SchemaID: AssignmentSchemaID, SchemaVersion: 1, Semantic: AdvisoryDesiredState, RequiredConsumerCapability: VisibilityCapabilityV1, EffectiveRevision: 3, ManifestDigest: stored.Digest, SnapshotID: manifest.Snapshot.ID, IssuedAt: "2026-08-28T00:00:01Z"}, "integration-test-key", private)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Assign(ctx, endpoint.String(), replacement); !errors.Is(err, ErrConflict) {
		t.Fatalf("Assign stale replacement = %v, want ErrConflict", err)
	}
	receipt := Receipt{SchemaID: ReceiptSchemaID, SchemaVersion: 1, ReceiptID: uuid.NewString(), EffectiveRevision: 3, ManifestDigest: stored.Digest, Outcome: "applied", OccurredAt: manifest.CreatedAt}
	if err := service.RecordReceipt(ctx, endpoint.String(), receipt); err != nil {
		t.Fatalf("RecordReceipt() = %v", err)
	}
	if err := service.RecordReceipt(ctx, endpoint.String(), receipt); err != nil {
		t.Fatalf("RecordReceipt replay = %v", err)
	}
}

func applyVisibilitySchema(ctx context.Context, t *testing.T, harness *testdb.Harness) {
	t.Helper()
	for _, statement := range []string{
		`CREATE TABLE users (id uuid PRIMARY KEY)`,
		`CREATE TABLE brewfiles (id uuid PRIMARY KEY, source_digest bytea NOT NULL)`,
		`CREATE TABLE managed_endpoints (id uuid PRIMARY KEY)`,
		`GRANT SELECT ON users,brewfiles,managed_endpoints TO brewmdm_app`,
		`GRANT UPDATE ON brewfiles TO brewmdm_app`,
	} {
		if _, err := harness.MigrationPool().Exec(ctx, statement); err != nil {
			t.Fatalf("apply prerequisite: %v", err)
		}
	}
	raw, err := os.ReadFile("../../db/schema/000000000164_version_lock_visibility.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range strings.Split(string(raw), ";") {
		if strings.TrimSpace(statement) == "" {
			continue
		}
		if _, err := harness.MigrationPool().Exec(ctx, statement); err != nil {
			t.Fatalf("apply 164: %v", err)
		}
	}
}
