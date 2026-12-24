package schema_test

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/db/migrations"
)

const preauthorizedPrepareOutcomesDigest = "059b3410d75d035ed19255df025a25657ef288fa2af4bba2e4097a1626d9f742"
const preauthorizedPrepareOutcomesPreviousDigest = "e643a4c60b6cd74489caf4fc292ff9c5f5bdde27b79c308866a41bbb53b1aa90"

func TestPreauthorizedPrepareOutcomeMigrationBindsTheDurableServerSeam(t *testing.T) {
	t.Parallel()
	targetSnapshot, err := migrations.Files.ReadFile("snapshots/" + preauthorizedPrepareOutcomesDigest + ".sql.gz")
	var target []byte
	switch {
	case err == nil:
		target = expandSnapshot(t, "migration 015 target", targetSnapshot)
	case errors.Is(err, fs.ErrNotExist):
		source := currentSchemaCached(t)
		target = source.SQL
	default:
		t.Fatalf("read migration 015 target snapshot: %v", err)
	}
	targetDigest := sha256.Sum256(target)
	if got := hex.EncodeToString(targetDigest[:]); got != preauthorizedPrepareOutcomesDigest {
		t.Fatalf("migration 015 target snapshot digest=%s, want %s", got, preauthorizedPrepareOutcomesDigest)
	}
	for _, fragment := range []string{
		"preauthorized_enrollment_response_signing_keys",
		"preauthorized_enrollment_prepare_outcomes",
		"preauthorized_enrollment_authorization_uses",
		"preauthorized_enrollment_prepare_audit_events",
		"response_signing_epoch bigint NOT NULL REFERENCES preauthorized_enrollment_response_signing_keys",
		"target_group_id, target_group_revision",
		"terminal-without-binding",
	} {
		if !bytes.Contains(target, []byte(fragment)) {
			t.Fatalf("migration 015 target snapshot does not bind %q", fragment)
		}
	}

	step, err := migrations.Files.ReadFile("015_preauthorized_enrollment_prepare_outcomes.sql")
	if err != nil {
		t.Fatalf("read migration 015: %v", err)
	}
	headers := "-- brewmdm-migration: 015\n-- from-digest: " + preauthorizedPrepareOutcomesPreviousDigest + "\n-- to-digest: " + preauthorizedPrepareOutcomesDigest + "\n"
	if !strings.HasPrefix(string(step), headers) {
		t.Fatalf("migration 015 headers do not bind %s -> %s", preauthorizedPrepareOutcomesPreviousDigest, preauthorizedPrepareOutcomesDigest)
	}

	snapshot, err := migrations.Files.ReadFile("snapshots/" + preauthorizedPrepareOutcomesPreviousDigest + ".sql.gz")
	if err != nil {
		t.Fatalf("read migration 015 snapshot: %v", err)
	}
	prior := expandSnapshot(t, "migration 015", snapshot)
	digest := sha256.Sum256(prior)
	if got := hex.EncodeToString(digest[:]); got != preauthorizedPrepareOutcomesPreviousDigest {
		t.Fatalf("migration 015 snapshot digest=%s, want %s", got, preauthorizedPrepareOutcomesPreviousDigest)
	}
}

func expandSnapshot(t *testing.T, name string, snapshot []byte) []byte {
	t.Helper()
	reader, err := gzip.NewReader(bytes.NewReader(snapshot))
	if err != nil {
		t.Fatalf("open %s snapshot: %v", name, err)
	}
	expanded, readErr := io.ReadAll(reader)
	closeErr := reader.Close()
	if readErr != nil || closeErr != nil {
		t.Fatalf("expand %s snapshot: read=%v close=%v", name, readErr, closeErr)
	}
	return expanded
}
