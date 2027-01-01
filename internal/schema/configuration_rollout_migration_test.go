package schema_test

import (
	"bytes"
	"context"
	"testing"
	"time"
)

func TestConfigurationRolloutMigrationMatchesFreshSchema(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if bytes.Contains(step.SQL, []byte("CREATE TABLE mdm_configuration_rollouts")) {
			index = i
			break
		}
	}
	if index < 1 {
		t.Fatal("the configuration rollout migration and its predecessor are missing")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	if prior.HexDigest() != current.Steps[index].FromDigest || target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("the rollout migration does not match its declared schema digests")
	}
	fpApply(ctx, t, h, target)
	want := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO audit_events(event_type,occurred_at)
		VALUES('foundation.started',clock_timestamp())`); err != nil {
		t.Fatal(err)
	}
	fpApply(ctx, t, h, target)
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, want) {
		t.Fatalf("upgraded rollout catalog differs from fresh schema: %x != %x", got, want)
	}
	var retained bool
	err = h.ApplicationPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM audit_events WHERE event_type='foundation.started')`).Scan(&retained)
	if err != nil || !retained {
		t.Fatalf("predecessor audit row retained=%t: %v", retained, err)
	}
}
