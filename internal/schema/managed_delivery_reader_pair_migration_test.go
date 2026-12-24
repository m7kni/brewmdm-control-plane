package schema_test

import (
	"bytes"
	"slices"
	"testing"

	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

const (
	managedDeliveryPairStep        = "289"
	managedDeliveryPairPredecessor = "3765c49858de341dbbc7b988e515e7c7a6f7a67ab6e2da4b11d8e12940b72c55"
)

// The step lets a Mac that automatic agent rollout enrolled hold a reader pair
// (#244, #4139). It replaces one function, so an upgraded database must end with
// the same catalogue as a new one. What the function admits is proved in
// internal/endpoint by TestManagedDeliveryPairRefusesUnprovenMacs.
func TestManagedDeliveryReaderPairMigration(t *testing.T) {
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == managedDeliveryPairStep })
	if index < 1 || current.Steps[index].FromDigest != managedDeliveryPairPredecessor {
		t.Fatalf("missing managed delivery pair transition %s", managedDeliveryPairStep)
	}
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	ctx := t.Context()
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, fingerprinttest.SnapshotSource(t, current, index))
	if bytes.Equal(fingerprinttest.CatalogFingerprint(ctx, t, h), fresh) {
		t.Fatal("the catalogue fingerprint does not see the replaced function")
	}
	fingerprinttest.Apply(ctx, t, h, target)
	if got := fingerprinttest.CatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("an upgraded database differs from a new one")
	}
	var usable bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT NOT reader_pair_matches(gen_random_uuid(),gen_random_uuid(),gen_random_uuid())`).Scan(&usable); err != nil || !usable {
		t.Fatalf("the application role cannot ask for a pair: %t, %v", usable, err)
	}
}
