package fingerprinttest

import (
	"slices"
	"testing"

	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
)

// EndpointPlatformBindingPredecessor returns the schema on which legacy
// endpoint fixtures originally ran. Once superseded, load its verified snapshot
// rather than relaxing the current schema or guessing a platform for old rows.
func EndpointPlatformBindingPredecessor(t *testing.T) appschema.Source {
	t.Helper()
	const legacyDigest = "223cfa607747f2a3e2e8026d153213ceb0bfb09fbf3d261160fc50d516ebb47c"
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	if source.HexDigest() == legacyDigest {
		return source
	}
	index := slices.IndexFunc(source.Steps, func(step appschema.Step) bool { return step.FromDigest == legacyDigest })
	if index < 0 {
		t.Fatalf("missing endpoint platform predecessor snapshot %s", legacyDigest)
	}
	return SnapshotSource(t, source, index)
}
