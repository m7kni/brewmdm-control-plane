package mdmreadsuite

import (
	"context"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func seedDeclarationsReader(ctx context.Context, t *testing.T, h *testdb.Harness, index int, role string) mountedSyncIdentity {
	return seedMountedSyncIdentity(ctx, t, h, index, struct {
		name       string
		role       string
		stale      bool
		disabled   bool
		unproved   bool
		wrongScope bool
		want       int
	}{name: role, role: role})
}
