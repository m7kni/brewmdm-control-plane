package update

import (
	"context"
	"os"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestEndpointUpdateSchemaDefaultsEveryDeviceToBroadAndClosesRings(t *testing.T) {
	t.Parallel()
	harness := startEndpointUpdateSchema(t)
	ctx := context.Background()

	deviceID := uuid.New()
	now := time.Now().UTC()
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, created_at)
		VALUES ($1, 'macOS 27', 'test', 'active', $2)`, deviceID, now); err != nil {
		t.Fatalf("insert default-ring endpoint: %v", err)
	}
	var ring string
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT update_ring FROM managed_endpoints WHERE id = $1`, deviceID).Scan(&ring); err != nil {
		t.Fatalf("read default ring: %v", err)
	}
	if ring != "broad" {
		t.Fatalf("default update ring = %q, want broad", ring)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		UPDATE managed_endpoints SET update_ring = 'general' WHERE id = $1`, deviceID); err == nil {
		t.Fatal("database accepted the removed general ring")
	}
}

func startEndpointUpdateSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	files := fstest.MapFS{}
	for _, name := range []string{
		"000000000000_common.sql", "000000000020_auth.sql", "000000000030_audit_outbox.sql", "000000000040_endpoint_device.sql", "000000000080_endpoint_update.sql",
		"000000000084_endpoint_liveness.sql", "000000000098_endpoint_first_activity.sql", "000000000144_endpoint_platform_prefix.sql",
	} {
		content, err := os.ReadFile("../../db/schema/" + name) // #nosec G304 -- static test fixture names.
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		files[name] = &fstest.MapFile{Data: content}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatalf("build endpoint-update schema: %v", err)
	}
	return testdb.StartWithSchema(t, source)
}
