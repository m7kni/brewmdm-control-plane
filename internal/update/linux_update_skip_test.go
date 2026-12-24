package update

import (
	"context"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
)

// An active rollout reaches every Mac in its ring. It offers a Linux device no
// package.
func TestRolloutOffersALinuxDeviceNoPackage(t *testing.T) {
	harness := startEndpointUpdateServiceSchema(t)
	ctx := context.Background()
	owner := seedUpdateHumanSession(ctx, t, harness, authz.Owner)
	mac, linux := seedUpdateDevice(ctx, t, harness), seedUpdateDevice(ctx, t, harness)
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE managed_endpoints SET platform='linux', homebrew_prefix='/home/linuxbrew/.linuxbrew' WHERE id=$1`, linux.id); err != nil {
		t.Fatalf("make the device Linux: %v", err)
	}
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender(), acceptUpdateManifest, acceptUpdateRollback)
	manifests := updateManifests(t, "3.1.0")
	release, err := service.CreateRelease(ctx, owner, VariantTest, manifests)
	if err != nil {
		t.Fatalf("create release: %v", err)
	}
	seedUpdatePackageMetadata(ctx, t, harness, release.ID, VariantTest, manifests.Canary)
	// Linux resolves first. A ring stages one device at a time, so a Mac that
	// resolved first would hold that place and leave the Linux device with
	// nothing whatever its platform.
	for _, step := range []struct {
		name   string
		device updateDeviceFixture
	}{{"Linux", linux}, {"Mac", mac}} {
		name, device := step.name, step.device
		if err := service.AssignRing(ctx, owner, device.id, RingCanary); err != nil {
			t.Fatalf("assign %s canary ring: %v", name, err)
		}
		resolution, err := service.Resolve(ctx, endpoint.SessionTokenDigest(device.tokenDigest))
		if err != nil {
			t.Fatalf("resolve %s: %v", name, err)
		}
		if resolution.Assigned != (name == "Mac") || (resolution.Manifest != nil) != (name == "Mac") {
			t.Errorf("%s resolution = %#v", name, resolution)
		}
	}
}
