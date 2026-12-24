package customattribute

import (
	"context"
	"slices"
	"testing"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/targetplatform"
)

// The list names the Linux devices a fleet-wide script does not reach.
func TestScriptedSetNamesTheSkippedLinuxDevices(t *testing.T) {
	harness, service, owner := startRevisionHarness(t)
	ctx := context.Background()
	seedDevice(ctx, t, harness, owner)
	linux := uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, authority_version, created_at, platform, homebrew_prefix)
		VALUES ($1, 'Synthetic Linux', 'test', 'active', $2, 1, clock_timestamp(), 'linux', '/home/linuxbrew/.linuxbrew')`, linux, owner.UserID); err != nil {
		t.Fatalf("seed Linux device: %v", err)
	}
	listed := func() []targetplatform.Skipped {
		t.Helper()
		set, _, err := service.List(ctx, owner)
		if err != nil {
			t.Fatalf("List: %v", err)
		}
		return set.SkippedTargets
	}
	plain := definition("Admin note")
	published, err := service.Create(ctx, owner, 0, []Definition{plain})
	if err != nil {
		t.Fatalf("publish: %v", err)
	}
	if got := listed(); len(got) != 0 {
		t.Fatalf("skipped without a script = %v, want none", got)
	}
	scripted := definition("Fleet script")
	scripted.Script = &Script{Interpreter: "bash", Body: "echo value"}
	if _, err := service.Create(ctx, owner, published.Revision, []Definition{plain, scripted}); err != nil {
		t.Fatalf("publish script: %v", err)
	}
	want := []targetplatform.Skipped{{EndpointID: linux, Reason: targetplatform.SkipReasonPlatform}}
	if got := listed(); !slices.Equal(got, want) {
		t.Fatalf("skipped = %v, want %v", got, want)
	}
}
