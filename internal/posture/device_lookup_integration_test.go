package posture

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestPostureDevicePrefersEnrolmentAndRequiresUnambiguousAgent(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	seed := deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Hour}
	first := p.device(seed)
	agent := p.endpoint(first, "verified")
	check := func(id uuid.UUID, want string) {
		t.Helper()
		view, err := p.service.Device(t.Context(), p.reader, id.String())
		if err != nil || view.Device.EnrolmentID != want {
			t.Fatalf("enrolment = %q, want %q: %v", view.Device.EnrolmentID, want, err)
		}
	}
	check(agent, first.String())
	// Endpoint and enrolment IDs live in separate namespaces. An exact
	// enrolment wins even when the same ID identifies another Mac's agent.
	second := p.device(seed)
	p.exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
 VALUES($1,'other-agent','production','active',$2,clock_timestamp(),'macos','/opt/homebrew')`, first, uuid.MustParse(p.owner.UserID))
	p.correlate(second, first, "verified")
	check(first, first.String())
	// A competing high-confidence match leaves only the agent's own verdict.
	p.correlate(p.device(seed), agent, "high")
	check(agent, "")
}
