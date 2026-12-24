package httpapi

import (
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

func TestPolicyRevisionTelemetryUsesClosedRouteTemplate(t *testing.T) {
	t.Parallel()
	route, ok := observedRoute("/api/v1/policy/revisions/{revision}")
	if !ok || route != obs.RoutePolicyRevision {
		t.Fatalf("observedRoute() = %q, %t, want %q, true", route, ok, obs.RoutePolicyRevision)
	}
}
