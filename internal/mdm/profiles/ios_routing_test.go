package profiles

import (
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

func iosRouteTarget(version, family, enrollment string) schema.Target {
	return schema.Target{OS: "iOS", OSVersion: version, Platform: "ios", ModelFamily: family, Channel: "device", Enrollment: enrollment, Scope: "system", SupervisionKnown: true, Supervised: enrollment == "supervised"}
}

// The iOS restrictions, managed open-in, web clip and related payloads have no
// DDM equivalent, so they travel as legacy profile assets with an activation on
// iOS 15 and later, and as InstallProfile below that. The same SelectRoute
// serves macOS and iOS; only the product floor is per platform.
func TestSelectRouteIOSFloorBoundary(t *testing.T) {
	t.Parallel()
	capable := declarative.ParseClientCapabilities([]byte(`{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.legacy"]}}}`))
	for _, family := range []string{"iPhone", "iPad"} {
		for _, enrollment := range []string{"device", "supervised"} {
			for _, tc := range []struct {
				version string
				want    Route
				reason  RouteReason
			}{
				{"13.7", RouteImperative, RouteImperativeBelowProductFloor},
				{"14.8.1", RouteImperative, RouteImperativeBelowProductFloor},
				{"15.0", RouteDeclarative, RouteDeclarativeEligible},
				{"15.8", RouteDeclarative, RouteDeclarativeEligible},
				{"26.1", RouteDeclarative, RouteDeclarativeEligible},
				{"27.0", RouteDeclarative, RouteDeclarativeEligible},
			} {
				name := family + "/" + enrollment + "/" + tc.version
				t.Run(name, func(t *testing.T) {
					t.Parallel()
					decision, err := SelectRoute(RouteInputs{Target: iosRouteTarget(tc.version, family, enrollment), DDMEnabled: true, DeclarativeRouteEnabled: true, Capabilities: capable, ProfileHostReady: true})
					if err != nil {
						t.Fatal(err)
					}
					if decision.Route != tc.want || decision.Reason != tc.reason || !decision.Persistable {
						t.Fatalf("decision = %#v, want %s/%s", decision, tc.want, tc.reason)
					}
				})
			}
		}
	}
}

// The product floor never overrides the independent gates: an iOS 15 phone
// that does not advertise the legacy and activation types, or whose profile
// host is not ready, does not reach the declarative route.
func TestSelectRouteIOSKeepsIndependentGates(t *testing.T) {
	t.Parallel()
	configurationOnly := declarative.ParseClientCapabilities([]byte(`{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.legacy"]}}}`))
	capable := declarative.ParseClientCapabilities([]byte(`{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.legacy"]}}}`))
	target := iosRouteTarget("15.0", "iPhone", "device")
	if decision, _ := SelectRoute(RouteInputs{Target: target, DDMEnabled: true, DeclarativeRouteEnabled: true, Capabilities: configurationOnly, ProfileHostReady: true}); decision.Route != RouteImperative || decision.Reason != RouteImperativeCapabilityUnavailable {
		t.Fatalf("missing activation capability: %#v", decision)
	}
	if decision, _ := SelectRoute(RouteInputs{Target: target, DDMEnabled: true, DeclarativeRouteEnabled: true, Capabilities: capable}); decision.Persistable || decision.Reason != RouteDeclarativeProfileHostUnavailable {
		t.Fatalf("profile host unavailable: %#v", decision)
	}
	user := target
	user.Enrollment, user.Channel, user.Scope = "user", "user", "user"
	if decision, _ := SelectRoute(RouteInputs{Target: user, DDMEnabled: true, DeclarativeRouteEnabled: true, Capabilities: capable, ProfileHostReady: true}); decision.Route != RouteImperative {
		t.Fatalf("user channel: %#v", decision)
	}
}
