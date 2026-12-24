package profiles

import (
	"reflect"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

func TestSelectRouteFloorAndIndependentGates(t *testing.T) {
	t.Parallel()
	capable := declarative.ParseClientCapabilities([]byte(`{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.legacy"]}}}`))
	configurationOnly := declarative.ParseClientCapabilities([]byte(`{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.legacy"]}}}`))
	for name, input := range map[string]RouteInputs{
		"activation capability unavailable": {Target: routeTarget("15.0"), DDMEnabled: true, DeclarativeRouteEnabled: true, Capabilities: configurationOnly, ProfileHostReady: true},
		"macos 13 below floor":              {Target: routeTarget("13.7"), DDMEnabled: true, DeclarativeRouteEnabled: true, Capabilities: capable, ProfileHostReady: true},
		"macos 14 below floor":              {Target: routeTarget("14.6"), DDMEnabled: true, DeclarativeRouteEnabled: true, Capabilities: capable, ProfileHostReady: false},
		"capability unavailable":            {Target: routeTarget("15.0"), DDMEnabled: true, DeclarativeRouteEnabled: true, ProfileHostReady: true},
		"eligible host unavailable":         {Target: routeTarget("15.0"), DDMEnabled: true, DeclarativeRouteEnabled: true, Capabilities: capable},
		"eligible":                          {Target: routeTarget("15.0"), DDMEnabled: true, DeclarativeRouteEnabled: true, Capabilities: capable, ProfileHostReady: true},
	} {
		t.Run(name, func(t *testing.T) {
			decision, err := SelectRoute(input)
			if err != nil {
				t.Fatal(err)
			}
			switch name {
			case "macos 13 below floor", "macos 14 below floor":
				if decision.Reason != RouteImperativeBelowProductFloor || decision.Route != RouteImperative {
					t.Fatalf("decision = %#v", decision)
				}
			case "capability unavailable", "activation capability unavailable":
				if decision.Reason != RouteImperativeCapabilityUnavailable || decision.Route != RouteImperative {
					t.Fatalf("decision = %#v", decision)
				}
			case "eligible host unavailable":
				if decision.Reason != RouteDeclarativeProfileHostUnavailable || decision.Persistable {
					t.Fatalf("decision = %#v", decision)
				}
			case "eligible":
				if decision.Reason != RouteDeclarativeEligible || decision.Route != RouteDeclarative || !decision.Persistable {
					t.Fatalf("decision = %#v", decision)
				}
			}
		})
	}
}

func TestRouteInputDigestBindsPersistedAuthorityFields(t *testing.T) {
	input := RouteInputs{Target: routeTarget("15.0")}
	decision, _ := SelectRoute(input)
	original := RouteInputDigest(input, decision)
	for _, name := range []string{"Platform", "ModelFamily", "SupervisionKnown", "Supervised", "ADE", "SharedIPad"} {
		changed := input
		field := reflect.ValueOf(&changed.Target).Elem().FieldByName(name)
		if !field.IsValid() {
			t.Fatalf("missing persisted target authority field %s", name)
		}
		switch field.Kind() {
		case reflect.String:
			field.SetString("changed-authority")
		case reflect.Bool:
			field.SetBool(!field.Bool())
		default:
			t.Fatalf("unexpected authority field type %s", name)
		}
		if original == RouteInputDigest(changed, decision) {
			t.Fatalf("route digest ignored %s", name)
		}
	}
}

func TestRouteInputDigestBindsFloorOutcome(t *testing.T) {
	t.Parallel()
	input := RouteInputs{Target: routeTarget("14.6"), DDMEnabled: true, DeclarativeRouteEnabled: true}
	first, _ := SelectRoute(input)
	digest := RouteInputDigest(input, first)
	input.Target.OSVersion = "15.0"
	second, _ := SelectRoute(input)
	if digest == RouteInputDigest(input, second) {
		t.Fatal("digest did not bind floor outcome")
	}
}

func TestSelectRouteCannotReachDeclarativeWhenDisabled(t *testing.T) {
	t.Parallel()
	capable := declarative.ParseClientCapabilities([]byte(`{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.legacy"]}}}`))
	decision, err := SelectRoute(RouteInputs{Target: routeTarget("15.0"), DDMEnabled: true, Capabilities: capable, ProfileHostReady: true})
	if err != nil || decision.Route != RouteImperative || decision.Reason != RouteImperativeCapabilityUnavailable {
		t.Fatalf("decision = %#v, %v", decision, err)
	}
}

func TestSelectRouteForcesImperativeForTemplatedProfiles(t *testing.T) {
	t.Parallel()
	capable := declarative.ParseClientCapabilities([]byte(`{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.legacy"]}}}`))
	plain := RouteInputs{Target: routeTarget("15.0"), DDMEnabled: true, DeclarativeRouteEnabled: true, Capabilities: capable, ProfileHostReady: true}
	plainDecision, err := SelectRoute(plain)
	if err != nil || plainDecision.Route != RouteDeclarative || !plainDecision.Persistable {
		t.Fatalf("plain decision = %#v, %v", plainDecision, err)
	}
	templated := plain
	templated.Templated = true
	templatedDecision, err := SelectRoute(templated)
	if err != nil || templatedDecision.Route != RouteImperative || templatedDecision.Reason != RouteImperativeCapabilityUnavailable || !templatedDecision.Persistable {
		t.Fatalf("templated decision = %#v, %v", templatedDecision, err)
	}
	if RouteInputDigest(plain, templatedDecision) == RouteInputDigest(templated, templatedDecision) {
		t.Fatal("route digest did not bind Templated")
	}
	noHost := templated
	noHost.ProfileHostReady = false
	noHostDecision, err := SelectRoute(noHost)
	if err != nil || noHostDecision.Route != RouteImperative || !noHostDecision.Persistable {
		t.Fatalf("templated without profile host decision = %#v, %v", noHostDecision, err)
	}
}

func routeTarget(version string) schema.Target {
	return schema.Target{OS: "macOS", OSVersion: version, Channel: "device", Enrollment: "supervised", Scope: "system"}
}

func TestInteractiveNeverFallsBackToInstallProfile(t *testing.T) {
	input := RouteInputs{VisibleName: "Optional settings", Target: routeTarget("27.0"), DDMEnabled: true, DeclarativeRouteEnabled: true, ProfileHostReady: true, Capabilities: declarative.ParseClientCapabilities([]byte(`{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.legacy"]}}}`))}
	if d, err := SelectRoute(input); err == nil || d.Persistable {
		t.Fatalf("automatic-only device accepted an offer: %#v %v", d, err)
	}
}
