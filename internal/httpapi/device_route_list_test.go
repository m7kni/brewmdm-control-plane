package httpapi

import (
	"bytes"
	"encoding/json"
	"flag"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
)

var updateDeviceRoutes = flag.Bool("update-device-routes", false, "rewrite api/device-routes.v1.json")

// deviceRouteListPath is read by the environments repository at the commit it pins,
// which checks that its edge rules let every one of these paths through.
const deviceRouteListPath = "../../api/device-routes.v1.json"

// deviceRoutesNotOnTheDeviceHost names every route with device authority that
// devices do not call on the device host, and why. A new device route belongs on
// the gate's allowlist unless it has a reason to be here.
var deviceRoutesNotOnTheDeviceHost = map[string]string{
	"POST /agent/v1/enrollment/reader-selection": "the agent sends it to the console origin",
	"GET /MDMServiceConfig":                      "legacy discovery stays off the device host",
}

type deviceRoute struct {
	Method string `json:"method"`
	Route  string `json:"route"`
	// Path is one concrete request path for Route, for matching against path rules.
	Path string `json:"path"`
}

// deviceRouteExample fills a route's parameters in with values of the shape the server accepts.
func deviceRouteExample(route string) string {
	route = strings.NewReplacer(
		"{deliveryId}", deviceGateUUID,
		"{expires}", "4102444800",
		"{signature}", strings.Repeat("A", 43),
		"{operationId}", deviceGateUUID,
		"{id}", deviceGateUUID,
	).Replace(route)
	// The only other UUID parameter of an agent route.
	if strings.HasPrefix(route, "/agent/") {
		route = strings.ReplaceAll(route, "{manifestId}", deviceGateUUID)
	}
	return deviceGateConcretePath(route)
}

// The list is every route that a device reaches: the device host gate's two
// allowlists, which other tests hold equal to what the gate admits, and the
// signed package downloads that are served in front of the gate.
func TestDeviceRouteListIsCurrent(t *testing.T) {
	t.Parallel()
	keys := map[string]bool{}
	maps.Copy(keys, deviceGateAllowlist)
	maps.Copy(keys, deviceHostAgentRoutes)
	for key := range hostedPackageRouteAuthorityManifest {
		keys[key] = true
	}
	list := struct {
		About  []string      `json:"about"`
		Routes []deviceRoute `json:"routes"`
	}{About: []string{
		"Every route that a device reaches on the server. Generated: run `just gen-device-routes`.",
		"The environments repository checks its edge rules against the copy at the release it pins.",
	}}
	for _, key := range slices.Sorted(maps.Keys(keys)) {
		method, route, _ := strings.Cut(key, " ")
		path := deviceRouteExample(route)
		if strings.ContainsAny(path, "{}*") || strings.Contains(path, "probe") {
			t.Errorf("%s: no example value for a parameter: %s", key, path)
		}
		list.Routes = append(list.Routes, deviceRoute{Method: method, Route: route, Path: path})
	}
	var want bytes.Buffer
	encoder := json.NewEncoder(&want)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(list); err != nil {
		t.Fatal(err)
	}
	if *updateDeviceRoutes {
		if err := os.WriteFile(deviceRouteListPath, want.Bytes(), 0o644); err != nil { // #nosec G306 -- a committed source file.
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(deviceRouteListPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want.Bytes()) {
		t.Errorf("api/device-routes.v1.json does not list the routes a device reaches: run `just gen-device-routes` and commit it. The environments edge rules must let a new route through before a release that serves it is pinned.")
	}
}

// A device route that the gate does not admit answers 404 on the device host, so
// it must be on the gate or say why not.
func TestEveryDeviceRouteIsOnTheDeviceHostOrSaysWhyNot(t *testing.T) {
	t.Parallel()
	walked := walkFullRouter(t)
	for key := range walked {
		if routeAuthorityManifest[key].kind != routeDevice || deviceGateAllowlist[key] || deviceHostAgentRoutes[key] {
			continue
		}
		if deviceRoutesNotOnTheDeviceHost[key] == "" {
			t.Errorf("%s has device authority but the device host gate does not admit it", key)
		}
	}
	for key := range deviceRoutesNotOnTheDeviceHost {
		if !walked[key] || deviceGateAllowlist[key] || deviceHostAgentRoutes[key] {
			t.Errorf("%s is excused but is not a mounted route outside the gate", key)
		}
	}
}
