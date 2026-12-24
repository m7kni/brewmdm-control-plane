package notification

import (
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// manifestRoute is one entry of the console's route manifest,
// web/src/app/route-manifest.ts: the canonical path the console mounts and the
// legacy alias that only redirects to it for one release.
type manifestRoute struct {
	ID, Path, LegacyPath string
}

var manifestRouteLine = regexp.MustCompile(`^\s*\{ id: '([^']+)', path: '([^']+)',.* legacyPath: '([^']+)' \},?$`)

// readConsoleRouteManifest parses the real route table. It is the one source of
// truth for what the console serves, so the guard cannot drift from the router
// the way a second copy of the table in this test would.
func readConsoleRouteManifest(t *testing.T) []manifestRoute {
	t.Helper()
	source, err := os.ReadFile(filepath.Join("..", "..", "web", "src", "app", "route-manifest.ts"))
	if err != nil {
		t.Fatalf("read the console route manifest: %v", err)
	}
	var routes []manifestRoute
	for _, line := range strings.Split(string(source), "\n") {
		if match := manifestRouteLine.FindStringSubmatch(line); match != nil {
			routes = append(routes, manifestRoute{ID: match[1], Path: match[2], LegacyPath: match[3]})
		}
	}
	// A parser that silently finds nothing would pass every guard below.
	if len(routes) < 50 {
		t.Fatalf("parsed %d manifest routes, want the whole table (at least 50)", len(routes))
	}
	return routes
}

// matchPattern reports whether path matches a react-router style pattern and
// returns the :parameter values by name.
func matchPattern(pattern, path string) (map[string]string, bool) {
	patternParts, pathParts := strings.Split(pattern, "/"), strings.Split(path, "/")
	if len(patternParts) != len(pathParts) {
		return nil, false
	}
	values := map[string]string{}
	for index, part := range patternParts {
		if strings.HasPrefix(part, ":") {
			if pathParts[index] == "" {
				return nil, false
			}
			values[part] = pathParts[index]
			continue
		}
		if part != pathParts[index] {
			return nil, false
		}
	}
	return values, true
}

// servedRoute is the route the console mounts for a path: a static pattern beats
// a parameterised one, as the router ranks them (/devices/groups over
// /devices/:deviceId).
func servedRoute(routes []manifestRoute, path string) (manifestRoute, bool) {
	best, bestParameters, found := manifestRoute{}, 0, false
	for _, route := range routes {
		if _, ok := matchPattern(route.Path, path); !ok {
			continue
		}
		if parameters := strings.Count(route.Path, ":"); !found || parameters < bestParameters {
			best, bestParameters, found = route, parameters, true
		}
	}
	return best, found
}

// redirectFor is where the console sends a legacy path: the canonical path of
// the route whose legacy alias matches, with the parameters carried over.
func redirectFor(routes []manifestRoute, path string) (string, bool) {
	for _, route := range routes {
		if route.LegacyPath == route.Path {
			continue
		}
		values, ok := matchPattern(route.LegacyPath, path)
		if !ok {
			continue
		}
		parts := strings.Split(route.Path, "/")
		for index, part := range parts {
			if strings.HasPrefix(part, ":") {
				parts[index] = values[part]
			}
		}
		return strings.Join(parts, "/"), true
	}
	return "", false
}

// sampleSegment stands in for every path parameter.
const sampleSegment = "11111111-1111-4111-8111-111111111111"

func TestCanonicalConsoleLinksEveryEmittedRouteIsACanonicalManifestPath(t *testing.T) {
	t.Parallel()
	routes := readConsoleRouteManifest(t)
	if len(emittedConsoleRoutes) == 0 {
		t.Fatal("emittedConsoleRoutes is empty: the guard has nothing to check")
	}
	for _, emitted := range emittedConsoleRoutes {
		canonical := false
		for _, route := range routes {
			if route.Path == emitted {
				canonical = true
			}
			if route.LegacyPath == emitted && route.LegacyPath != route.Path {
				t.Errorf("emitted route %q is the legacy alias of %q: link the canonical path", emitted, route.Path)
			}
		}
		if !canonical {
			t.Errorf("emitted route %q is not a canonical path in the console route manifest", emitted)
		}
	}
}

func TestCanonicalConsoleLinksBuiltLinksResolveToTheirRoute(t *testing.T) {
	t.Parallel()
	routes := readConsoleRouteManifest(t)
	const origin = "https://console.example.test"
	for _, emitted := range emittedConsoleRoutes {
		segments := make([]string, strings.Count(emitted, ":"))
		for index := range segments {
			segments[index] = sampleSegment
		}
		link := consoleLink(origin, emitted, segments...)
		parsed, err := url.Parse(link)
		if err != nil || parsed.Scheme+"://"+parsed.Host != origin {
			t.Fatalf("link %q is not under the public origin: %v", link, err)
		}
		served, ok := servedRoute(routes, parsed.Path)
		if !ok || served.Path != emitted {
			t.Errorf("link %q is served by %q, want the %q route", link, served.Path, emitted)
		}
		if redirect, redirected := redirectFor(routes, parsed.Path); redirected {
			t.Errorf("link %q is a legacy alias that redirects to %q", link, redirect)
		}
	}
}

// Links already delivered, in emails and Slack messages, keep working: each
// path this package used to emit still redirects to the route that replaced it.
func TestCanonicalConsoleLinksStoredLegacyLinksStillRedirect(t *testing.T) {
	t.Parallel()
	routes := readConsoleRouteManifest(t)
	for legacy, want := range map[string]string{
		"/governance":                         routeGovernance,
		"/audit-export":                       routeAuditExport,
		"/operations/" + sampleSegment:        "/activity/operations/" + sampleSegment,
		"/fleet":                              routeDevices,
		"/fleet/devices/" + sampleSegment:     "/devices/" + sampleSegment,
		"/vulnerabilities":                    routeVulnerabilities,
		"/notifications":                      routeNotifications,
		"/fleet/mdm-posture":                  routeDevicePosture,
		"/fleet/mdm-posture/" + sampleSegment: "/compliance/devices/" + sampleSegment,
	} {
		got, ok := redirectFor(routes, legacy)
		if !ok || got != want {
			t.Errorf("stored link %q redirects to %q (found %t), want %q", legacy, got, ok, want)
		}
	}
}

func TestCanonicalConsoleLinksBuilderFillsParametersInOrderAndEscapes(t *testing.T) {
	t.Parallel()
	if got := consoleLink("https://console.example.test", routeOperationDetail, "a b/c"); got != "https://console.example.test/activity/operations/a%20b%2Fc" {
		t.Fatalf("operation link = %q", got)
	}
	if got := consoleLink("https://console.example.test", routeGovernance); got != "https://console.example.test/settings/governance" {
		t.Fatalf("governance link = %q", got)
	}
}

// Every console link in this package goes through consoleLink and the route
// constants, so the table above is the whole list. A hand-built path next to a
// public origin would bypass the guard.
func TestCanonicalConsoleLinksNoHandBuiltPathBesideThePublicOrigin(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("list package sources: %v", err)
	}
	handBuilt := regexp.MustCompile(`(?i)origin\s*\+\s*"/`)
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") || file == "console_links.go" {
			continue
		}
		source, err := fs.ReadFile(os.DirFS("."), file)
		if err != nil {
			t.Fatal(err)
		}
		for number, line := range strings.Split(string(source), "\n") {
			if handBuilt.MatchString(line) {
				t.Errorf("%s:%d builds a console path by hand beside the public origin; use consoleLink: %s", file, number+1, strings.TrimSpace(line))
			}
		}
	}
}
