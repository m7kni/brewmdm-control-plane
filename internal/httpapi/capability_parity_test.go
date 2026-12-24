package httpapi

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/repotest"
)

var capabilityKeyBlock = regexp.MustCompile(`(?s)export const capabilityKeys = \[(.*?)\] as const`)
var capabilityKey = regexp.MustCompile(`(?m)^\s*'([^']+)',\s*$`)

func TestConsoleCapabilitiesMatchBrowserSessionOpenAPI(t *testing.T) {
	t.Parallel()

	serverCapabilities := browserSessionCapabilities(t)
	clientCapabilities := consoleCapabilityKeys(t)
	serverOnly := capabilityDifference(serverCapabilities, clientCapabilities)
	clientOnly := capabilityDifference(clientCapabilities, serverCapabilities)
	if len(serverOnly) != 0 || len(clientOnly) != 0 {
		t.Fatalf("console capability drift: server-only=%s client-only=%s", strings.Join(serverOnly, ", "), strings.Join(clientOnly, ", "))
	}
}

func browserSessionCapabilities(t *testing.T) []string {
	t.Helper()
	document := foundationOpenAPI(false, false, false, false, false, false, false, false, false, false, false, true)
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	capabilities := schemas["BrowserSessionView"].(map[string]any)["properties"].(map[string]any)["capabilities"].(map[string]any)["items"].(map[string]any)["enum"].([]string)
	return slices.Clone(capabilities)
}

func consoleCapabilityKeys(t *testing.T) []string {
	t.Helper()
	path := filepath.Join(repotest.Root(t), "web", "src", "auth-client.ts")
	contents, err := os.ReadFile(path) // #nosec G304 -- fixed repository source checked by this test.
	if err != nil {
		t.Fatalf("read capability keys: %v", err)
	}
	block := capabilityKeyBlock.FindSubmatch(contents)
	if len(block) != 2 {
		t.Fatal("capabilityKeys block not found")
	}
	matches := capabilityKey.FindAllSubmatch(block[1], -1)
	keys := make([]string, 0, len(matches))
	for _, match := range matches {
		keys = append(keys, string(match[1]))
	}
	if len(keys) == 0 {
		t.Fatal("capabilityKeys has no entries")
	}
	return keys
}

func capabilityDifference(left, right []string) []string {
	rightSet := make(map[string]struct{}, len(right))
	for _, value := range right {
		rightSet[value] = struct{}{}
	}
	var difference []string
	for _, value := range left {
		if _, ok := rightSet[value]; !ok {
			difference = append(difference, value)
		}
	}
	sort.Strings(difference)
	return difference
}
