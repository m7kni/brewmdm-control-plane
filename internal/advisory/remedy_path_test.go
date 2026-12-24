package advisory

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var manifestRouteLine = regexp.MustCompile(`^\s*\{ id: '([^']+)', path: '([^']+)',.* legacyPath: '([^']+)' \},?$`)

// The remedy path is served to the console, which follows it as a link and
// decodes it exactly. It must be a canonical path the console mounts, never a
// legacy alias that only redirects. The route table is the console's own
// manifest, parsed here, so the check cannot drift from the router.
func TestProviderRemedyPathIsACanonicalConsoleRoute(t *testing.T) {
	t.Parallel()
	source, err := os.ReadFile(filepath.Join("..", "..", "web", "src", "app", "route-manifest.ts"))
	if err != nil {
		t.Fatalf("read the console route manifest: %v", err)
	}
	parsed, canonical := 0, false
	for _, line := range strings.Split(string(source), "\n") {
		match := manifestRouteLine.FindStringSubmatch(line)
		if match == nil {
			continue
		}
		parsed++
		path, legacy := match[2], match[3]
		if path == ProviderRemedyPath {
			canonical = true
		}
		if legacy == ProviderRemedyPath && legacy != path {
			t.Errorf("remedy path %q is the legacy alias of %q: serve the canonical path", ProviderRemedyPath, path)
		}
	}
	if parsed < 50 {
		t.Fatalf("parsed %d manifest routes, want the whole table (at least 50)", parsed)
	}
	if !canonical {
		t.Errorf("remedy path %q is not a canonical path in the console route manifest", ProviderRemedyPath)
	}
	if ProviderRemedyPath != "/software/vulnerabilities" {
		t.Errorf("remedy path = %q, want /software/vulnerabilities", ProviderRemedyPath)
	}
}
