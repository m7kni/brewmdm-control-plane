package dependencyedge

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/repotest"
)

func TestDecodeProtocolConformanceVectorPreservesBothEdgeFamilies(t *testing.T) {
	raw := readDependencyEdgeConformanceVector(t)
	document, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(document.Packages) != 1 || len(document.Packages[0].DeclaredDependencies) != 1 || len(document.Packages[0].InstalledDependencies) != 1 {
		t.Fatalf("families=%#v, want the conformance vector's distinct declared and installed edges", document.Packages)
	}
}

func TestDecodeProtocolConformanceVectorRejectsMutatedContract(t *testing.T) {
	raw := readDependencyEdgeConformanceVector(t)
	for _, mutation := range []struct {
		name string
		raw  []byte
	}{
		{name: "extra top-level key", raw: []byte(strings.TrimSuffix(string(raw), "}\n") + `,"unexpected":true}`)},
		{name: "wrong hash revision", raw: []byte(strings.Replace(string(raw), `"hashRevision": "brewmdm.homebrew-dependency-edges/v1"`, `"hashRevision": "wrong"`, 1))},
	} {
		t.Run(mutation.name, func(t *testing.T) {
			if _, err := Decode(mutation.raw); err == nil {
				t.Fatal("Decode() accepted mutated vector")
			}
		})
	}
}

func readDependencyEdgeConformanceVector(t *testing.T) []byte {
	t.Helper()
	repositoryRoot := repotest.Root(t)
	// CI clones protocol into .private-dependencies/protocol at the pinned
	// revision, which is authoritative. The siblings are a local convenience:
	// both directory names are accepted so this resolves before and after the
	// 2026-08-19 rename to match the GitHub repository names. A detached gate
	// worktree therefore has to sit under ~/repos/brewmdm, as the documented
	// procedure already creates it, so that ".." finds the sibling checkout.
	// Taking the root from an environment variable instead would make this a
	// gosec G703 taint path, which is not worth a suppression in a fixture.
	vector := filepath.Join("vectors", "valid", "homebrew-dependency-edges-v1.json")
	candidates := []string{
		filepath.Join(repositoryRoot, ".private-dependencies", "protocol", vector),
		filepath.Join(repositoryRoot, "..", "brewmdm-protocol", vector),
		filepath.Join(repositoryRoot, "..", "protocol", vector),
	}
	for _, candidate := range candidates {
		raw, err := os.ReadFile(candidate) // #nosec G304 -- candidates are fixed repository-relative test paths.
		if err == nil {
			return raw
		}
	}
	t.Fatalf("read protocol dependency-edge conformance vector from %v", candidates)
	return nil
}
