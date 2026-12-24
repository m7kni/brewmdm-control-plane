package packagerollup

import "testing"

func TestDependencyCountSemanticsUseDeclaredEdgesOnly(t *testing.T) {
	if dependencyEdgeFamily != "declared" {
		t.Fatalf("dependency edge family=%q, want declared", dependencyEdgeFamily)
	}
}
