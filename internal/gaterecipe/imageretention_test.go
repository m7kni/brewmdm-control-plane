package gaterecipe

import (
	"regexp"
	"strings"
	"testing"
)

// The caller owns the release retention contract. A change to the shared workflow's default
// must not make a digest eligible for deletion just because it also carries an old edge tag.
func TestRegistryCleanupKeepsReleaseTaggedImages(t *testing.T) {
	t.Parallel()
	var workflow struct {
		Jobs map[string]struct {
			With struct {
				Packages      string `yaml:"packages"`
				ProtectedTags string `yaml:"protected-tags"`
			} `yaml:"with"`
		} `yaml:"jobs"`
	}
	readYAML(t, ".github/workflows/ghcr-cleanup.yml", &workflow)
	with := workflow.Jobs["prune"].With
	found := false
	for _, pkg := range strings.Split(with.Packages, ",") {
		found = found || strings.TrimSpace(pkg) == "brewmdm-control-plane"
	}
	if !found {
		t.Fatal("registry cleanup does not cover the current control-plane package")
	}
	if with.ProtectedTags == "" {
		t.Fatal("registry cleanup must explicitly protect release tags")
	}
	protected, err := regexp.Compile(with.ProtectedTags)
	if err != nil {
		t.Fatalf("invalid protected-tags pattern: %v", err)
	}
	for _, tag := range []string{"latest", "main", "2", "2.0", "2.0.0", "v2.0.0"} {
		if !protected.MatchString(tag) {
			t.Errorf("registry cleanup may delete a digest tagged %q", tag)
		}
	}
	for _, tag := range []string{"main-1a2b3c4", "buildcache-main", "v2.0.0-rc.1"} {
		if protected.MatchString(tag) {
			t.Errorf("registry cleanup cannot age out a digest with only the tag %q", tag)
		}
	}
}
