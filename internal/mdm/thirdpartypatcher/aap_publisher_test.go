package thirdpartypatcher

import (
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher/aaprelease"
)

// Every reviewed definition names the team that signs its app. For this title the
// installer package has another signer, so neither can stand for the other.
func TestReviewedDefinitionsNameTheAppTeam(t *testing.T) {
	title := AppAutoPatchTitle{PatcherLabel: "audacity", TargetBundleIdentifier: "org.audacityteam.audacity", PublisherTeamID: "6ZE93BN9HZ", Install: InstallUpdate}
	reviewed, ok := ReviewedDefinitions(aaprelease.Pinned(), title)
	if !ok {
		t.Fatal("the title has no reviewed definitions")
	}
	if got := reviewed.AppTeam(); got != "6EPAF2X3PR" || got == title.PublisherTeamID {
		t.Fatalf("app team = %q, want the label's expectedTeamID and not the installer's %q", got, title.PublisherTeamID)
	}
	reviewed.Files[2].SHA256 = reviewed.Files[0].SHA256
	if got := reviewed.AppTeam(); got != "" {
		t.Fatalf("a label that was not reviewed names team %q", got)
	}
}
