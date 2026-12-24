package thirdpartypatcher

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the console fixture")

const consoleFixture = "../../../web/e2e/fixtures/third-party-patcher.json"

// The console spec reads the view and preview this server really serves.
func TestConsoleFixtureIsWhatTheServerServes(t *testing.T) {
	release, limits := fixture(t)
	settings, issues := Canonicalise(release, usable(release), limits)
	if len(issues) != 0 {
		t.Fatal(issues)
	}
	catalogue, err := NewCatalogue()
	if err != nil {
		t.Fatal(err)
	}
	service := &Service{catalogue: catalogue, limits: limits}
	preview, err := service.preview(DefaultRelease, settings)
	if err != nil {
		t.Fatal(err)
	}
	blocked := settings
	blocked.Values = map[string]any{}
	for key, value := range settings.Values {
		blocked.Values[key] = value
	}
	blocked.Values["BlockingProcessAction"] = "kill"
	unsafe, err := service.preview(DefaultRelease, blocked)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(map[string]any{
		"view": View{
			Groups: Groups, Releases: []ReleaseView{releaseView(release, nil)}, DefaultRelease: DefaultRelease, MaximumTitles: limits.Titles,
			Revisions: []RevisionSummary{}, Publications: []Publication{}, SaveAvailable: true, PublicationAvailable: true,
		},
		"preview": preview, "blocked": unsafe,
	}); err != nil {
		t.Fatal(err)
	}
	if *update {
		if err := os.WriteFile(consoleFixture, out.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	committed, err := os.ReadFile(consoleFixture)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(committed, out.Bytes()) {
		t.Fatal("the console fixture is stale: run this test with -update and review the difference")
	}
}
