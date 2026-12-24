package appinstall

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
)

type releaseListTransport string

func (list releaseListTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(string(list)))}, nil
}

// The agent repository tags each version as a release without files. A signed
// build is published as a release of its own, X.Y.Z-wave.N.<sha>, and holds both
// packages. #3418: the empty X.Y.Z sorts above its builds and took the channel.
func TestFreshMacChannelSkipsReleasesWithoutFiles(t *testing.T) {
	t.Parallel()
	const preparation, agent = "BrewMDM-Homebrew-Preparation-", "BrewMDM-"
	release := func(version string, packages ...string) map[string]any {
		assets := []map[string]any{}
		for _, prefix := range packages {
			name := prefix + version + "-production.pkg"
			assets = append(assets, map[string]any{"name": name, "state": "uploaded", "size": 11, "digest": "sha256:" + strings.Repeat("ab", 32),
				"browser_download_url": "https://github.com/m7kni/brewmdm-macos-agent/releases/download/v" + version + "/" + name})
		}
		return map[string]any{"tag_name": "v" + version, "draft": false, "prerelease": false, "assets": assets}
	}
	empty := []any{release("0.3.63"), release("0.3.62"), release("0.3.61")}
	newer := release("0.3.63-wave.36.abcdef1", preparation, agent)
	older := release("0.3.62-wave.35.abcdef0", preparation, agent)
	for name, test := range map[string]struct {
		releases []any
		channel  string
		want     string // The chosen version, or "" for a refusal.
	}{
		"latest":                            {slices.Concat(empty, []any{newer, older}), "latest", "0.3.63-wave.36.abcdef1"},
		"one before the latest":             {slices.Concat(empty, []any{newer, older}), "latest -1", "0.3.62-wave.35.abcdef0"},
		"an empty release is not a step":    {slices.Concat(empty, []any{newer, older}), "latest -2", ""},
		"every release is empty":            {empty, "latest", ""},
		"the agent package is missing":      {[]any{release("0.3.64-wave.37.abcdef2", preparation), newer}, "latest", ""},
		"the preparation package is absent": {[]any{release("0.3.64-wave.37.abcdef2", agent), newer}, "latest", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			list, err := json.Marshal(test.releases)
			if err != nil {
				t.Fatal(err)
			}
			service := (&Service{}).WithFreshMacReleaseTransport(releaseListTransport(list))
			got, err := service.resolveFreshMacRelease(t.Context(), test.channel)
			if test.want == "" {
				if !errors.Is(err, errFreshMacReleaseUnavailable) || got != (macReleasePair{}) {
					t.Fatalf("release = %+v, %v; want a refusal", got, err)
				}
				return
			}
			if want := test.want + "-production"; err != nil || got.agent.Version != want || got.preparation.Version != want {
				t.Fatalf("release = %q and %q, %v; want %q for both", got.preparation.Version, got.agent.Version, err, want)
			}
		})
	}
}
