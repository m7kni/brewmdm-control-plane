package pkgcatalogue

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/titles"
)

type releaseFixtureTransport func(*http.Request) (*http.Response, error)

func (f releaseFixtureTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestCuratedReleaseResolvesAdvancingVersionWithoutUsingFeedDownloadURL(t *testing.T) {
	t.Parallel()
	source := titles.ReleaseSource{DiscoveryURL: "https://metadata.example.test/cask/example.json", InstallerURL: "https://vendor.example.test/Example-{version}.pkg", Token: "example", Channel: "stable", Architectures: []string{"arm64", "x86_64"}}
	for _, version := range []string{"1.2.3", "1.2.4"} {
		client := &http.Client{Transport: releaseFixtureTransport(func(req *http.Request) (*http.Response, error) {
			if req.URL.String() != source.DiscoveryURL {
				t.Fatalf("requested %s, not the discovery URL", req.URL)
			}
			raw := fmt.Sprintf(`{"token":"example","version":%q,"url":"https://unreviewed.example.test/Example.dmg"}`, version)
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(raw)), Request: req}, nil
		})}
		found, err := resolveCuratedRelease(t.Context(), client, source)
		if err != nil || found.version != version || found.installerURL != "https://vendor.example.test/Example-"+version+".pkg" {
			t.Fatalf("release = %+v, %v", found, err)
		}
	}
}

func TestCuratedReleaseUsesMozillaStableVersionForReviewedInstaller(t *testing.T) {
	t.Parallel()
	source := titles.ReleaseSource{
		DiscoveryURL:  "https://product-details.mozilla.org/1.0/firefox_versions.json",
		InstallerURL:  "https://vendor.example.test/{version}/Firefox%20{version}.pkg",
		Token:         "firefox",
		Channel:       "stable",
		Architectures: []string{"arm64", "x86_64"},
	}
	for _, tt := range []struct{ body, version string }{
		{`{"LATEST_FIREFOX_VERSION":"10.2.3","FIREFOX_ESR":"9.0.0esr"}`, "10.2.3"},
		{`{"FIREFOX_NIGHTLY":"12.0a1","LATEST_FIREFOX_VERSION":"10.2.4"}`, "10.2.4"},
		{`{"FIREFOX_ESR":"9.0.0esr","token":"firefox","version":"9.0.0"}`, ""},
		{`{"LATEST_FIREFOX_VERSION":"10.2.3","LATEST_FIREFOX_VERSION":"10.2.4"}`, ""},
		{`{"LATEST_FIREFOX_VERSION":"10.2b3"}`, ""},
	} {
		client := &http.Client{Transport: releaseFixtureTransport(func(req *http.Request) (*http.Response, error) {
			if req.URL.String() != source.DiscoveryURL {
				t.Fatalf("requested %s, not the discovery URL", req.URL)
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(tt.body)), Request: req}, nil
		})}
		found, err := resolveCuratedRelease(t.Context(), client, source)
		if tt.version == "" {
			if !errors.Is(err, ErrSourceUnavailable) || found != (curatedRelease{}) {
				t.Errorf("feed %s: release = %+v, %v; want no candidate and unavailable", tt.body, found, err)
			}
			continue
		}
		want := curatedRelease{version: tt.version, installerURL: "https://vendor.example.test/" + tt.version + "/Firefox%20" + tt.version + ".pkg"}
		if err != nil || found != want {
			t.Errorf("feed %s: release = %+v, %v; want %+v", tt.body, found, err, want)
		}
	}
}

func TestEdgeCuratedReleaseSelectsOnlyOneStableUniversalVendorPackage(t *testing.T) {
	t.Parallel()
	source := titles.ReleaseSource{
		DiscoveryURL:  "https://edgeupdates.microsoft.com/api/products",
		InstallerURL:  "https://vendor.example.test/packages/{release}/MicrosoftEdge-{version}.pkg",
		Token:         "microsoft-edge",
		Channel:       "stable",
		Architectures: []string{"arm64", "x86_64"},
	}
	const (
		version   = "10.2.3.4"
		installer = "https://vendor.example.test/packages/11111111-2222-4333-8444-555555555555/MicrosoftEdge-10.2.3.4.pkg"
		hash      = "ab00000000000000000000000000000000000000000000000000000000000000"
		artifact  = `{"ArtifactName":"pkg","Location":"` + installer + `","HashAlgorithm":"SHA256","Hash":"` + hash + `"}`
		release   = `{"Platform":"MacOS","Architecture":"universal","ProductVersion":"` + version + `","Artifacts":[` + artifact + `,{"ArtifactName":"plist"}]}`
		older     = `{"Platform":"MacOS","Architecture":"universal","ProductVersion":"10.1.0.0","Artifacts":[]}`
	)
	stable := func(releases string) string { return `[{"Product":"Stable","Releases":[` + releases + `]}]` }
	for _, tt := range []struct {
		name, body string
		accept     bool
	}{
		{"stable universal", `[{"Product":"Beta","Releases":[` + release + `]},` + strings.TrimPrefix(stable(older+`,`+release), `[`), true},
		{"wrong architecture", stable(strings.Replace(release, `"universal"`, `"arm64"`, 1)), false},
		{"wrong platform", stable(strings.Replace(release, `"MacOS"`, `"Windows"`, 1)), false},
		{"wrong channel", strings.Replace(stable(release), `"Stable"`, `"Beta"`, 1), false},
		{"unreviewed installer origin", stable(strings.Replace(release, "vendor.example.test", "other.example.test", 1)), false},
		{"invalid installer release ID", stable(strings.Replace(release, "11111111-2222-4333-8444-555555555555", "not-a-release-id", 1)), false},
		{"installer with query", stable(strings.Replace(release, installer, installer+"?source=other", 1)), false},
		{"missing hash", stable(strings.Replace(release, `,"Hash":"`+hash+`"`, "", 1)), false},
		{"short hash", stable(strings.Replace(release, hash, hash[:4], 1)), false},
		{"not a hex hash", stable(strings.Replace(release, hash, "zz"+hash[2:], 1)), false},
		{"wrong hash algorithm", stable(strings.Replace(release, "SHA256", "SHA1", 1)), false},
		{"duplicate hash", stable(strings.Replace(release, `"Hash":"`+hash+`"`, `"Hash":"`+hash+`","Hash":"`+hash+`"`, 1)), false},
		{"different installer version", stable(strings.Replace(release, "MicrosoftEdge-10.2.3.4", "MicrosoftEdge-10.2.3.5", 1)), false},
		{"ambiguous release", stable(release + `,` + release), false},
		{"ambiguous package", stable(strings.Replace(release, artifact, artifact+`,`+artifact, 1)), false},
		{"duplicate platform key", stable(strings.Replace(release, `"Platform":"MacOS"`, `"Platform":"Windows","Platform":"MacOS"`, 1)), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client := &http.Client{Transport: releaseFixtureTransport(func(req *http.Request) (*http.Response, error) {
				if req.URL.String() != source.DiscoveryURL {
					t.Fatalf("requested %s, not the discovery URL", req.URL)
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(tt.body)), Request: req}, nil
			})}
			found, err := resolveCuratedRelease(t.Context(), client, source)
			if tt.accept {
				if err != nil || found.version != version || found.installerURL != installer {
					t.Fatalf("release = %+v, %v; want %s at %s", found, err, version, installer)
				}
			} else if !errors.Is(err, ErrSourceUnavailable) || found != (curatedRelease{}) {
				t.Fatalf("release = %+v, %v; want no candidate and unavailable", found, err)
			}
		})
	}
}

func TestCuratedReleaseRefusesAmbiguousAndFailedChecks(t *testing.T) {
	t.Parallel()
	source := titles.ReleaseSource{DiscoveryURL: "https://metadata.example.test/cask/example.json", InstallerURL: "https://vendor.example.test/latest.pkg", Token: "example", Channel: "stable", Architectures: []string{"arm64", "x86_64"}}
	for _, tt := range []struct {
		status int
		body   string
	}{
		{http.StatusOK, `{"token":"example","version":"1.2.3","version":"1.2.4"}`},
		{http.StatusOK, `{"token":"example","version":"latest"}`},
		{http.StatusOK, `{"token":"different","version":"1.2.3"}`},
		{http.StatusServiceUnavailable, `{"token":"example","version":"1.2.3"}`},
	} {
		client := &http.Client{Transport: releaseFixtureTransport(func(req *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: tt.status, Body: io.NopCloser(strings.NewReader(tt.body)), Request: req}, nil
		})}
		if found, err := resolveCuratedRelease(t.Context(), client, source); !errors.Is(err, ErrSourceUnavailable) || found != (curatedRelease{}) {
			t.Fatalf("release = %+v, %v; want no candidate and unavailable", found, err)
		}
	}
}

func TestCuratedReleaseRefusesUnsupportedArchitectureBeforeFetching(t *testing.T) {
	t.Parallel()
	source := titles.ReleaseSource{DiscoveryURL: "https://metadata.example.test/cask/example.json", InstallerURL: "https://vendor.example.test/latest.pkg", Token: "example", Channel: "stable", Architectures: []string{"ppc64"}}
	client := &http.Client{Transport: releaseFixtureTransport(func(req *http.Request) (*http.Response, error) {
		t.Fatalf("unsupported architecture fetched %s", req.URL)
		return nil, ErrSourceUnavailable
	})}
	if _, err := resolveCuratedRelease(t.Context(), client, source); !errors.Is(err, ErrSourceUnavailable) {
		t.Fatalf("resolve = %v; want unsupported source refusal", err)
	}
}
