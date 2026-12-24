package appinstall

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

const (
	macAgentRepository     = "m7kni/brewmdm-macos-agent"
	productionAgentPackage = "app.brewmdm.agent.production"
	productionSuffix       = "-production"
)

var (
	errFreshMacReleaseUnavailable = errors.New("fresh-Mac release channel unavailable")
	agentReleaseVersion           = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-wave\.([1-9][0-9]*)\.[0-9a-f]{7,12})?$`)
)

// WithFreshMacReleaseTransport sets the network edge before serving. The
// service uses the public GitHub API without credentials by default.
func (service *Service) WithFreshMacReleaseTransport(transport http.RoundTripper) *Service {
	service.freshMacReleaseTransport = transport
	return service
}

type githubMacRelease struct {
	Tag        string           `json:"tag_name"`
	Draft      bool             `json:"draft"`
	PreRelease bool             `json:"prerelease"`
	Assets     []githubMacAsset `json:"assets"`
}

type githubMacAsset struct {
	Name   string `json:"name"`
	State  string `json:"state"`
	URL    string `json:"browser_download_url"`
	Digest string `json:"digest"`
	Size   int64  `json:"size"`
}

type agentVersionOrder [4]uint64

// The fourth field is the wave, ordered numerically. A final (non-wave)
// version sorts after every wave of the same version. The commit suffix is
// identity, not chronology: one wave cannot outrank another by hash.
func macAgentVersion(value string) (agentVersionOrder, bool) {
	var version agentVersionOrder
	match := agentReleaseVersion.FindStringSubmatch(strings.TrimSuffix(value, productionSuffix))
	if match == nil {
		return version, false
	}
	for i, part := range match[1:] {
		if part == "" {
			version[i] = math.MaxUint64
			continue
		}
		parsed, err := strconv.ParseUint(part, 10, 64)
		if err != nil || parsed == math.MaxUint64 {
			return version, false
		}
		version[i] = parsed
	}
	return version, true
}

func compareMacAgentVersions(a, b agentVersionOrder) int {
	for i := range a {
		if c := cmp.Compare(a[i], b[i]); c != 0 {
			return c
		}
	}
	return 0
}

type macReleasePair struct {
	preparation runtimesettings.FreshMacPackagePin
	agent       runtimesettings.FreshMacPackagePin
}

func (service *Service) resolveFreshMacRelease(ctx context.Context, channel string) (macReleasePair, error) {
	client := http.Client{Transport: service.freshMacReleaseTransport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	const endpoint = "https://api.github.com/repos/" + macAgentRepository + "/releases?per_page=100"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return macReleasePair{}, errFreshMacReleaseUnavailable
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := client.Do(req)
	if err != nil {
		return macReleasePair{}, errFreshMacReleaseUnavailable
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return macReleasePair{}, errFreshMacReleaseUnavailable
	}
	const maxMetadataBytes = 4 << 20
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxMetadataBytes+1))
	var releases []githubMacRelease
	if err != nil || len(raw) > maxMetadataBytes || json.Unmarshal(raw, &releases) != nil {
		return macReleasePair{}, errFreshMacReleaseUnavailable
	}
	return selectFreshMacRelease(releases, channel)
}

func selectFreshMacRelease(releases []githubMacRelease, channel string) (macReleasePair, error) {
	var offset int
	switch channel {
	case "latest":
	case "latest -1":
		offset = 1
	case "latest -2":
		offset = 2
	default:
		return macReleasePair{}, errFreshMacReleaseUnavailable
	}
	type candidate struct {
		release        githubMacRelease
		order          agentVersionOrder
		packageVersion string
	}
	var stable []candidate
	for _, release := range releases {
		version := strings.TrimPrefix(release.Tag, "v")
		order, ok := macAgentVersion(version)
		// A tag that was released without files is no package release. One with
		// only some of its files is, and is refused below when it is chosen.
		if release.Draft || release.PreRelease || !ok || len(release.Assets) == 0 {
			continue
		}
		stable = append(stable, candidate{release, order, strings.TrimSuffix(version, productionSuffix) + productionSuffix})
	}
	slices.SortFunc(stable, func(a, b candidate) int { return compareMacAgentVersions(b.order, a.order) })
	if len(stable) <= offset {
		return macReleasePair{}, errFreshMacReleaseUnavailable
	}
	// Do not re-interpret the chosen channel as another release when it is
	// ambiguous, missing an asset, or has no digest yet.
	for i := 1; i <= offset+1 && i < len(stable); i++ {
		if stable[i-1].order == stable[i].order {
			return macReleasePair{}, errFreshMacReleaseUnavailable
		}
	}
	selected := stable[offset]
	prep, prepOK := freshMacAssetPin(selected.release, "BrewMDM-Homebrew-Preparation-", productionAgentPackage+preparationSuffix, selected.packageVersion)
	agent, agentOK := freshMacAssetPin(selected.release, "BrewMDM-", productionAgentPackage, selected.packageVersion)
	if !prepOK || !agentOK {
		return macReleasePair{}, errFreshMacReleaseUnavailable
	}
	return macReleasePair{preparation: prep, agent: agent}, nil
}

func freshMacAssetPin(release githubMacRelease, prefix, bundle, version string) (runtimesettings.FreshMacPackagePin, bool) {
	name := prefix + version + ".pkg"
	canonicalURL := "https://github.com/" + macAgentRepository + "/releases/download/" + release.Tag + "/" + name
	var pin runtimesettings.FreshMacPackagePin
	for _, asset := range release.Assets {
		if asset.Name != name {
			continue
		}
		if pin.URL != "" || asset.State != "uploaded" || asset.URL != canonicalURL || !strings.HasPrefix(asset.Digest, "sha256:") {
			return runtimesettings.FreshMacPackagePin{}, false
		}
		var ok bool
		material := strings.Join([]string{bundle, version, strings.TrimPrefix(asset.Digest, "sha256:"), strconv.FormatInt(asset.Size, 10), canonicalURL}, " ")
		pin, ok = runtimesettings.ParseFreshMacPackagePin(material, SequenceStep(bundle) == StepPreparation)
		if !ok {
			return runtimesettings.FreshMacPackagePin{}, false
		}
	}
	return pin, pin.URL != ""
}

// reportedProductionAgent only uses receipt evidence from this authentication
// generation. A receipt retained from before a wipe must not skip delivery.
func reportedProductionAgent(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, desired string) (*statusfacts.PackageObservation, error) {
	want, ok := macAgentVersion(desired)
	if !ok {
		return nil, nil
	}
	document, available, err := statusfacts.ReadEnrolmentWithAvailability(ctx, tx, enrolment)
	if err != nil || !available {
		return nil, err
	}
	for _, item := range document.Items {
		if item.StatusItem != "package.list" {
			continue
		}
		packages, err := item.PackageList()
		if err != nil {
			return nil, err
		}
		for _, pkg := range packages {
			if pkg.Identifier != productionAgentPackage || pkg.InstalledVersion() == nil {
				continue
			}
			if installed, ok := macAgentVersion(*pkg.Version); !ok || compareMacAgentVersions(installed, want) >= 0 {
				return &pkg, nil
			}
		}
		break
	}
	return nil, nil
}
