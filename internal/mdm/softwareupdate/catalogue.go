package softwareupdate

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
)

type catalogueRecord struct {
	ProductVersion      string
	Build               string
	ProductVersionExtra *string
	PrerequisiteBuild   *string
	PostingDate         string
	ExpirationDate      string
	SupportedDevices    []string
}

func ParseCatalogue(raw []byte) (Catalogue, error) { return parseCatalogueFamily(raw, "macOS") }

// ParseIOSCatalogue reads the iOS releases (iPhone and iPad) from the same
// recorded catalogue document the macOS parser reads, with the same record
// validation. It never changes what the macOS parser accepts.
func ParseIOSCatalogue(raw []byte) (Catalogue, error) { return parseCatalogueFamily(raw, "iOS") }

// ParseLatestCatalogue reads both update families from the same snapshot. Missing
// or invalid iOS entries supply no mobile targets and do not invalidate the Mac
// catalogue already accepted by the poller.
func ParseLatestCatalogue(raw []byte) (Catalogue, error) {
	catalogue, err := ParseCatalogue(raw)
	if err != nil {
		return Catalogue{}, err
	}
	if mobile, err := ParseIOSCatalogue(raw); err == nil {
		catalogue.Releases = append(catalogue.Releases, mobile.Releases...)
	}
	return catalogue, nil
}

func parseCatalogueFamily(raw []byte, family string) (Catalogue, error) {
	if len(raw) == 0 || len(raw) > MaximumCatalogueBytes {
		return Catalogue{}, errors.New("invalid catalogue size")
	}
	var document map[string]json.RawMessage
	if err := json.Unmarshal(raw, &document); err != nil || document == nil {
		return Catalogue{}, errors.New("invalid catalogue document")
	}
	catalogue := Catalogue{ParserVersion: 1, Releases: []Release{}}
	identities := map[string]int{}
	for _, set := range []struct{ name, source string }{{"PublicAssetSets", "public"}, {"AssetSets", "managed"}, {"PublicBackgroundSecurityImprovements", "background-security-improvement"}} {
		value, exists := document[set.name]
		if !exists {
			continue
		}
		var platforms map[string]json.RawMessage
		if err := json.Unmarshal(value, &platforms); err != nil || platforms == nil {
			return Catalogue{}, errors.New("invalid catalogue set")
		}
		familyRecords, exists := platforms[family]
		if !exists {
			continue
		}
		var records []catalogueRecord
		if err := json.Unmarshal(familyRecords, &records); err != nil || records == nil {
			return Catalogue{}, fmt.Errorf("invalid %s catalogue", family)
		}
		for _, record := range records {
			if err := validateCatalogueRecord(record, set.source); err != nil {
				return Catalogue{}, err
			}
			release := Release{OSFamily: family, ProductVersion: record.ProductVersion, Build: record.Build, ProductVersionExtra: record.ProductVersionExtra, PrerequisiteBuild: record.PrerequisiteBuild, Sources: []ReleaseSource{}}
			keyBytes, _ := json.Marshal([]any{release.OSFamily, release.ProductVersion, release.Build, release.ProductVersionExtra, release.PrerequisiteBuild})
			key := string(keyBytes)
			index, exists := identities[key]
			if !exists {
				index = len(catalogue.Releases)
				identities[key] = index
				catalogue.Releases = append(catalogue.Releases, release)
			}
			source := ReleaseSource{SourceSet: set.source, PostingDate: record.PostingDate, ExpirationDate: record.ExpirationDate, SupportedDevices: record.SupportedDevices}
			encoded, _ := json.Marshal(source)
			duplicate := false
			for _, old := range catalogue.Releases[index].Sources {
				oldEncoded, _ := json.Marshal(old)
				if string(encoded) == string(oldEncoded) {
					duplicate = true
					break
				}
			}
			if !duplicate {
				catalogue.Releases[index].Sources = append(catalogue.Releases[index].Sources, source)
			}
		}
	}
	if len(catalogue.Releases) == 0 {
		return Catalogue{}, fmt.Errorf("catalogue contains no %s releases", family)
	}
	return catalogue, nil
}
func validateCatalogueRecord(record catalogueRecord, source string) error {
	if _, err := compareVersions(record.ProductVersion, "0"); err != nil || record.Build == "" {
		return errors.New("invalid catalogue release")
	}
	posting, err := parseDate(record.PostingDate)
	if err != nil {
		return err
	}
	expiration, err := parseDate(record.ExpirationDate)
	if err != nil || !posting.Before(expiration) {
		return errors.New("invalid catalogue availability")
	}
	if len(record.SupportedDevices) == 0 {
		return errors.New("missing supported devices")
	}
	for _, device := range record.SupportedDevices {
		if device == "" {
			return errors.New("invalid supported device")
		}
	}
	if source == "background-security-improvement" {
		if record.ProductVersionExtra == nil || *record.ProductVersionExtra == "" || record.PrerequisiteBuild == nil || *record.PrerequisiteBuild == "" {
			return errors.New("missing supplemental prerequisite")
		}
	} else if record.ProductVersionExtra != nil || record.PrerequisiteBuild != nil {
		return errors.New("unexpected ordinary supplemental fields")
	}
	return nil
}
func parseDate(value string) (time.Time, error) {
	parsed, err := time.Parse("2006-01-02", value)
	if err != nil || len(value) != 10 || parsed.Year() == 0 {
		return time.Time{}, errors.New("invalid catalogue date")
	}
	return parsed, nil
}
func witnessAvailable(source ReleaseSource, device string, now time.Time) bool {
	posting, err := parseDate(source.PostingDate)
	if err != nil {
		return false
	}
	expiration, err := parseDate(source.ExpirationDate)
	if err != nil {
		return false
	}
	utc := now.UTC()
	day := time.Date(utc.Year(), utc.Month(), utc.Day(), 0, 0, 0, 0, time.UTC)
	if day.Before(posting) || !day.Before(expiration) {
		return false
	}
	for _, candidate := range source.SupportedDevices {
		if candidate == device {
			return true
		}
	}
	return false
}
func releaseAvailable(release Release, device string, now time.Time) bool {
	for _, source := range release.Sources {
		if witnessAvailable(source, device, now) {
			return true
		}
	}
	return false
}
func hardwareItem(document statusfacts.DeviceFacts, family string) (Evidence[string], error) {
	if family == "iOS" {
		// The Apple catalogue uses product identifiers for iPhone and iPad.
		// device.model.identifier also exists on iOS 17, before device-id.
		return itemEvidence[string](document, "device.model.identifier")
	}
	return itemEvidence[string](document, "softwareupdate.device-id")
}

func ApplicableReleases(catalogue Catalogue, facts DeviceUpdateFacts, now time.Time) ([]ApplicableRelease, error) {
	if catalogue.ParserVersion != 1 || now.IsZero() {
		return nil, errors.New("invalid catalogue context")
	}
	document, err := validatedDocument(facts)
	if err != nil {
		return nil, err
	}
	device, err := hardwareItem(document, facts.family)
	if err != nil {
		return nil, err
	}
	if device.State != "reported" || device.Value == nil || *device.Value == "" {
		return nil, errors.New("software-update device identity unavailable")
	}
	version, err := itemEvidence[string](document, "device.operating-system.version")
	if err != nil {
		return nil, err
	}
	build, err := itemEvidence[string](document, "device.operating-system.build-version")
	if err != nil {
		return nil, err
	}
	result := make([]ApplicableRelease, 0, len(catalogue.Releases))
	for _, release := range catalogue.Releases {
		if facts.family != "" && release.OSFamily != facts.family {
			continue
		}
		item := ApplicableRelease{Release: release, Available: releaseAvailable(release, *device.Value, now)}
		if release.PrerequisiteBuild != nil {
			if version.State == "reported" && build.State == "reported" && version.Value != nil && build.Value != nil {
				cmp, err := compareVersions(*version.Value, release.ProductVersion)
				if err != nil {
					return nil, fmt.Errorf("prerequisite OS evidence: %w", err)
				}
				satisfied := cmp == 0 && *build.Value == *release.PrerequisiteBuild
				item.PrerequisiteSatisfied = &satisfied
			}
		}
		result = append(result, item)
	}
	// Stable ordering is presentation only; build strings are never ranked for selection.
	sort.SliceStable(result, func(i, j int) bool { return result[i].Release.ProductVersion < result[j].Release.ProductVersion })
	return result, nil
}
