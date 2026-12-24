package statusfacts

import (
	"encoding/json"
	"time"
)

// PackageObservation is one entry in the server's typed package.list projection.
// Identifier is the installer's package identifier, not an app bundle ID.
type PackageObservation struct {
	Identifier            string    `json:"identifier"`
	DeclarationIdentifier string    `json:"declaration-identifier"`
	Version               *string   `json:"version"`
	State                 *string   `json:"state"`
	ObservedAt            time.Time `json:"observedAt"`
	ReportID              string    `json:"reportId"`
}

// InstalledVersion returns the reported installer version only for an installed
// package. It is not an observation of an app's version.
func (p PackageObservation) InstalledVersion() *string {
	if p.State != nil && *p.State == "installed" && p.Version != nil && *p.Version != "" {
		return p.Version
	}
	return nil
}

// PackageList contains the entries of one proven enrolment's package status.
type PackageList []PackageObservation

// PackageList decodes a reported or partial package list from the typed status
// projection. The caller is responsible for selecting the enrolment and its
// current authentication generation before decoding.
func (item Item) PackageList() (PackageList, error) {
	if item.StatusItem != "package.list" || (item.State != "reported" && item.State != "partial") {
		return nil, nil
	}
	var packages PackageList
	if err := json.Unmarshal(item.Value, &packages); err != nil {
		return nil, err
	}
	return packages, nil
}

// ForDeclaration returns the unique package observation attributed to the
// exact configuration after publication. Apple does not report a server token,
// so a configuration identifier must not be reused to deliver a different
// package revision. An ambiguous list supplies no matching observation.
// Compare the entry's own timestamp: a later incremental report can leave an
// older entry in the projection.
func (packages PackageList) ForDeclaration(identifier string, publishedAt time.Time) *PackageObservation {
	if identifier == "" || publishedAt.IsZero() {
		return nil
	}
	var observation *PackageObservation
	for i := range packages {
		if packages[i].DeclarationIdentifier != identifier {
			continue
		}
		if observation != nil {
			return nil
		}
		observation = &packages[i]
	}
	if observation == nil || !observation.ObservedAt.After(publishedAt) {
		return nil
	}
	return observation
}
