// Package deviceread builds the safe, read-only MDM device projection.
package deviceread

import protocol "github.com/m7kni/brewmdm-protocol/go/protocol"

const (
	ProfileCollectionUnavailable = "unavailable"
	ProfileCollectionObserved    = "observed"
	ProfileSourceRawUpload       = "raw_upload"
	ProfileSourceEnrolment       = "enrolment"
	ProfileSourceOther           = "other"
	PrivacyGrantsNotCollected    = "not-collected"
)

// ProfileIdentity is the two-field identity required for attribution. Neither
// identifier nor UUID alone is sufficient to attribute an installed profile.
type ProfileIdentity struct {
	Identifier string
	UUID       string
}

// Profile describes a device-reported installed configuration profile. It is
// a fact, not evidence that a queued delivery was accepted or applied.
type Profile struct {
	Identifier   string  `json:"identifier"`
	UUID         string  `json:"uuid"`
	DisplayName  *string `json:"displayName"`
	Organization *string `json:"organization"`
	InstalledAt  *string `json:"installedAt"`
	Scope        string  `json:"scope"`
	Source       string  `json:"source"`
}

// Profiles preserves the protocol distinction between a collection that was
// unavailable and a collection that was observed empty.
type Profiles struct {
	Status string    `json:"status"`
	Items  []Profile `json:"items"`
}

// MDMProfileObservation is the safe scalar subset of a ProfileList result.
// It deliberately excludes PayloadContent and every certificate or payload
// byte that an MDM client may include in its full reply.
type MDMProfileObservation struct {
	Identifier   string
	UUID         string
	DisplayName  *string
	Organization *string
	Managed      bool
}

// MDMProfile is a ProfileList item reported by the MDM channel itself. Its
// source is only a delivery attribution over an exact identifier-and-UUID
// pair; it is not evidence that an endpoint owns that channel.
type MDMProfile struct {
	Identifier   string  `json:"identifier"`
	UUID         string  `json:"uuid"`
	DisplayName  *string `json:"displayName"`
	Organization *string `json:"organization"`
	Managed      bool    `json:"managed"`
	Source       string  `json:"source"`
}

// MDMProfiles preserves the distinction between an unavailable ProfileList
// response and one which explicitly reported no installed profiles.
type MDMProfiles struct {
	Status string       `json:"status"`
	Items  []MDMProfile `json:"items"`
}

// DaemonPrivacyGrants preserves a missing collector member independently
// from the collector's explicit undetermined result.
type DaemonPrivacyGrants struct {
	Status         string  `json:"status"`
	FullDiskAccess *string `json:"fullDiskAccess"`
	AppManagement  *string `json:"appManagement"`
}

// ProjectProfiles copies only the bounded device-fact profile fields and
// attributes a source on an exact identifier-and-UUID pair. Enrolment takes
// precedence over an uploaded profile only for its own deterministic pair.
func ProjectProfiles(observed *[]protocol.ConfigurationProfileV1, uploaded []ProfileIdentity, enrolment ProfileIdentity) Profiles {
	if observed == nil {
		return Profiles{Status: ProfileCollectionUnavailable, Items: []Profile{}}
	}
	uploadedPairs := make(map[string]struct{}, len(uploaded))
	for _, profile := range uploaded {
		uploadedPairs[profilePair(profile.Identifier, profile.UUID)] = struct{}{}
	}
	result := Profiles{Status: ProfileCollectionObserved, Items: make([]Profile, 0, len(*observed))}
	for _, profile := range *observed {
		source := ProfileSourceOther
		pair := profilePair(profile.Identifier, profile.UUID)
		if pair == profilePair(enrolment.Identifier, enrolment.UUID) {
			source = ProfileSourceEnrolment
		} else if _, ok := uploadedPairs[pair]; ok {
			source = ProfileSourceRawUpload
		}
		result.Items = append(result.Items, Profile{
			Identifier: profile.Identifier, UUID: profile.UUID, DisplayName: profile.DisplayName,
			Organization: profile.Organization, InstalledAt: profile.InstalledAt, Scope: profile.Scope, Source: source,
		})
	}
	return result
}

// ProjectMDMProfiles attributes only the safe scalar profile facts that an
// acknowledged MDM ProfileList reply projected. Enrolment takes precedence
// only for its deterministic pair.
func ProjectMDMProfiles(observed *[]MDMProfileObservation, uploaded []ProfileIdentity, enrolment ProfileIdentity) MDMProfiles {
	if observed == nil {
		return MDMProfiles{Status: ProfileCollectionUnavailable, Items: []MDMProfile{}}
	}
	uploadedPairs := make(map[string]struct{}, len(uploaded))
	for _, profile := range uploaded {
		uploadedPairs[profilePair(profile.Identifier, profile.UUID)] = struct{}{}
	}
	result := MDMProfiles{Status: ProfileCollectionObserved, Items: make([]MDMProfile, 0, len(*observed))}
	for _, profile := range *observed {
		source := ProfileSourceOther
		pair := profilePair(profile.Identifier, profile.UUID)
		if pair == profilePair(enrolment.Identifier, enrolment.UUID) {
			source = ProfileSourceEnrolment
		} else if _, ok := uploadedPairs[pair]; ok {
			source = ProfileSourceRawUpload
		}
		result.Items = append(result.Items, MDMProfile{
			Identifier: profile.Identifier, UUID: profile.UUID, DisplayName: profile.DisplayName,
			Organization: profile.Organization, Managed: profile.Managed, Source: source,
		})
	}
	return result
}

func ProjectDaemonPrivacyGrants(observed *protocol.DaemonPrivacyGrantsV1) DaemonPrivacyGrants {
	if observed == nil {
		return DaemonPrivacyGrants{Status: PrivacyGrantsNotCollected}
	}
	fullDiskAccess, appManagement := observed.FullDiskAccess, observed.AppManagement
	return DaemonPrivacyGrants{Status: ProfileCollectionObserved, FullDiskAccess: &fullDiskAccess, AppManagement: &appManagement}
}

func profilePair(identifier, profileUUID string) string {
	return identifier + "\x00" + profileUUID
}
