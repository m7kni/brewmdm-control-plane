package runtimesettings

import (
	"context"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

func platformSSOMetadata(key, label, description string) Metadata {
	return Metadata{Key: "mdm.ade.platformSso." + key, Group: groupADE, GroupLabel: "Automated Device Enrolment",
		Label: label, Description: description, Scope: "Macs assigned to the selected ADE profiles", Applies: "On the next Setup Assistant request."}
}

// PlatformSSOSettings is the current Setup Assistant policy. No profile IDs
// means ordinary enrolment; an incomplete selected policy must not be applied.
type PlatformSSOSettings struct {
	Tenant                  uuid.UUID
	ProfileURL, ManifestURL string
	Profiles                []string
}

// PlatformSSO reads the policy in one statement so a request does not mix
// values from several snapshots of Settings.
func (s *Store) PlatformSSO(ctx context.Context) (PlatformSSOSettings, error) {
	settings, err := s.read(ctx, PlatformSSOTenant.Key(), PlatformSSOProfileURL.Key(), PlatformSSOManifestURL.Key(), PlatformSSOProfiles.Key())
	if err != nil {
		return PlatformSSOSettings{}, err
	}
	profiles, err := PlatformSSOProfiles.Get(ctx, settings)
	if err != nil || len(profiles) == 0 {
		return PlatformSSOSettings{}, err
	}
	tenant, err := PlatformSSOTenant.Get(ctx, settings)
	if err != nil {
		return PlatformSSOSettings{}, err
	}
	id, _ := canonicalid.Read(tenant) // The registered setting admits only a UUID or its empty default.
	profileURL, err := PlatformSSOProfileURL.Get(ctx, settings)
	if err != nil {
		return PlatformSSOSettings{}, err
	}
	manifestURL, err := PlatformSSOManifestURL.Get(ctx, settings)
	if err != nil {
		return PlatformSSOSettings{}, err
	}
	return PlatformSSOSettings{Tenant: id, ProfileURL: profileURL, ManifestURL: manifestURL, Profiles: profiles}, nil
}
