package deviceread

import (
	"testing"

	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestProjectProfilesRequiresIdentifierAndUUIDForAttribution(t *testing.T) {
	t.Parallel()
	profiles := []protocol.ConfigurationProfileV1{
		{Identifier: "app.brewmdm.enrollment", UUID: "11111111-1111-4111-8111-111111111111", Scope: "device"},
		{Identifier: "example.upload", UUID: "22222222-2222-4222-8222-222222222222", Scope: "device"},
		{Identifier: "example.upload", UUID: "33333333-3333-4333-8333-333333333333", Scope: "device"},
	}
	result := ProjectProfiles(&profiles, []ProfileIdentity{{Identifier: "example.upload", UUID: "22222222-2222-4222-8222-222222222222"}}, ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: "11111111-1111-4111-8111-111111111111"})
	if result.Status != ProfileCollectionObserved || len(result.Items) != 3 {
		t.Fatalf("ProjectProfiles() = %#v", result)
	}
	if result.Items[0].Source != ProfileSourceEnrolment || result.Items[1].Source != ProfileSourceRawUpload || result.Items[2].Source != ProfileSourceOther {
		t.Fatalf("profile sources = %#v", result.Items)
	}
	if result := ProjectProfiles(nil, nil, ProfileIdentity{}); result.Status != ProfileCollectionUnavailable || len(result.Items) != 0 {
		t.Fatalf("unavailable profile collection = %#v", result)
	}
}

func TestProjectMDMProfilesPreservesProfileListCollectionStateAndAttribution(t *testing.T) {
	t.Parallel()
	observed := []MDMProfileObservation{
		{Identifier: "app.brewmdm.enrollment", UUID: "11111111-1111-4111-8111-111111111111", Managed: true},
		{Identifier: "example.upload", UUID: "22222222-2222-4222-8222-222222222222", Managed: false},
		{Identifier: "example.other", UUID: "33333333-3333-4333-8333-333333333333", Managed: true},
	}
	result := ProjectMDMProfiles(&observed, []ProfileIdentity{{Identifier: "example.upload", UUID: "22222222-2222-4222-8222-222222222222"}}, ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: "11111111-1111-4111-8111-111111111111"})
	if result.Status != ProfileCollectionObserved || len(result.Items) != 3 {
		t.Fatalf("ProjectMDMProfiles() = %#v", result)
	}
	if result.Items[0].Source != ProfileSourceEnrolment || result.Items[1].Source != ProfileSourceRawUpload || result.Items[2].Source != ProfileSourceOther {
		t.Fatalf("profile sources = %#v", result.Items)
	}
	if result.Items[0].Managed != true || result.Items[1].Managed != false {
		t.Fatalf("managed flags = %#v", result.Items)
	}
	if result := ProjectMDMProfiles(nil, nil, ProfileIdentity{}); result.Status != ProfileCollectionUnavailable || len(result.Items) != 0 {
		t.Fatalf("unavailable MDM profile collection = %#v", result)
	}
}

func TestProjectDaemonPrivacyGrantsKeepsAbsentAndUndeterminedDistinct(t *testing.T) {
	t.Parallel()
	if result := ProjectDaemonPrivacyGrants(nil); result.Status != PrivacyGrantsNotCollected || result.FullDiskAccess != nil || result.AppManagement != nil {
		t.Fatalf("absent privacy grants = %#v", result)
	}
	result := ProjectDaemonPrivacyGrants(&protocol.DaemonPrivacyGrantsV1{FullDiskAccess: "granted", AppManagement: "undetermined"})
	if result.Status != ProfileCollectionObserved || result.FullDiskAccess == nil || *result.FullDiskAccess != "granted" || result.AppManagement == nil || *result.AppManagement != "undetermined" {
		t.Fatalf("explicit privacy grants = %#v", result)
	}
}
