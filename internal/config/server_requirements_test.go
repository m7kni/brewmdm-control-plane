package config_test

import (
	"io/fs"
	"reflect"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
)

func TestServerRuntimeRequirementsPinsCurrentServerNeeds(t *testing.T) {
	t.Parallel()

	got := config.ServerRuntimeRequirements()
	want := config.ServerRequirements{
		RequiredHostBindSurfaces: []config.HostBindSurfaceRequirement{
			{
				Purpose:      "PostgreSQL server-identity CA certificate",
				ProcessPath:  "/run/brewmdm/postgres-ca.crt",
				Kind:         config.HostBindSurfaceFile,
				ReadOnly:     true,
				RequiredWhen: config.RequirementAlways,
			},
			{
				Purpose:      "notification destination files",
				ProcessPath:  "/var/lib/brewmdm/notifications",
				Kind:         config.HostBindSurfaceDirectory,
				ReadOnly:     true,
				RequiredWhen: config.RequirementWhenNotificationConfigured,
			},
		},
		NotificationDestinations: config.NotificationDestinationRequirements{
			DirectoryPath: "/var/lib/brewmdm/notifications",
			OwnerUID:      65532,
			SlackFileMode: fs.FileMode(0o600),
		},
		RequiresNonInternalEgress: true,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ServerRuntimeRequirements() = %#v, want %#v", got, want)
	}
}

func TestServerRuntimeRequirementsReturnsIndependentSurfaceSlices(t *testing.T) {
	t.Parallel()

	first := config.ServerRuntimeRequirements()
	first.RequiredHostBindSurfaces[0].Purpose = "mutated"
	second := config.ServerRuntimeRequirements()
	if second.RequiredHostBindSurfaces[0].Purpose == "mutated" {
		t.Fatal("ServerRuntimeRequirements() exposed mutable contract state")
	}
}
