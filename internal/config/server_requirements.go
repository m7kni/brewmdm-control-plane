package config

import "io/fs"

// ServerRequirements describes deployment properties required by the server.
// It deliberately names process-visible surfaces rather than a deployment
// format, host paths, or network implementation. Deployment code translates
// this contract into its own configuration and proves the resulting effects.
type ServerRequirements struct {
	RequiredHostBindSurfaces  []HostBindSurfaceRequirement
	NotificationDestinations  NotificationDestinationRequirements
	RequiresNonInternalEgress bool
}

// HostBindSurfaceRequirement describes a process-visible surface that a
// deployment must make available from durable host-backed storage.
type HostBindSurfaceRequirement struct {
	Purpose      string
	ProcessPath  string
	Kind         HostBindSurfaceKind
	ReadOnly     bool
	RequiredWhen RequirementCondition
}

type HostBindSurfaceKind string

const (
	HostBindSurfaceFile      HostBindSurfaceKind = "file"
	HostBindSurfaceDirectory HostBindSurfaceKind = "directory"
)

// RequirementCondition states when a conditional surface becomes required.
type RequirementCondition string

const (
	RequirementAlways                     RequirementCondition = "always"
	RequirementWhenNotificationConfigured RequirementCondition = "a notification destination is configured"
)

// NotificationDestinationRequirements describes how deployment-provided
// notification destination files must be presented to the server.
type NotificationDestinationRequirements struct {
	DirectoryPath string
	OwnerUID      int
	SlackFileMode fs.FileMode
}

// ServerRuntimeRequirements returns the semantic deployment contract for this
// server. Callers receive independent slices so they cannot mutate the
// process-wide contract.
func ServerRuntimeRequirements() ServerRequirements {
	return ServerRequirements{
		RequiredHostBindSurfaces: []HostBindSurfaceRequirement{
			{
				Purpose:      "PostgreSQL server-identity CA certificate",
				ProcessPath:  "/run/brewmdm/postgres-ca.crt",
				Kind:         HostBindSurfaceFile,
				ReadOnly:     true,
				RequiredWhen: RequirementAlways,
			},
			{
				Purpose:      "notification destination files",
				ProcessPath:  "/var/lib/brewmdm/notifications",
				Kind:         HostBindSurfaceDirectory,
				ReadOnly:     true,
				RequiredWhen: RequirementWhenNotificationConfigured,
			},
		},
		NotificationDestinations: NotificationDestinationRequirements{
			DirectoryPath: "/var/lib/brewmdm/notifications",
			OwnerUID:      65532,
			SlackFileMode: 0o600,
		},
		RequiresNonInternalEgress: true,
	}
}
