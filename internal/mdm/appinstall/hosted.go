package appinstall

import "github.com/google/uuid"

// HostedRoutePrefix is where this server serves hosted package deliveries.
const HostedRoutePrefix = "/mdm/v1/package-catalogue/"

// ValidHostedOrigin reports whether origin is a canonical HTTPS origin a hosted
// delivery can be issued from.
func ValidHostedOrigin(origin string) bool { return validManifestOrigin(origin) }

// hostedManifestLocator names a hosted delivery's manifest in its record. No
// route serves it: a Mac is only ever sent a signed URL.
func hostedManifestLocator(delivery uuid.UUID) string {
	return HostedRoutePrefix + delivery.String() + "/manifest"
}

// HostedCommandBody is the one body a hosted delivery's command is stored with.
// It is never sent: the connect queue builds the real body, with a fresh signed
// manifest URL, each time it sends the command, and parks the command when it
// cannot. It also marks the delivery as hosted.
func HostedCommandBody() []byte { return []byte("BREWMDM-SEALED:InstallEnterpriseApplication") }

// HostedInstallCommand is the body sent for a hosted delivery.
func HostedInstallCommand(commandUUID, manifestURL string) ([]byte, error) {
	return installCommand(commandUUID, manifestURL)
}
