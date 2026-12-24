package maintenance

import (
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// The telemetry vocabulary mirrors validDomain; a domain added here without
// its obs twin would silently drop every one of its maintenance tick signals.
func TestEveryMaintenanceDomainIsInTheTelemetryVocabulary(t *testing.T) {
	for _, domain := range []Domain{DomainRetention, DomainTransient, DomainInvitation, DomainQuota, DomainExternalDeviceMetadata} {
		if !validDomain(domain) || !obs.ValidMaintenanceDomain(obs.MaintenanceDomain(domain)) {
			t.Fatalf("maintenance domain %s is not in the telemetry vocabulary", domain)
		}
	}
}
