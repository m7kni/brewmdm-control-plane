package pkgcatalogue

import (
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
)

// StateAwaitingHostedDelivery is a target whose desired revision has no
// versioned vendor URL, where reconcile would otherwise queue a delivery, on a
// server composed without private hosted delivery. Nothing is queued until
// that composition is selected or a revision with a vendor URL is desired.
const StateAwaitingHostedDelivery = "awaiting-hosted-delivery"

// EnableVendorDelivery lets Reconcile queue deliveries of revisions admitted
// from a versioned vendor URL through the enterprise application producer;
// the Mac fetches the vendor URL and checks the verified SHA-256 in its
// manifest. A revision with no vendor URL needs EnableHostedDelivery too, and
// waits without it. requester may be nil.
func (s *Service) EnableVendorDelivery(apps *appinstall.Service, requester *inventory.Service) error {
	if s == nil || apps == nil {
		return ErrDeliveryUnavailable
	}
	s.apps, s.inventory = apps, requester
	return nil
}

// holdForHostedDelivery turns a decision to queue a revision that has no
// vendor URL into a wait, when this deployment has no hosted package origin.
// Every other state is left as the shared rule decided it.
func (s *Service) holdForHostedDelivery(evaluated *evaluation) {
	if (evaluated.decision.action == "" && !evaluated.startClock) || evaluated.desired == nil || evaluated.desired.sourceURL != "" || s.packageOrigin != "" {
		return
	}
	evaluated.decision = decision{state: StateAwaitingHostedDelivery}
	evaluated.status.State = StateAwaitingHostedDelivery
	evaluated.startClock = false
	evaluated.scripts.start = ""
}
