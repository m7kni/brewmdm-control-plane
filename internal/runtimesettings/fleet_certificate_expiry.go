package runtimesettings

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// FleetCertificateExpiryThreshold is the setting shared by the fleet report and
// its notice sweep. It is independent of the per-enrolment warning window.
type FleetCertificateExpiryThreshold struct {
	setting Setting[int64]
}

// RegisterFleetCertificateExpiryThreshold adds the setting to the supplied registry.
func RegisterFleetCertificateExpiryThreshold(registry *Registry) FleetCertificateExpiryThreshold {
	return FleetCertificateExpiryThreshold{setting: Integer(registry, Metadata{
		Key:         "mdm.inventory.certificateExpiryThresholdDays",
		Group:       groupInventory,
		GroupLabel:  "Device inventory",
		Label:       "Certificate expiry warning (days)",
		Description: "How many days before expiry a fleet certificate, or a certificate of the CA that signs enrolment identities, shows as expiring. Subscribe to device certificate expiry in Settings > Notifications to receive alerts. This does not change the warning on an individual enrolment record.",
		Scope:       "Whole fleet",
		Applies:     "At the next fleet certificate read or expiry check.",
	}, "", inventoryLimits.FleetCertificateExpiryThresholdMinimumDays, inventoryLimits.FleetCertificateExpiryThresholdMaximumDays, inventoryLimits.FleetCertificateExpiryThresholdDefaultDays)}
}

// Read returns the saved days and their duration in the caller's transaction.
// An absent setting follows the shipped default; an unreadable store fails the
// check rather than risking a notice at the wrong time.
func (threshold FleetCertificateExpiryThreshold) Read(ctx context.Context, settings *Store, tx pgx.Tx) (int64, time.Duration, error) {
	days, err := threshold.setting.Get(ctx, settings.InTx(tx))
	if err != nil {
		return 0, 0, err
	}
	return days, time.Duration(days) * (24 * time.Hour), nil
}
