package softwareupdate

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// devicesComplete reports whether the device list fits the target bound without
// reading it when the source can say so.
func (o *LatestOwner) devicesComplete(ctx context.Context, tx pgx.Tx) (bool, error) {
	if narrow, ok := o.devices.(LatestRoleDeviceSource); ok {
		return narrow.LatestDevicesComplete(ctx, tx)
	}
	_, complete, err := o.devices.LatestDevices(ctx, tx)
	return complete, err
}

// roleDevices returns the devices of one cohort, keyed by its role. A source
// that can read one cohort alone does, so storing one cohort never reads the
// other's devices.
func (o *LatestOwner) roleDevices(ctx context.Context, tx pgx.Tx, role string) (map[string][]LatestDevice, bool, error) {
	if narrow, ok := o.devices.(LatestRoleDeviceSource); ok {
		devices, complete, err := narrow.LatestRoleDevices(ctx, tx, role)
		return map[string][]LatestDevice{role: devices}, complete, err
	}
	return o.devices.LatestDevices(ctx, tx)
}
