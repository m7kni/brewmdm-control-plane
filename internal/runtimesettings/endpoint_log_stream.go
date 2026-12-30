package runtimesettings

import (
	"context"

	"github.com/jackc/pgx/v5"
	contract "github.com/m7kni/brewmdm-protocol/go/endpointlogstream"
)

func endpointLogSetting(key, label, description, scope string, minimum, maximum, fallback int64) Setting[int64] {
	return Integer(Shipped, Metadata{
		Key: "endpointLogStream." + key, Group: groupEndpointLogs, GroupLabel: "Endpoint log storage",
		Label: label, Description: description, Scope: scope,
		Applies: "From the next new batch. Existing logs and receipts keep their retention periods.",
	}, "", minimum, maximum, fallback)
}

var (
	deviceStorage = endpointLogSetting("perDeviceStorageMiB", "Storage per device (MiB)",
		"BrewMDM refuses a new batch if it would take the device over this amount of retained log data. Set less than the instance limit.", "Each device with log streaming enabled",
		contract.EndpointLogStreamV1PerDeviceStorageMinimumMiB, contract.EndpointLogStreamV1PerDeviceStorageMaximumMiB, contract.EndpointLogStreamV1PerDeviceStorageMiB)
	instanceStorage = endpointLogSetting("perInstanceStorageMiB", "Storage per instance (MiB)",
		"BrewMDM refuses a new batch if it would take all retained device logs over this amount. Set more than the device limit.", "All devices together",
		contract.EndpointLogStreamV1PerInstanceStorageMinimumMiB, contract.EndpointLogStreamV1PerInstanceStorageMaximumMiB, contract.EndpointLogStreamV1PerInstanceStorageMiB)
	deviceRefusals = endpointLogSetting("perDeviceRefusedReceipts", "Refused receipts per device",
		"How many receipts BrewMDM keeps for batches refused at a storage limit. At this limit the device must retry later. Set less than the instance limit.", "Each device with log streaming enabled",
		contract.EndpointLogStreamV1PerDeviceRefusedReceiptsMinimum, contract.EndpointLogStreamV1PerDeviceRefusedReceiptsMaximum, contract.EndpointLogStreamV1PerDeviceRefusedReceipts)
	instanceRefusals = endpointLogSetting("perInstanceRefusedReceipts", "Refused receipts per instance",
		"How many receipts BrewMDM keeps for batches refused across all devices. At this limit devices must retry refused batches later. Set more than the device limit.", "All devices together",
		contract.EndpointLogStreamV1PerInstanceRefusedReceiptsMinimum, contract.EndpointLogStreamV1PerInstanceRefusedReceiptsMaximum, contract.EndpointLogStreamV1PerInstanceRefusedReceipts)
)

func init() {
	LessThan(Shipped, deviceStorage, instanceStorage)
	LessThan(Shipped, deviceRefusals, instanceRefusals)
}

// EndpointLogLimits bounds retained payload and refusal identities for a new batch.
type EndpointLogLimits struct {
	DeviceBytes, InstanceBytes       int64
	DeviceRefusals, InstanceRefusals int64
}

// EndpointLogLimits reads both ordered pairs in one snapshot of the admission transaction.
func (s *Store) EndpointLogLimits(ctx context.Context, tx pgx.Tx) (EndpointLogLimits, error) {
	source, err := s.ReadInTx(ctx, tx, deviceStorage.Key(), instanceStorage.Key(), deviceRefusals.Key(), instanceRefusals.Key())
	if err != nil {
		return EndpointLogLimits{}, err
	}
	device, instance, err := GetOrdered(ctx, source, deviceStorage, instanceStorage)
	if err != nil {
		return EndpointLogLimits{}, err
	}
	refused, total, err := GetOrdered(ctx, source, deviceRefusals, instanceRefusals)
	if err != nil {
		return EndpointLogLimits{}, err
	}
	return EndpointLogLimits{
		DeviceBytes:    device * contract.EndpointLogStreamV1StorageMiBBytes,
		InstanceBytes:  instance * contract.EndpointLogStreamV1StorageMiBBytes,
		DeviceRefusals: refused, InstanceRefusals: total,
	}, nil
}
