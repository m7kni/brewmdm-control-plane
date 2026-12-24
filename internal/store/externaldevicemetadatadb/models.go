package externaldevicemetadatadb

import (
	"context"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/externaldevicemetadata"
)

// ReadStore is the narrow query surface consumed by the console composition.
// Each method returns source-labelled records; it does not merge external
// values into the agent observation.
type ReadStore interface {
	ListProviderSummaries(context.Context) ([]externaldevicemetadata.ProviderSummary, error)
	ListExternalDevices(context.Context, uuid.UUID, string) (externaldevicemetadata.ExternalDevicePage, error)
	ListUncorrelatedEndpoints(context.Context, uuid.UUID) (externaldevicemetadata.UncorrelatedEndpointPage, error)
	DeviceMetadata(context.Context, uuid.UUID, uuid.UUID) (externaldevicemetadata.DeviceMetadataView, error)
}
