package externaldevicemetadatadb

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/externaldevicemetadata"
	controlstore "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// ReadService re-authorizes the browser session inside the same read-only
// transaction used to project external and agent-observed facts.
type ReadService struct {
	pool *pgxpool.Pool
}

func NewReadService(pool *pgxpool.Pool) *ReadService {
	if pool == nil {
		return nil
	}
	return &ReadService{pool: pool}
}

func (service *ReadService) ListProviderSummaries(ctx context.Context, session auth.Session) ([]externaldevicemetadata.ProviderSummary, error) {
	var result []externaldevicemetadata.ProviderSummary
	err := service.authorized(ctx, session, func(store *Store) error {
		var err error
		result, err = store.ListProviderSummaries(ctx)
		return err
	})
	return result, err
}

func (service *ReadService) ListExternalDevices(ctx context.Context, session auth.Session, providerConfigurationID uuid.UUID, status string) (externaldevicemetadata.ExternalDevicePage, error) {
	var result externaldevicemetadata.ExternalDevicePage
	err := service.authorized(ctx, session, func(store *Store) error {
		var err error
		result, err = store.ListExternalDevices(ctx, providerConfigurationID, status)
		return err
	})
	return result, err
}

func (service *ReadService) ListUncorrelatedEndpoints(ctx context.Context, session auth.Session, providerConfigurationID uuid.UUID) (externaldevicemetadata.UncorrelatedEndpointPage, error) {
	var result externaldevicemetadata.UncorrelatedEndpointPage
	err := service.authorized(ctx, session, func(store *Store) error {
		var err error
		result, err = store.ListUncorrelatedEndpoints(ctx, providerConfigurationID)
		return err
	})
	return result, err
}

func (service *ReadService) DeviceMetadata(ctx context.Context, session auth.Session, endpointID, providerConfigurationID uuid.UUID) (externaldevicemetadata.DeviceMetadataView, error) {
	var result externaldevicemetadata.DeviceMetadataView
	err := service.authorized(ctx, session, func(store *Store) error {
		var err error
		result, err = store.DeviceMetadata(ctx, endpointID, providerConfigurationID)
		return err
	})
	return result, err
}

func (service *ReadService) authorized(ctx context.Context, session auth.Session, operation func(*Store) error) error {
	if service == nil || service.pool == nil || ctx == nil || operation == nil {
		return externaldevicemetadata.ErrUnauthorized
	}
	err := controlstore.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := controlstore.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if err := auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.FleetMetadataRead); err != nil {
			return externaldevicemetadata.ErrUnauthorized
		}
		return operation(New(tx))
	})
	if errors.Is(err, externaldevicemetadata.ErrUnauthorized) || errors.Is(err, externaldevicemetadata.ErrInvalidInput) || errors.Is(err, externaldevicemetadata.ErrNotFound) || errors.Is(err, externaldevicemetadata.ErrUnavailable) {
		return err
	}
	if err != nil {
		return externaldevicemetadata.ErrUnavailable
	}
	return nil
}
