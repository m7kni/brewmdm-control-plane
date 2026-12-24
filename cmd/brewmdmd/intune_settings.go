package main

import (
	"context"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointsecret"
	"github.com/m7kni/brewmdm-control-plane/internal/externaldevicemetadata"
	"github.com/m7kni/brewmdm-control-plane/internal/maintenance"
	"github.com/m7kni/brewmdm-control-plane/internal/store/externaldevicemetadatadb"
)

type intuneRuntime struct {
	service  *externaldevicemetadatadb.ConnectionService
	task     maintenance.Task
	schedule *maintenance.Schedule
}

// composeIntuneRuntime is the restart boundary. The Settings service remains
// available on an unconfigured instance, but it starts no outbound job.
func composeIntuneRuntime(ctx context.Context, pool *pgxpool.Pool, cipher endpointsecret.Cipher, appender audit.Appender, client *http.Client) (intuneRuntime, error) {
	store := externaldevicemetadatadb.New(pool)
	saved, configured, err := store.LoadConnection(ctx)
	if err != nil {
		return intuneRuntime{}, err
	}
	service := externaldevicemetadatadb.NewConnectionService(pool, cipher, appender, saved.ID)
	runtime := intuneRuntime{service: service}
	if !configured {
		return runtime, nil
	}
	provider, err := externaldevicemetadata.NewMicrosoftIntuneGraphProvider(externaldevicemetadata.IntuneGraphConfig{
		ProviderConfigurationID: saved.ProviderID, TenantID: saved.TenantID, ClientID: saved.ClientID,
		SecretReference: saved.ID.String(), SecretVersion: 1, HTTPClient: client, CollectGroupMembership: true,
	}, service)
	if err != nil {
		return intuneRuntime{}, err
	}
	runtime.task = maintenance.ExternalDeviceMetadataTask{
		Store: intuneSyncStore{store: store, connectionID: saved.ID}, Provider: provider, ProviderConfigurationID: saved.ProviderID,
	}
	runtime.schedule = &maintenance.Schedule{Domain: maintenance.DomainExternalDeviceMetadata, Cadence: saved.Cadence, BatchSize: 1}
	return runtime, nil
}

type intuneSyncStore struct {
	store        *externaldevicemetadatadb.Store
	connectionID uuid.UUID
}

func (s intuneSyncStore) Sync(ctx context.Context, provider externaldevicemetadata.Provider, providerID, snapshotID, runID uuid.UUID, retrievedAt time.Time) error {
	return s.store.SyncConnection(ctx, provider, providerID, s.connectionID, snapshotID, runID, retrievedAt)
}
