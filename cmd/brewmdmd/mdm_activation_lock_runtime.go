package main

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/activationlock"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
)

// Activation Lock routes exist whenever MDM is configured. The reveal opens
// escrow through the same instance DEK custody the result path seals with,
// during the browser session's OIDC step-up window.
func newMDMActivationLockRuntime(process config.Config, pool *pgxpool.Pool, custody *brewcrypto.InstanceDEKManager, sessions httpapi.OwnerEnrollmentSessions, preparation *ade.CredentialPreparation) (*httpapi.MDMActivationLockRoutesConfig, error) {
	if process.MDM == nil {
		return nil, nil
	}
	if pool == nil || custody == nil || sessions == nil {
		return nil, errors.New("MDM Activation Lock storage unavailable")
	}
	tokens, err := ade.NewPreparedTokenCustody(pool, preparation)
	if err != nil {
		return nil, err
	}
	provider := func(ctx context.Context, version uuid.UUID, guard func(context.Context) error) (ade.ActivationLockAPI, func(), error) {
		coordinates, err := tokens.Coordinates(ctx)
		if err != nil || coordinates.Version != version.String() {
			return nil, nil, activationlock.ErrServerBindingStale
		}
		client, err := ade.NewClient(ade.ClientConfig{UserAgent: "BrewMDM Activation Lock/1", BeforeExchange: guard}, tokens)
		if err != nil {
			return nil, nil, err
		}
		if err = client.BindCredential(ctx, coordinates); err != nil {
			client.ClearCredential()
			return nil, nil, err
		}
		return client, client.ClearCredential, nil
	}
	return &httpapi.MDMActivationLockRoutesConfig{Sessions: sessions, Service: activationlock.NewService(pool, custody, audit.NewPostgresAppender()).WithServerProvider(provider), ExpectedOrigin: process.PublicOrigin}, nil
}
