package main

import (
	"errors"

	"github.com/jackc/pgx/v5/pgxpool"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/baseline"
)

// The instance DEK manager is the baseline binding custody: it seals under the
// dedicated baseline-binding AAD purpose, never the endpoint-secret one.
var _ baseline.Custody = (*brewcrypto.InstanceDEKManager)(nil)

// The owner baseline routes (deterministic export and diff of immutable
// published revisions, the revision list and value-free binding summaries) exist
// whenever MDM is configured. Page size and response cap come from the Owner API
// limits source, like every other owner read.
func newMDMBaselineRuntime(process config.Config, pool *pgxpool.Pool, custody *brewcrypto.InstanceDEKManager, sessions *auth.Store, limits adminapi.Limits) (*httpapi.OwnerBaselineRoutesConfig, error) {
	if process.MDM == nil {
		return nil, nil
	}
	if pool == nil || custody == nil || sessions == nil {
		return nil, errors.New("MDM baseline storage unavailable")
	}
	service, err := baseline.NewService(baseline.NewPostgresRepository(pool), custody, baseline.PublishedCatalogue(), limits)
	if err != nil {
		return nil, err
	}
	return &httpapi.OwnerBaselineRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: process.PublicOrigin, Limits: limits}, nil
}
