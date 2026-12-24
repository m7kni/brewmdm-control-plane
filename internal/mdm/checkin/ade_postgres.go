package checkin

import (
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adebridge"
)

// NewADEPostgresService binds only exact immutable configuration. Preparation,
// signer authority and the owned outer transaction are operation-time checks.
func NewADEPostgresService(pool *pgxpool.Pool, core *adebridge.BridgeCore, credentials *ade.CredentialPreparation, escrow *EscrowPreparation) (*PostgresService, error) {
	if credentials == nil || credentials.InstanceID() == "" || !credentials.MatchesConfiguration(pool, credentials.InstanceID()) || !core.MatchesPool(pool) || !core.MatchesPreparation(credentials) || !escrow.MatchesConfiguration(pool, credentials.InstanceID()) {
		return nil, ErrUnauthenticated
	}
	return &PostgresService{pool: pool, now: time.Now, requireIssuedIdentity: true, adeCore: core, credentials: credentials, escrow: escrow}, nil
}
