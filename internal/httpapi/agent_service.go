package httpapi

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/device"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceauthority"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var (
	// ErrAgentSessionUnauthorized is safe to map to the fixed public 401
	// response. It carries no credential or storage detail.
	ErrAgentSessionUnauthorized = errors.New("agent device session is unauthorized")
	// ErrAgentSessionUnavailable collapses dependency failures without exposing
	// PostgreSQL or credential details.
	ErrAgentSessionUnavailable = errors.New("agent device session authority is unavailable")
)

// PostgresAgentSessionAuthorizer performs the deliberately non-mutating
// pre-body authority check. Stateful services repeat authority validation
// under their transaction-owned locks before committing any effect.
type PostgresAgentSessionAuthorizer struct {
	pool *pgxpool.Pool
}

var _ AgentSessionAuthorizer = (*PostgresAgentSessionAuthorizer)(nil)

func NewAgentSessionAuthorizer(pool *pgxpool.Pool) *PostgresAgentSessionAuthorizer {
	return &PostgresAgentSessionAuthorizer{pool: pool}
}

func (authorizer *PostgresAgentSessionAuthorizer) Authorize(ctx context.Context, digest endpoint.SessionTokenDigest) (string, error) {
	if authorizer == nil || authorizer.pool == nil {
		return "", ErrAgentSessionUnavailable
	}
	deviceID, err := deviceauthority.ReadActiveDeviceID(ctx, authorizer.pool, digest)
	if errors.Is(err, deviceauthority.ErrUnauthorized) {
		return "", ErrAgentSessionUnauthorized
	}
	if err != nil {
		return "", ErrAgentSessionUnavailable
	}
	return deviceID.String(), nil
}

// PostgresAgentPreapprovalVerifier owns the transaction around the endpoint
// claim-proof operation. The request-local verifier runs while the exact claim
// and challenge authority remains locked; neither the HTTP adapter nor the
// verifier can commit independently.
type PostgresAgentPreapprovalVerifier struct {
	pool *pgxpool.Pool
}

var _ AgentPreapprovalVerifier = (*PostgresAgentPreapprovalVerifier)(nil)

func NewAgentPreapprovalVerifier(pool *pgxpool.Pool) *PostgresAgentPreapprovalVerifier {
	return &PostgresAgentPreapprovalVerifier{pool: pool}
}

func (service *PostgresAgentPreapprovalVerifier) VerifyPreapproval(ctx context.Context, request endpoint.ClaimProofRequest, verifier endpoint.ProofVerifier) error {
	if service == nil || service.pool == nil {
		return errors.New("agent preapproval service is unavailable")
	}
	refused := false
	txCtx := obs.WithTransactionOperation(ctx, obs.TransactionEnrollmentClaimVerifyPreapproval)
	err := store.WithTx(txCtx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var err error
		refused, err = endpoint.VerifyPendingClaimProofTransition(ctx, tx, request, verifier)
		return err
	})
	if err != nil {
		return err
	}
	if refused {
		// Terminal pre-authorisation state must be indistinguishable from any
		// other unusable claim credential at the public completion route.
		return endpoint.ErrClaimUnavailable
	}
	return nil
}

// NewAgentRoutesConfig binds the strict agent HTTP adapter to the production
// endpoint/device services. Each service owns its existing PostgreSQL
// transaction, admission, replay, audit, and credential-digest contract.
func NewAgentRoutesConfig(pool *pgxpool.Pool, appender audit.Appender, policy endpoint.EnrollmentPolicyRecorder, publicOrigin string) (AgentRoutesConfig, error) {
	if pool == nil || appender == nil || policy == nil || !validHTTPSOrigin(publicOrigin) {
		return AgentRoutesConfig{}, errors.New("agent routes require PostgreSQL, audit, policy enrollment, and a canonical HTTPS origin")
	}
	return AgentRoutesConfig{
		Initiator:                endpoint.NewClaimInitiationService(pool, nil),
		Preapproval:              NewAgentPreapprovalVerifier(pool),
		Challenges:               endpoint.NewClaimConsumptionChallengeService(pool, policy, nil),
		Completer:                endpoint.NewClaimCompletionService(pool, appender, policy),
		AuthenticationChallenges: device.NewAuthenticationChallengeService(pool, nil),
		AuthenticationSessions:   device.NewAuthenticationSessionService(pool, appender, nil),
		PublicOrigin:             publicOrigin,
	}, nil
}
