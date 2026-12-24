package ade

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// Public custody operations use the existing ceremony operation bound. They do
// not introduce a new retry or provider budget; a shorter caller deadline wins.
func credentialOperationContext(ctx context.Context) (context.Context, context.CancelFunc, error) {
	if ctx == nil {
		return nil, nil, ErrCustodyUnavailable
	}
	limits, err := OnboardingLimitsV1()
	if err != nil {
		return nil, nil, err
	}
	bounded, cancel := context.WithTimeout(ctx, time.Duration(limits.OperationSeconds)*time.Second)
	return bounded, cancel, nil
}
func (s *PostgresTokenCustody) preparedBinding(ctx context.Context, c CredentialCoordinates, load bool) (tokenBinding, *ServerToken, error) {
	ctx, cancel, err := credentialOperationContext(ctx)
	if err != nil {
		return tokenBinding{}, nil, err
	}
	defer cancel()
	p, m, err := s.preparation.prepare(ctx, credentialMaterialSelection{load: load})
	if err != nil {
		return tokenBinding{}, nil, err
	}
	defer p.Close()
	defer m.close()
	if p.state.bundle.coordinates != c {
		return tokenBinding{}, nil, ErrCustodyUnavailable
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return tokenBinding{}, nil, ErrCustodyUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err = p.CompareResources(ctx, tx); err != nil {
		return tokenBinding{}, nil, err
	}
	now, err := storeDatabaseInstant(ctx, tx)
	if err != nil {
		return tokenBinding{}, nil, err
	}
	if err = p.normal(ctx, load, now); err != nil {
		return tokenBinding{}, nil, err
	}
	b := p.state.view.tokens[c.Version].value.tokenBinding
	if err = p.CompareResources(ctx, tx); err != nil {
		return tokenBinding{}, nil, err
	}
	if err = flushCredentialConstraints(ctx, tx); err != nil {
		return tokenBinding{}, nil, err
	}
	if err = p.compareHeld(ctx, tx, p.state.bundle); err != nil {
		return tokenBinding{}, nil, err
	}
	now, err = storeDatabaseInstant(ctx, tx)
	if err != nil {
		return tokenBinding{}, nil, err
	}
	if err = p.normal(ctx, load, now); err != nil {
		return tokenBinding{}, nil, err
	}
	if ctx.Err() != nil || tx.Commit(ctx) != nil {
		return tokenBinding{}, nil, ErrCustodyUnavailable
	}
	// The only token escape is local to this Load stack, after confirmed outer
	// commit. On every preceding failure the detached material is cleared.
	token := m.token
	m.token = nil
	return b, token, nil
}
