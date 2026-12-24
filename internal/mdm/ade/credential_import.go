package ade

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

func (p *PreparedCredential) importState(ctx context.Context) error {
	if !p.valid(ctx) {
		return ErrCustodyUnavailable
	}
	b := p.state.bundle
	if b.quarantine {
		return ErrConversionRequired
	}
	if p.state.view.headError != nil {
		return ErrCustodyUnavailable
	}
	if b.headIntent != "" && b.headTerminal == nil {
		return ErrOnboardingPending
	}
	if b.coordinates.Reference == "" {
		if len(b.tokens) != 0 {
			return ErrCustodyUnavailable
		}
		return nil
	}
	return p.normal(ctx, false, time.Time{})
}
func (s *PostgresTokenCustody) importExchangeBase(ctx context.Context, expiry time.Time) (CredentialCoordinates, error) {
	if s.preparation != nil {
		return s.preparedImportBaseAt(ctx, expiry)
	}
	return s.importBase(ctx)
}
func (s *PostgresTokenCustody) preparedImportBase(ctx context.Context) (CredentialCoordinates, error) {
	return s.preparedImportBaseAt(ctx, time.Time{})
}
func (s *PostgresTokenCustody) preparedImportBaseAt(ctx context.Context, candidateExpiry time.Time) (CredentialCoordinates, error) {
	ctx, cancel, err := credentialOperationContext(ctx)
	if err != nil {
		return CredentialCoordinates{}, err
	}
	defer cancel()
	p, m, err := s.preparation.prepare(ctx, credentialMaterialSelection{})
	m.close()
	if err != nil {
		return CredentialCoordinates{}, err
	}
	defer p.Close()
	if err = p.importState(ctx); err != nil {
		return CredentialCoordinates{}, err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return CredentialCoordinates{}, ErrCustodyUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err = p.CompareResources(ctx, tx); err != nil {
		return CredentialCoordinates{}, err
	}
	if err = flushCredentialConstraints(ctx, tx); err != nil {
		return CredentialCoordinates{}, err
	}
	if err = p.compareHeld(ctx, tx, p.state.bundle); err != nil {
		return CredentialCoordinates{}, err
	}
	if err = p.importState(ctx); err != nil {
		return CredentialCoordinates{}, err
	}
	var deadlines []time.Time
	if !candidateExpiry.IsZero() {
		deadlines = append(deadlines, candidateExpiry)
	}
	if err = preparedTimeCheck(ctx, tx, p.state.bundle.observed, deadlines...); err != nil {
		return CredentialCoordinates{}, err
	}
	if ctx.Err() != nil || tx.Commit(ctx) != nil {
		return CredentialCoordinates{}, ErrCustodyUnavailable
	}
	return p.state.bundle.coordinates, nil
}
func (s *PostgresTokenCustody) importPrepared(ctx context.Context, id string, raw []byte, account AccountIdentity, expiry time.Time, base CredentialCoordinates, options ImportOptions) error {
	p, m, err := s.preparation.prepare(ctx, credentialMaterialSelection{})
	m.close()
	if err != nil {
		return err
	}
	defer p.Close()
	if err = p.importState(ctx); err != nil {
		return err
	}
	if p.state.bundle.coordinates != base {
		return ErrStaleImport
	}
	var previousOrg string
	if base.Reference != "" {
		previous := p.state.view.tokens[base.Version].value
		if previous.ServerUUID != account.ServerUUID && options.ConfirmServerChange != account.ServerUUID {
			return ErrServerChanged
		}
		if previousOrg, err = tokenRowOrg(ctx, s.pool, base.Version); err != nil {
			return err
		}
		if accountHintNeedsAcknowledgment(previous.ServerUUID, previous.AccountHint, previousOrg, account) && !options.AcknowledgeAccountHintChange {
			return ErrAccountHintChanged
		}
	}
	bound, err := decodeTokenBinding(raw, CredentialCoordinates{TokenCustodyReference, id})
	if err != nil {
		return err
	}
	defer clear(bound.Token)
	sealed, err := s.preparation.sealDraft(ctx, p, credentialDraft{tokenID: id, token: raw})
	if err != nil {
		return err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return ErrCustodyUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = tx.Exec(ctx, `SET LOCAL lock_timeout='5s'`); err != nil {
		return ErrCustodyUnavailable
	}
	if err = lockADEEligibilityEnrolments(ctx, tx, adeEligibilityReplacement{account.ServerUUID, account.OrgID}, true); err != nil {
		return err
	}
	if err = p.CompareResources(ctx, tx); err != nil {
		return err
	}
	// The acknowledgment decision read org_id outside this transaction; the
	// compare above holds the token row, so a different org_id now is stale.
	if base.Reference != "" {
		org, e := tokenRowOrg(ctx, tx, base.Version)
		if e != nil {
			return e
		}
		if org != previousOrg {
			return ErrStaleImport
		}
	}
	if err = p.importState(ctx); err != nil {
		return err
	}
	if err = preparedTimeCheck(ctx, tx, p.state.bundle.observed, expiry); err != nil {
		return err
	}
	operation := newCredentialOperation(p)
	if err = operation.installToken(ctx, tx, id, bound, account.OrgID, sealed.token); err != nil {
		return err
	}
	// Exact own-write postimage, no late legacy-manager reopen.
	if err = p.compare(ctx, tx, operation.expected); err != nil {
		return err
	}
	if err = flushCredentialConstraints(ctx, tx); err != nil {
		return err
	}
	if err = p.compareHeld(ctx, tx, operation.expected); err != nil {
		return err
	}
	if err = preparedTimeCheck(ctx, tx, p.state.bundle.observed, expiry); err != nil {
		return err
	}
	if ctx.Err() != nil || tx.Commit(ctx) != nil {
		return ErrCustodyUnavailable
	}
	return nil
}
