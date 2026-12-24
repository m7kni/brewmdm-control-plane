package ade

import (
	"context"
	"errors"
	"reflect"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func NewPreparedTokenCustody(pool *pgxpool.Pool, p *CredentialPreparation) (*PostgresTokenCustody, error) {
	if p == nil || !p.MatchesConfiguration(pool, p.InstanceID()) {
		return nil, ErrCustodyUnavailable
	}
	return &PostgresTokenCustody{pool: pool, preparation: p, now: time.Now}, nil
}

// CompareResources acquires only the resource prefix and compares SQL against
// the authenticated transcript. It grants no actor/currentness/pending authority
// and owns neither this transaction nor its commit (including a savepoint).
func (p *PreparedCredential) CompareResources(ctx context.Context, tx pgx.Tx) error {
	if !p.valid(ctx) || tx == nil {
		return ErrCustodyUnavailable
	}
	return p.compare(ctx, tx, p.state.bundle)
}
func (p *PreparedCredential) compare(ctx context.Context, tx pgx.Tx, expected credentialBundle) error {
	if !p.valid(ctx) || tx == nil {
		return ErrCustodyUnavailable
	}
	var isolation string
	if tx.QueryRow(ctx, `SHOW transaction_isolation`).Scan(&isolation) != nil || isolation != "read committed" {
		return ErrCustodyUnavailable
	}
	e, err := fetchCredentialEnvelope(ctx, tx, true)
	if err != nil || !reflect.DeepEqual(e, p.state.bundle.envelope) {
		return ErrStaleImport
	}
	if err = lockADEOnboarding(ctx, tx); err != nil {
		return err
	}
	var ignored string
	err = tx.QueryRow(ctx, `SELECT intent_id::text FROM mdm_ade_onboarding_head WHERE singleton FOR UPDATE`).Scan(&ignored)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return ErrCustodyUnavailable
	}
	err = tx.QueryRow(ctx, `SELECT secret_version_locator FROM mdm_instance_credentials WHERE credential_kind='ade-token' FOR UPDATE`).Scan(&ignored)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return ErrCustodyUnavailable
	}
	return p.compareHeld(ctx, tx, expected)
}

// compareHeld repeats only the already-opened fixed selectors after deferred
// validation. The prefix/DML holds envelope, ADE, head/credential rows and the
// relation locks for every full-set read; this path never acquires row/advisory
// locks or discovers a new dependency. A changed set refuses instead.
func (p *PreparedCredential) compareHeld(ctx context.Context, tx pgx.Tx, expected credentialBundle) error {
	if !p.valid(ctx) || tx == nil {
		return ErrCustodyUnavailable
	}
	current, err := fetchCredentialBundle(ctx, tx)
	if err != nil {
		return err
	}
	if !p.valid(ctx) || !sameCredentialBundle(current, expected) {
		return ErrStaleImport
	}
	return nil
}

func flushCredentialConstraints(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, `SET CONSTRAINTS ALL IMMEDIATE`); err != nil {
		return ErrCustodyUnavailable
	}
	return nil
}
