package checkin

import (
	"context"
	"errors"
	"fmt"
	"reflect"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

var errEscrowPreimageMoved = fmt.Errorf("%w: preimage moved", mdmboundary.ErrEscrowUnavailable)

func retryOwnedTokenWrite(ctx context.Context, attempt func() error) error {
	for n := 0; ; n++ {
		err := attempt()
		if err == nil || n == 2 || ctx.Err() != nil {
			return err
		}
		var pgErr *pgconn.PgError
		if !errors.Is(err, errEscrowPreimageMoved) && (!errors.As(err, &pgErr) || (pgErr.Code != "40001" && pgErr.Code != "40P01")) {
			return err
		}
	}
}

func escrowTransactionComparable(tx pgx.Tx) bool {
	v := reflect.ValueOf(tx)
	if !v.IsValid() || !v.Comparable() {
		return false
	}
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		return !v.IsNil()
	default:
		return true
	}
}
func requireEscrowReadCommitted(ctx context.Context, tx pgx.Tx) error {
	if !escrowTransactionComparable(tx) {
		return mdmboundary.ErrEscrowUnavailable
	}
	var isolation string
	if err := tx.QueryRow(ctx, `SHOW transaction_isolation`).Scan(&isolation); err != nil {
		return err
	}
	if isolation != "read committed" {
		return mdmboundary.ErrEscrowUnavailable
	}
	return nil
}

// lockEscrowEnvelope belongs BEFORE any ADE suffix. It locks and compares the
// exact preparation envelope, never a substitute or newly prepared dependency.
// The receipt binds only this envelope/transaction, not authority/outer ownership.
func lockEscrowEnvelope(ctx context.Context, tx pgx.Tx, p *preparedEscrow) (err error) {
	if p == nil {
		return mdmboundary.ErrEscrowUnavailable
	}
	defer func() {
		if err != nil {
			p.close()
		}
	}()
	if !p.valid(ctx, p.purpose) {
		return mdmboundary.ErrEscrowUnavailable
	}
	if err = requireEscrowReadCommitted(ctx, tx); err != nil {
		return err
	}
	if p.lockedTx != nil && p.lockedTx != tx {
		return mdmboundary.ErrEscrowUnavailable
	}
	e, err := fetchEscrowEnvelope(ctx, tx, true)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(e, p.bundle.envelope) {
		return mdmboundary.ErrEscrowUnavailable
	}
	p.lockedTx = tx
	return nil
}

func compareTokenUpdateLocked(ctx context.Context, tx pgx.Tx, p *preparedTokenUpdate) (err error) {
	if p == nil {
		return mdmboundary.ErrEscrowUnavailable
	}
	defer func() {
		if err != nil {
			p.close()
		}
	}()
	if !p.valid(ctx) {
		return mdmboundary.ErrEscrowUnavailable
	}
	return compareEscrowLocked(ctx, tx, &p.preparedEscrow)
}
func compareBootstrapLocked(ctx context.Context, tx pgx.Tx, p *preparedBootstrap) (err error) {
	if p == nil {
		return mdmboundary.ErrEscrowUnavailable
	}
	defer func() {
		if err != nil {
			p.close()
		}
	}()
	if !p.valid(ctx) {
		return mdmboundary.ErrEscrowUnavailable
	}
	return compareEscrowLocked(ctx, tx, &p.preparedEscrow)
}
func compareRTSLocked(ctx context.Context, tx pgx.Tx, p *preparedRTS) (err error) {
	if p == nil {
		return mdmboundary.ErrEscrowUnavailable
	}
	defer func() {
		if err != nil {
			p.close()
		}
	}()
	if !p.valid(ctx) {
		return mdmboundary.ErrEscrowUnavailable
	}
	return compareEscrowLocked(ctx, tx, &p.preparedEscrow)
}

// The caller must already hold the complete channel/lineage/target/selector
// prefix. No locks are added here and no crypto, pool fetch, DML, permissions or
// in-lock reprepare is possible. This is PREIMAGE comparison only: future owners
// must explicitly compare their enumerated expected postimages after writes,
// rather than applying this unchanged-preimage check to their own mutations.
func compareEscrowLocked(ctx context.Context, tx pgx.Tx, p *preparedEscrow) error {
	if !escrowTransactionComparable(tx) || p.lockedTx == nil || p.lockedTx != tx {
		return mdmboundary.ErrEscrowUnavailable
	}
	if err := requireEscrowReadCommitted(ctx, tx); err != nil {
		return err
	}
	b, err := fetchEscrowBundle(ctx, tx, p.bundle.channel, p.bundle.signer, p.purpose)
	if err != nil {
		return err
	}
	if !p.valid(ctx, p.purpose) {
		return mdmboundary.ErrEscrowUnavailable
	}
	if !sameEscrowBundle(b, p.bundle) {
		return errEscrowPreimageMoved
	}
	return nil
}
