package ade

import (
	"context"
	"reflect"

	"github.com/jackc/pgx/v5"
)

// CompareHeldResources observes the original prepared resource transcript using
// the supplied transaction. Held is a CALLER precondition, not a certified
// property: a raw transaction can observe matching data without owning a prefix.
// Success grants no actor, current token usability, assignment, outer-commit or
// output authority. Callers must separately retain and prove their initial
// prefix and final-query relation coverage. Rollback-to-savepoint can release
// prefix locks; this method records no entry and certifies no lock survival.
// Plain SELECT/SHOW may need relation locks if those relations were not opened.
func (p *PreparedCredential) CompareHeldResources(ctx context.Context, tx pgx.Tx) error {
	if p == nil || p.state == nil || tx == nil || !p.state.preparation.OwnsPrepared(p) {
		return ErrCustodyUnavailable
	}
	// A typed-nil transaction is not an executor. This check proves nothing
	// about ownership or prefix coverage of any nonnil transaction.
	value := reflect.ValueOf(tx)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		if value.IsNil() {
			return ErrCustodyUnavailable
		}
	}
	if !comparableCredentialContext(ctx) || !comparableCredentialContext(p.state.ctx) || ctx != p.state.ctx {
		return ErrCustodyUnavailable
	}
	if _, bounded := ctx.Deadline(); !bounded || ctx.Err() != nil {
		return ErrCustodyUnavailable
	}
	if _, bounded := p.state.ctx.Deadline(); !bounded || p.state.ctx.Err() != nil {
		return ErrCustodyUnavailable
	}
	var isolation string
	if tx.QueryRow(ctx, `SHOW transaction_isolation`).Scan(&isolation) != nil || isolation != "read committed" {
		return ErrCustodyUnavailable
	}
	return p.compareHeld(ctx, tx, p.state.bundle)
}

// ObserveResources matches the authenticated transcript against a read-only
// snapshot without taking the resource prefix. It is not mutation authority.
func (p *PreparedCredential) ObserveResources(ctx context.Context, tx pgx.Tx) error {
	if !p.valid(ctx) || tx == nil || !p.state.preparation.OwnsPrepared(p) {
		return ErrCustodyUnavailable
	}
	return p.compareHeld(ctx, tx, p.state.bundle)
}
