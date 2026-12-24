// Package txentry owns unwired envelope resources, not actor or target authority.
package txentry

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sync/atomic"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/store/cryptodb"
)

var ErrUnavailable = errors.New("envelope transaction resources are unavailable")
var ErrCommit = errors.New("envelope transaction commit was not confirmed")

// EnvelopeSnapshot is ciphertext only. It attests no account eligibility.
type EnvelopeSnapshot struct {
	InstanceID             string
	Revision               int64
	DEKGeneration          int32
	WrappingKeyVersion     int32
	AADVersion             int16
	Nonce, Ciphertext, Tag []byte
}

// EnvelopeScope cannot be constructed from a caller's transaction or savepoint.
// Copies are invalid. No transaction, connection or SQL executor escapes it.
type EnvelopeScope struct{ state *scopeState }
type scopeState struct {
	owner    *EnvelopeScope
	tx       pgx.Tx
	ctx      context.Context
	instance string
	envelope EnvelopeSnapshot
	closed   atomic.Bool
}

// Valid verifies the exact coordinator-owned identity and live callback lifetime.
func (s *EnvelopeScope) Valid(ctx context.Context, instance string) bool {
	return s != nil && s.state != nil && s.state.owner == s && s.state.tx != nil &&
		!s.state.closed.Load() && ctx != nil && ctx.Err() == nil && s.state.ctx.Err() == nil &&
		s.state.instance == instance
}

// Snapshot returns independent, bounded ciphertext copies only while scope is live.
func (s *EnvelopeScope) Snapshot(ctx context.Context, instance string) (EnvelopeSnapshot, error) {
	if !s.Valid(ctx, instance) {
		return EnvelopeSnapshot{}, ErrUnavailable
	}
	e := s.state.envelope
	e.Nonce = append([]byte(nil), e.Nonce...)
	e.Ciphertext = append([]byte(nil), e.Ciphertext...)
	e.Tag = append([]byte(nil), e.Tag...)
	if !s.Valid(ctx, instance) {
		return EnvelopeSnapshot{}, ErrUnavailable
	}
	return e, nil
}

// WithinEnvelopeResources owns one bounded transaction; it grants no authority.
// Callback outputs are provisional until this function returns nil.
func WithinEnvelopeResources(ctx context.Context, pool *pgxpool.Pool, instance string, fn func(*EnvelopeScope) error) error {
	return within(ctx, pool, instance, false, fn)
}

// WithinAccountPrefixResources takes the frozen account resource prefix first.
// It is deliberately unwired: this is not a completed AuthorityTx or ProtectedScope.
func WithinAccountPrefixResources(ctx context.Context, pool *pgxpool.Pool, instance string, fn func(*EnvelopeScope) error) error {
	return within(ctx, pool, instance, true, fn)
}

func within(ctx context.Context, pool *pgxpool.Pool, instance string, prefix bool, fn func(*EnvelopeScope) error) error {
	id, err := canonicalid.Read(instance)
	if ctx == nil || pool == nil || fn == nil || err != nil {
		return ErrUnavailable
	}
	// The caller supplies the operation budget; no independent duration is invented.
	if _, bounded := ctx.Deadline(); !bounded || ctx.Err() != nil {
		return ErrUnavailable
	}
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return ErrUnavailable
	}
	defer func() {
		if conn.Conn().IsClosed() || conn.Conn().PgConn().TxStatus() != 'I' {
			_ = conn.Hijack().Close(ctx)
		} else {
			conn.Release()
		}
	}()
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite})
	if err != nil {
		return ErrUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if prefix {
		namespace, value := prefixKey(id)
		if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1, $2)", namespace, value); err != nil {
			return ErrUnavailable
		}
	}
	row, err := cryptodb.New(tx).GetInstanceDEKEnvelopeForShare(ctx)
	if err != nil || !row.InstanceID.Valid || uuid.UUID(row.InstanceID.Bytes) != id || row.EnvelopeRevision < 1 ||
		row.DekGeneration != 1 || row.WrappingKeyVersion < 1 || row.AadVersion != 1 ||
		len(row.Nonce) != 12 || len(row.Ciphertext) != 32 || len(row.Tag) != 16 {
		return ErrUnavailable
	}
	// Lengths above are the existing AES-GCM envelope encoding, not new policy bounds.
	scope := &EnvelopeScope{}
	scope.state = &scopeState{owner: scope, tx: tx, ctx: ctx, instance: instance, envelope: EnvelopeSnapshot{
		InstanceID: instance, Revision: row.EnvelopeRevision, DEKGeneration: row.DekGeneration,
		WrappingKeyVersion: row.WrappingKeyVersion, AADVersion: row.AadVersion,
		Nonce: append([]byte(nil), row.Nonce...), Ciphertext: append([]byte(nil), row.Ciphertext...), Tag: append([]byte(nil), row.Tag...),
	}}
	state := scope.state
	defer state.closed.Store(true)
	if err = fn(scope); err != nil {
		return err
	}
	if !scope.Valid(ctx, instance) {
		return ErrUnavailable
	}
	state.closed.Store(true)
	if ctx.Err() != nil {
		return ErrUnavailable
	}
	if err = tx.Commit(ctx); err != nil {
		return ErrCommit
	}
	return nil
}

func prefixKey(id uuid.UUID) (int32, int32) {
	ns := sha256.Sum256([]byte("brewmdm.account-driven-authority/v1"))
	key := sha256.Sum256(id[:])
	// #nosec G115 -- signed bit reinterpretation is the frozen lock-key encoding.
	return int32(binary.BigEndian.Uint32(ns[:4])), int32(binary.BigEndian.Uint32(key[:4]))
}
