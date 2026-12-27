package transport

import (
	"context"
	"crypto/sha256"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
)

// PostgresAuthorityResolver is deliberately a read-only resolver. Stateful
// command calls repeat this authority under their transaction locks.
type PostgresAuthorityResolver struct{ pool *pgxpool.Pool }

func NewPostgresAuthorityResolver(pool *pgxpool.Pool) *PostgresAuthorityResolver {
	return &PostgresAuthorityResolver{pool: pool}
}

// HasPendingOffer is the read-only probe that lets an idle poll skip the locking
// offer transactions. It is one statement over the target states the two offer
// queries select from, with none of their eligibility filters, so it can say yes
// more often than an offer exists but never less. It is a hint only: every state
// change still repeats the authority under its transaction locks.
func (resolver *PostgresAuthorityResolver) HasPendingOffer(ctx context.Context, binding command.DeviceBinding) (bool, error) {
	if resolver == nil || resolver.pool == nil || ctx == nil || !canonicalid.Valid(binding.EndpointID) {
		return false, ErrUnavailable
	}
	var pending bool
	if err := resolver.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM operation_targets WHERE endpoint_id=$1 AND state IN ('queued','offered','acknowledged'))
		OR EXISTS(SELECT 1 FROM tap_operation_targets WHERE endpoint_id=$1 AND closed_reason IS NULL AND state IN ('queued','offered'))`, binding.EndpointID).Scan(&pending); err != nil {
		return false, ErrUnavailable
	}
	return pending, nil
}

func (resolver *PostgresAuthorityResolver) Resolve(ctx context.Context, digest endpoint.SessionTokenDigest) (command.DeviceBinding, error) {
	if resolver == nil || resolver.pool == nil || ctx == nil || len(digest) != sha256.Size {
		return command.DeviceBinding{}, ErrUnavailable
	}
	var binding command.DeviceBinding
	err := resolver.pool.QueryRow(ctx, `SELECT endpoint_record.id::text,key_record.id::text,session_record.id::text
		FROM device_sessions AS session_record
		JOIN managed_endpoints AS endpoint_record ON endpoint_record.id=session_record.device_id
		JOIN device_keys AS key_record ON key_record.id=session_record.key_id AND key_record.device_id=session_record.device_id
		WHERE session_record.token_digest=$1
		  AND session_record.status='active' AND endpoint_record.status='active' AND key_record.status='active'
		  AND session_record.idle_expires_at > clock_timestamp() AND session_record.absolute_expires_at > clock_timestamp()`, digest).Scan(&binding.EndpointID, &binding.KeyID, &binding.SessionID)
	if errors.Is(err, pgx.ErrNoRows) {
		return command.DeviceBinding{}, ErrUnauthorized
	}
	if err != nil || !canonicalid.Valid(binding.EndpointID) || !canonicalid.Valid(binding.KeyID) || !canonicalid.Valid(binding.SessionID) {
		return command.DeviceBinding{}, ErrUnavailable
	}
	return binding, nil
}
