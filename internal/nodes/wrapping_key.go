package nodes

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/jackc/pgx/v5"
)

// ErrWrappingKeyMissing means the stored instance envelope needs a wrapping
// key this node was not started with, so it could open nothing.
var ErrWrappingKeyMissing = errors.New("control plane node does not hold the instance envelope's wrapping key")

// EveryLiveNodeHoldsKey decides whether the instance envelope may move to the
// wrapping-key version target: only while no live node lacks it, because every
// node reads the envelope on each seal and open. It is called inside the
// transaction that holds the envelope row lock. A node takes a share lock on
// that row to register, so none can join between this answer and the commit.
func EveryLiveNodeHoldsKey(ctx context.Context, tx pgx.Tx, _, target uint32) (bool, error) {
	var held bool
	if err := tx.QueryRow(ctx, `SELECT NOT EXISTS (
    SELECT 1 FROM control_plane_nodes
     WHERE last_seen_at > now() - interval '30 seconds' AND NOT ($1::bigint = ANY (dek_key_versions)))`, int64(target)).Scan(&held); err != nil {
		return false, fmt.Errorf("read the wrapping keys of live control plane nodes: %w", err)
	}
	return held, nil
}

// requireEnvelopeKey refuses a node that does not hold the wrapping key the
// stored envelope needs, and keeps the envelope where it is until tx ends. The
// start-up key check ran earlier, and the envelope can have moved since. A
// database without an envelope has nothing to open.
func (registry *Registry) requireEnvelopeKey(ctx context.Context, tx pgx.Tx) error {
	var stored int32
	err := tx.QueryRow(ctx, `SELECT wrapping_key_version FROM instance_dek_envelopes WHERE singleton FOR SHARE`).Scan(&stored)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read the instance envelope's wrapping key version: %w", err)
	}
	if !slices.Contains(registry.versions, stored) {
		return ErrWrappingKeyMissing
	}
	return nil
}
