package mdm

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// ReadAuthenticationGeneration reads the device-channel anchor in the caller's
// transaction, including before TokenUpdate creates an enrolment. It makes no
// authentication decision. Lifecycle writers must hold their existing mutation
// scope and validate the accepted signer before using this witness.
// NULL is historical or unproven attribution, never a current generation.
func ReadAuthenticationGeneration(ctx context.Context, tx pgx.Tx, deviceChannelID string) (pgtype.UUID, error) {
	var generation pgtype.UUID
	err := tx.QueryRow(ctx, `SELECT authentication_generation FROM mdm_devices WHERE device_channel_id=$1`, deviceChannelID).Scan(&generation)
	return generation, err
}
