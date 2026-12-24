package layercompose

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5/pgxpool"
)

var ErrLayeringActive = errors.New("mdm_layering_flag_off_with_active_layer_units")

// RequireLayeringSafeToDisable is the startup guard for the off flag. Call it
// before opening listeners or starting workers; it reads persisted delivery
// state rather than trusting a configuration value.
func RequireLayeringSafeToDisable(ctx context.Context, pool *pgxpool.Pool) error {
	if pool == nil {
		return ErrInvalid
	}
	var active bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_profile_assignments WHERE owner='layer' AND (desired_present OR transition_state<>'absent'))`).Scan(&active); err != nil {
		return err
	}
	if active {
		return ErrLayeringActive
	}
	return nil
}
