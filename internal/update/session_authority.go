package update

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceauthority"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
)

type lockedUpdateAuthority struct {
	deviceID uuid.UUID
	variant  string
	ring     string
}

func resolveUpdateAuthority(ctx context.Context, tx pgx.Tx, digest endpoint.SessionTokenDigest) (lockedUpdateAuthority, error) {
	authority, err := deviceauthority.ResolveActiveSession(ctx, tx, digest)
	if errors.Is(err, deviceauthority.ErrUnauthorized) {
		return lockedUpdateAuthority{}, ErrUnauthorized
	}
	if errors.Is(err, deviceauthority.ErrRetriable) {
		return lockedUpdateAuthority{}, err
	}
	if err != nil {
		return lockedUpdateAuthority{}, ErrUnavailable
	}
	deviceID, err := canonicalid.Read(authority.DeviceID)
	if err != nil {
		return lockedUpdateAuthority{}, ErrUnavailable
	}
	var variant, ring string
	if err := tx.QueryRow(ctx, `SELECT endpoint_update_variant, update_ring FROM managed_endpoints WHERE id = $1`, deviceID).Scan(&variant, &ring); err != nil || variant == "" || ring == "" {
		return lockedUpdateAuthority{}, ErrUnavailable
	}
	return lockedUpdateAuthority{deviceID: deviceID, variant: variant, ring: ring}, nil
}
