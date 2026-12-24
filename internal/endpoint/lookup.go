package endpoint

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/store/endpointdb"
	"github.com/m7kni/brewmdm-control-plane/internal/updatevariant"
)

// ClaimProjection deliberately excludes locator/secret digests and the public key.
type ClaimProjection struct {
	ClaimID, Status, ProposedName, ProposedPlacement string
	KeyFingerprint                                   []byte
	EndpointUpdateVariant                            updatevariant.Variant
}

func LookupProofVerifiedClaim(ctx context.Context, tx pgx.Tx, locator []byte) (ClaimProjection, error) {
	if tx == nil || len(locator) == 0 {
		return ClaimProjection{}, ErrClaimUnavailable
	}
	locked, err := endpointdb.New(tx).LockProofVerifiedClaimProjection(ctx, locator)
	if err != nil || !locked.ID.Valid || !locked.ExpiresAt.Valid {
		return ClaimProjection{}, ErrClaimUnavailable
	}
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil || !locked.ExpiresAt.Time.After(now) {
		return ClaimProjection{}, ErrClaimUnavailable
	}
	placement := ""
	if locked.ProposedPlacement.Valid {
		placement = locked.ProposedPlacement.String
	}
	variant, ok := updatevariant.Parse(locked.EndpointUpdateVariant)
	if !ok {
		return ClaimProjection{}, ErrClaimUnavailable
	}
	return ClaimProjection{ClaimID: locked.ID.String(), Status: locked.Status, KeyFingerprint: append([]byte(nil), locked.KeyFingerprint...), ProposedName: locked.ProposedName, ProposedPlacement: placement, EndpointUpdateVariant: variant}, nil
}
