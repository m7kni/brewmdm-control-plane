package command

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/targetplatform"
)

// requireNoLinuxTarget refuses a Linux target as a conflict that keeps its
// reason.
func requireNoLinuxTarget(ctx context.Context, tx pgx.Tx, targets []uuid.UUID) error {
	err := targetplatform.RequireNoLinux(ctx, tx, targets)
	switch {
	case errors.Is(err, targetplatform.ErrLinux):
		return fmt.Errorf("%w: %w", ErrConflict, err)
	case err != nil:
		return ErrUnavailable
	}
	return nil
}

// dropLinuxMembers leaves a group's Linux members out of its targets.
func dropLinuxMembers(ctx context.Context, tx pgx.Tx, members []string) ([]string, error) {
	kept, err := targetplatform.DropLinux(ctx, tx, members)
	switch {
	case errors.Is(err, targetplatform.ErrLinux):
		return nil, fmt.Errorf("%w: %w", ErrConflict, err)
	case err != nil:
		return nil, ErrUnavailable
	}
	return kept, nil
}
