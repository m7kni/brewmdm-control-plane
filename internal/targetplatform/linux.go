// Package targetplatform refuses work aimed at a device whose platform does not
// take it. It is a leaf so that every store that accepts targets can use it.
package targetplatform

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ErrLinux refuses work whose delivery path does not support a Linux target.
var ErrLinux = errors.New("a target device runs Linux")

// RequireNoLinux returns ErrLinux for a target set holding a Linux device, and
// otherwise only the database's own error. It takes no lock: an endpoint's
// platform is fixed at enrolment.
func RequireNoLinux(ctx context.Context, tx pgx.Tx, targets []uuid.UUID) error {
	var linux bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM managed_endpoints WHERE id=ANY($1::uuid[]) AND platform='linux')`, targets).Scan(&linux); err != nil {
		return err
	}
	if linux {
		return ErrLinux
	}
	return nil
}
