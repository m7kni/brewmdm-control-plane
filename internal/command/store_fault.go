package command

import (
	"errors"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"
)

// storeFault reads a failed write. A constraint the write broke judges the
// report; anything else judged nothing, and the sender tries again.
func storeFault(err error) error {
	var database *pgconn.PgError
	if errors.As(err, &database) && strings.HasPrefix(database.Code, "23") {
		return ErrConflict
	}
	return ErrUnavailable
}
