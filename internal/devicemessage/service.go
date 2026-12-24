package devicemessage

import (
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

// Service queues display-only messages and serves them and their receipts to the device behind a session.
type Service struct {
	pool  *pgxpool.Pool
	grace GraceEligibility
}

// NewService uses the supplied pool; the serving role needs the notice grants.
func NewService(pool *pgxpool.Pool) (*Service, error) {
	if pool == nil {
		return nil, ErrInvalid
	}
	return &Service{pool: pool}, nil
}

func canonicalUUID(value string) bool { return canonicalid.Valid(value) }

func utc(value *time.Time) *time.Time {
	if value == nil {
		return nil
	}
	at := value.UTC()
	return &at
}

func classify(err error) error {
	for _, known := range []error{ErrInvalid, ErrForbidden, ErrNotFound, ErrSendConflict, ErrQuota, ErrRetry} {
		if errors.Is(err, known) {
			return known
		}
	}
	return errors.Join(ErrUnavailable, err)
}
