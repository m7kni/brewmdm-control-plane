package enrolmentlife

import (
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
)

// MountedFenceFixture shares the package's retirement fixture with the
// external HTTP test without importing the router into the service.
func MountedFenceFixture(t *testing.T) (*Service, *pgxpool.Pool, IssueRequest, uuid.UUID, string) {
	t.Helper()
	h := lifecycleDatabase(t)
	owner := lifecycleOwner(t, h)
	f := seedRetirement(t, h)
	pool := h.ApplicationPool()
	return &Service{config: Config{Pool: pool, Audit: audit.NewPostgresAppender()}}, pool, owner, f.target, f.channel
}
