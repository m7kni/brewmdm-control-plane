package policy

import (
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
)

type Service struct {
	pool     *pgxpool.Pool
	keys     WrappingKeyProvider
	appender audit.Appender
}

func NewService(pool *pgxpool.Pool, keys WrappingKeyProvider, appender audit.Appender) *Service {
	return &Service{pool: pool, keys: keys, appender: appender}
}
