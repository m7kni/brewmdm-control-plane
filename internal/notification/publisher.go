package notification

import "github.com/jackc/pgx/v5/pgxpool"

// NewPublisher exposes only the existing event/outbox boundary to an operator
// command. It grants no sink configuration, decryption or delivery authority.
func NewPublisher(pool *pgxpool.Pool) (TransactionalPublisher, error) {
	if pool == nil {
		return nil, ErrUnavailable
	}
	return &Service{pool: pool}, nil
}
