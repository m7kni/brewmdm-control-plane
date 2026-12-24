package runtimesettings

import "github.com/jackc/pgx/v5/pgxpool"

// NewEnrolmentPageSettings reads the same registry the Owner edits in Settings.
func NewEnrolmentPageSettings(pool *pgxpool.Pool) *Store {
	return NewStore(pool, Shipped)
}
