package advisory

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	ProviderStaleAfter = 36 * time.Hour
	ProviderRemedyPath = "/software/vulnerabilities"
)

type ProviderHealthStatus string

const (
	ProviderHealthy               ProviderHealthStatus = "healthy"
	ProviderFailing               ProviderHealthStatus = "failing"
	ProviderStale                 ProviderHealthStatus = "stale"
	ProviderIntentionallyDisabled ProviderHealthStatus = "disabled"
)

type ProviderHealth struct {
	Provider       string               `json:"provider"`
	Status         ProviderHealthStatus `json:"status"`
	LastAttemptAt  *time.Time           `json:"lastAttemptAt"`
	LastSuccessAt  *time.Time           `json:"lastSuccessAt"`
	AdvisoriesSeen uint64               `json:"advisoriesSeen"`
	RemedyPath     string               `json:"remedyPath"`
}

type HealthReader struct {
	pool *pgxpool.Pool
	now  func() time.Time
}

func projectProviderHealth(item ProviderHealth, enabled bool, state ProviderState, failures int64, now time.Time) ProviderHealth {
	item.RemedyPath = ProviderRemedyPath
	switch {
	case !enabled && state == ProviderDisabled:
		item.Status = ProviderIntentionallyDisabled
	case item.LastSuccessAt != nil && now.Sub(*item.LastSuccessAt) > ProviderStaleAfter:
		item.Status = ProviderStale
	case state == ProviderUnavailable || failures > 0 || item.LastSuccessAt == nil:
		item.Status = ProviderFailing
	default:
		item.Status = ProviderHealthy
	}
	return item
}

func NewHealthReader(pool *pgxpool.Pool) *HealthReader {
	return &HealthReader{pool: pool, now: time.Now}
}

// Read is an internal, secret-free projection for dependency-health
// composition. HTTP authorization remains owned by the composing endpoint.
func (reader *HealthReader) Read(ctx context.Context) ([]ProviderHealth, error) {
	if reader == nil || reader.pool == nil || reader.now == nil || ctx == nil {
		return nil, ErrUnavailable
	}
	rows, err := reader.pool.Query(ctx, `SELECT provider,enabled,state,last_attempt_at,last_success_at,advisories_seen,consecutive_failures FROM advisory_provider_health ORDER BY provider`)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	result := make([]ProviderHealth, 0, 4)
	for rows.Next() {
		var item ProviderHealth
		var enabled bool
		var state ProviderState
		var seen, failures int64
		if err := rows.Scan(&item.Provider, &enabled, &state, &item.LastAttemptAt, &item.LastSuccessAt, &seen, &failures); err != nil || seen < 0 || failures < 0 {
			return nil, ErrUnavailable
		}
		item.AdvisoriesSeen = uint64(seen)
		item = projectProviderHealth(item, enabled, state, failures, reader.now())
		result = append(result, item)
	}
	if rows.Err() != nil || len(result) != 4 {
		return nil, ErrUnavailable
	}
	return result, nil
}
