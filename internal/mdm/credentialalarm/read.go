package credentialalarm

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var (
	ErrReadForbidden   = errors.New("MDM credential alarm read is forbidden")
	ErrReadUnavailable = errors.New("MDM credential alarm read is unavailable")
)

// ReadCapability exposes credential-alarm presence and state to fleet readers,
// not push custody or credential material. This health signal needs a live
// session but deliberately not a fresh one: the console polls it throughout.
const ReadCapability = authz.FleetRead

// ActiveAlarm is the console projection of one claim. It carries only the
// credential kind, expiry instant, schedule window and record time.
type ActiveAlarm struct {
	Kind       Kind      `json:"kind"`
	ExpiresAt  time.Time `json:"expiresAt"`
	Window     Window    `json:"window"`
	RecordedAt time.Time `json:"recordedAt"`
}

type ActiveRead struct {
	AsOf   time.Time     `json:"asOf"`
	Alarms []ActiveAlarm `json:"alarms"`
}

type ReadService struct {
	pool                 *pgxpool.Pool
	excludeAppleBusiness bool
}

func NewReadService(pool *pgxpool.Pool) (*ReadService, error) {
	if pool == nil {
		return nil, ErrInvalid
	}
	return &ReadService{pool: pool}, nil
}

// WithoutAppleBusiness hides historical Apple Business alarms when this
// process has no effective Apple Business binding. The observations remain.
func (s *ReadService) WithoutAppleBusiness() *ReadService {
	return &ReadService{pool: s.pool, excludeAppleBusiness: true}
}

// Active returns, per credential kind, the most recently recorded claim whose
// expiry is still that credential's current expiry. A renewed or replaced
// credential has a new expiry, so its earlier claims no longer show. The TLS
// chain's current expiry is its latest handshake observation, and the Apple
// Business API key's is its latest custody observation. Each Apps and Books
// location has its own token, whose current expiry is its active custody
// record's: the earliest of them shows, so a later claim for a token with more
// time left never hides it. Every other kind has one current expiry.
func (s *ReadService) Active(ctx context.Context, session auth.Session) (ActiveRead, error) {
	if s == nil || ctx == nil {
		return ActiveRead{}, ErrReadForbidden
	}
	out := ActiveRead{Alarms: []ActiveAlarm{}}
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&out.AsOf) != nil {
			return ErrReadUnavailable
		}
		if err := auth.RequireActorCapabilityRead(ctx, tx, session, out.AsOf, ReadCapability); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrReadForbidden
			}
			return ErrReadUnavailable
		}
		rows, err := tx.Query(ctx, `SELECT DISTINCT ON (a.credential_kind) a.credential_kind,a.expires_at,a.alarm_window,a.recorded_at
FROM mdm_credential_expiry_alarms a
WHERE (NOT $1 OR a.credential_kind<>'apple-business-api') AND (
      EXISTS (SELECT 1 FROM mdm_instance_credentials c WHERE c.credential_kind=a.credential_kind AND c.expires_at=a.expires_at)
   OR (a.credential_kind='tls-chain' AND EXISTS (SELECT 1 FROM mdm_tls_chain_observations o WHERE o.expires_at=a.expires_at))
   OR (a.credential_kind='apple-business-api' AND EXISTS (SELECT 1 FROM apple_business_credential_observations o WHERE o.expires_at=a.expires_at))
   OR (a.credential_kind='apps-and-books-token' AND EXISTS (SELECT 1 FROM mdm_apps_books_custody_heads h JOIN mdm_apps_books_custody_records r ON r.id=h.credential_version AND r.unit_id=h.unit_id WHERE NOT h.quarantined AND r.kind='runtime-token' AND r.expires_at=a.expires_at))
)
ORDER BY a.credential_kind,a.expires_at,a.recorded_at DESC,a.id`, s.excludeAppleBusiness)
		if err != nil {
			return ErrReadUnavailable
		}
		defer rows.Close()
		for rows.Next() {
			var alarm ActiveAlarm
			var kind, window string
			if rows.Scan(&kind, &alarm.ExpiresAt, &window, &alarm.RecordedAt) != nil {
				return ErrReadUnavailable
			}
			alarm.Kind, alarm.Window = Kind(kind), Window(window)
			if !alarm.Kind.valid() || !alarm.Window.valid() {
				return ErrReadUnavailable
			}
			alarm.ExpiresAt, alarm.RecordedAt = alarm.ExpiresAt.UTC(), alarm.RecordedAt.UTC()
			out.Alarms = append(out.Alarms, alarm)
		}
		if rows.Err() != nil {
			return ErrReadUnavailable
		}
		return nil
	})
	if errors.Is(err, ErrReadForbidden) {
		return ActiveRead{}, err
	}
	if err != nil {
		return ActiveRead{}, ErrReadUnavailable
	}
	out.AsOf = out.AsOf.UTC()
	return out, nil
}
