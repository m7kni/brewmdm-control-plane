package remediation

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

var (
	ErrForbidden   = errors.New("remediation access forbidden")
	ErrUnavailable = errors.New("remediation unavailable")
	ErrConflict    = errors.New("remediation settings changed")
)

type Settings struct {
	GlobalEnabled             bool       `json:"globalEnabled"`
	MinimumSeverity           Severity   `json:"minimumSeverity"`
	MinimumConfidence         float64    `json:"minimumConfidence"`
	MinimumDwellSeconds       uint64     `json:"minimumDwellSeconds"`
	MaximumEvidenceAgeSeconds uint64     `json:"maximumEvidenceAgeSeconds"`
	RemediateKnownExploited   bool       `json:"remediateKnownExploited"`
	ManualHalted              bool       `json:"manualHalted"`
	FailureHalted             bool       `json:"failureHalted"`
	Revision                  int64      `json:"revision"`
	Items                     []RingView `json:"items"`
	PromotedRings             []Ring     `json:"promotedRings"`
	ExcludedPackages          []string   `json:"excludedPackages"`
	ExcludedGroupIDs          []string   `json:"excludedGroupIds"`
}
type RingView struct {
	Ring              Ring      `json:"ring"`
	Enabled           bool      `json:"enabled"`
	WaveLimit         uint64    `json:"waveLimit"`
	RateWindowSeconds uint64    `json:"rateWindowSeconds"`
	ChangedAt         time.Time `json:"changedAt"`
	Revision          int64     `json:"revision"`
}
type Store struct {
	pool *pgxpool.Pool
	now  func() time.Time
}

func NewStore(pool *pgxpool.Pool) *Store { return &Store{pool: pool, now: time.Now} }
func (s *Store) List(ctx context.Context, session auth.Session) (Settings, error) {
	var out Settings
	if s == nil || s.pool == nil || ctx == nil {
		return out, ErrUnavailable
	}
	tx, e := s.pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if e != nil {
		return out, ErrUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if e = s.authorize(ctx, tx, session, false); e != nil {
		return out, e
	}
	var dwell, evidence int64
	if e = tx.QueryRow(ctx, `SELECT enabled, minimum_severity, minimum_confidence, minimum_dwell_seconds, maximum_evidence_age_seconds, remediate_known_exploited, manual_halted, failure_halted,
		(SELECT count(*) FROM remediation_configuration_audit WHERE action='settings' AND ring IS NULL)
		FROM remediation_global_settings WHERE singleton`).Scan(&out.GlobalEnabled, &out.MinimumSeverity, &out.MinimumConfidence, &dwell, &evidence, &out.RemediateKnownExploited, &out.ManualHalted, &out.FailureHalted, &out.Revision); e != nil || !validControls(out.MinimumSeverity, out.MinimumConfidence, dwell, evidence) {
		return out, ErrUnavailable
	}
	out.MinimumDwellSeconds = uint64(dwell)          // #nosec G115 -- validControls requires a positive value.
	out.MaximumEvidenceAgeSeconds = uint64(evidence) // #nosec G115 -- validControls requires a positive value.
	rows, e := tx.Query(ctx, `SELECT settings.ring, enabled, wave_limit, rate_window_seconds, changed_at,
		(SELECT count(*) FROM remediation_configuration_audit AS audit WHERE audit.action='settings' AND audit.ring=settings.ring)
		FROM remediation_ring_settings AS settings ORDER BY settings.ring`)
	if e != nil {
		return out, ErrUnavailable
	}
	defer rows.Close()
	for rows.Next() {
		var v RingView
		var n, window int64
		if e = rows.Scan(&v.Ring, &v.Enabled, &n, &window, &v.ChangedAt, &v.Revision); e != nil || !v.Ring.Valid() || !validWaveLimit(n) || !validDuration(window) {
			return Settings{}, ErrUnavailable
		}
		v.WaveLimit = uint64(n)              // #nosec G115 -- validWaveLimit requires a positive value.
		v.RateWindowSeconds = uint64(window) // #nosec G115 -- validDuration requires a positive value.
		v.ChangedAt = v.ChangedAt.UTC()
		out.Items = append(out.Items, v)
	}
	if rows.Err() != nil {
		return Settings{}, ErrUnavailable
	}
	rows.Close()
	if out.PromotedRings, e = listRings(ctx, tx); e != nil {
		return Settings{}, e
	}
	if out.ExcludedPackages, e = listStrings(ctx, tx, `SELECT package_identity FROM remediation_package_exclusions ORDER BY package_identity`); e != nil {
		return Settings{}, e
	}
	if out.ExcludedGroupIDs, e = listStrings(ctx, tx, `SELECT group_id::text FROM remediation_group_exclusions ORDER BY group_id`); e != nil {
		return Settings{}, e
	}
	return out, nil
}

func listRings(ctx context.Context, tx pgx.Tx) ([]Ring, error) {
	rows, e := tx.Query(ctx, `SELECT ring FROM remediation_ring_promotions ORDER BY ring`)
	if e != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	var out []Ring
	for rows.Next() {
		var ring Ring
		if e = rows.Scan(&ring); e != nil || !ring.Valid() {
			return nil, ErrUnavailable
		}
		out = append(out, ring)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return out, nil
}
func listStrings(ctx context.Context, tx pgx.Tx, query string) ([]string, error) {
	rows, e := tx.Query(ctx, query)
	if e != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var value string
		if e = rows.Scan(&value); e != nil || value == "" {
			return nil, ErrUnavailable
		}
		out = append(out, value)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return out, nil
}

type GlobalControls struct {
	Enabled                                        bool
	MinimumSeverity                                Severity
	MinimumConfidence                              float64
	MinimumDwellSeconds, MaximumEvidenceAgeSeconds uint64
	ManualHalted                                   bool
	RemediateKnownExploited                        bool
	ExpectedRevision                               int64
}

func (s *Store) ClearFailureHalt(ctx context.Context, session auth.Session) error {
	return s.mutate(ctx, session, true, func(tx pgx.Tx, id uuid.UUID, now time.Time) error {
		// Only a real transition starts a new wave, on the scheduler's database clock.
		var clearedAt time.Time
		err := tx.QueryRow(ctx, `UPDATE remediation_global_settings SET failure_halted=false,changed_by_user_id=$1,changed_at=clock_timestamp() WHERE singleton AND failure_halted RETURNING changed_at`, id).Scan(&clearedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return s.audit(ctx, tx, id, "failure-halt-cleared", "already-clear", now)
		}
		if err != nil {
			return err
		}
		return s.audit(ctx, tx, id, "failure-halt-cleared", "", clearedAt)
	})
}
func (s *Store) SetPromotion(ctx context.Context, session auth.Session, ring Ring, enabled bool, reason string) error {
	reason = strings.TrimSpace(reason)
	if (ring != RingEarly && ring != RingBroad) || reason == "" {
		return ErrInvalid
	}
	return s.mutate(ctx, session, false, func(tx pgx.Tx, id uuid.UUID, now time.Time) error {
		if enabled {
			_, e := tx.Exec(ctx, `INSERT INTO remediation_ring_promotions(ring,promoted_by_user_id,promoted_at,reason) VALUES($1,$2,$3,$4) ON CONFLICT(ring) DO UPDATE SET promoted_by_user_id=EXCLUDED.promoted_by_user_id,promoted_at=EXCLUDED.promoted_at,reason=EXCLUDED.reason`, ring, id, now, reason)
			if e != nil {
				return e
			}
		} else {
			if _, e := tx.Exec(ctx, `DELETE FROM remediation_ring_promotions WHERE ring=$1`, ring); e != nil {
				return e
			}
		}
		return s.audit(ctx, tx, id, "promotion", string(ring), now)
	})
}
func (s *Store) SetPackageExcluded(ctx context.Context, session auth.Session, identity string, excluded bool) error {
	identity = strings.TrimSpace(identity)
	if identity == "" || strings.ContainsAny(identity, "\x00\r\n") {
		return ErrInvalid
	}
	return s.mutate(ctx, session, false, func(tx pgx.Tx, id uuid.UUID, now time.Time) error {
		if excluded {
			_, e := tx.Exec(ctx, `INSERT INTO remediation_package_exclusions(package_identity,excluded_by_user_id,excluded_at) VALUES($1,$2,$3) ON CONFLICT(package_identity) DO UPDATE SET excluded_by_user_id=EXCLUDED.excluded_by_user_id,excluded_at=EXCLUDED.excluded_at`, identity, id, now)
			if e != nil {
				return e
			}
		} else {
			if _, e := tx.Exec(ctx, `DELETE FROM remediation_package_exclusions WHERE package_identity=$1`, identity); e != nil {
				return e
			}
		}
		return s.audit(ctx, tx, id, map[bool]string{true: "package-excluded", false: "package-exclusion-removed"}[excluded], identity, now)
	})
}
func (s *Store) SetGroupExcluded(ctx context.Context, session auth.Session, groupID string, excluded bool) error {
	group, e := canonicalid.Read(groupID)
	if e != nil {
		return ErrInvalid
	}
	return s.mutate(ctx, session, false, func(tx pgx.Tx, id uuid.UUID, now time.Time) error {
		if excluded {
			_, e := tx.Exec(ctx, `INSERT INTO remediation_group_exclusions(group_id,excluded_by_user_id,excluded_at) VALUES($1,$2,$3) ON CONFLICT(group_id) DO UPDATE SET excluded_by_user_id=EXCLUDED.excluded_by_user_id,excluded_at=EXCLUDED.excluded_at`, group, id, now)
			if e != nil {
				return e
			}
		} else {
			if _, e := tx.Exec(ctx, `DELETE FROM remediation_group_exclusions WHERE group_id=$1`, group); e != nil {
				return e
			}
		}
		return s.audit(ctx, tx, id, map[bool]string{true: "group-excluded", false: "group-exclusion-removed"}[excluded], groupID, now)
	})
}
func (s *Store) audit(ctx context.Context, tx pgx.Tx, id uuid.UUID, action, subject string, now time.Time) error {
	var auditID uuid.UUID
	if e := tx.QueryRow(ctx, `INSERT INTO remediation_configuration_audit(actor_user_id,ring,action,subject,enabled,wave_limit,occurred_at) VALUES($1,NULL,$2,NULLIF($3,''),false,NULL,$4) RETURNING id`, id, action, subject, now).Scan(&auditID); e != nil {
		return e
	}
	return auth.RecordAgentResource(ctx, tx, auditID.String())
}

func (s *Store) SetGlobal(ctx context.Context, session auth.Session, input GlobalControls) error {
	minimumDwellSeconds, dwellOK := signed(input.MinimumDwellSeconds)
	maximumEvidenceAgeSeconds, evidenceOK := signed(input.MaximumEvidenceAgeSeconds)
	if input.ExpectedRevision < 0 || !dwellOK || !evidenceOK || !validControls(input.MinimumSeverity, input.MinimumConfidence, minimumDwellSeconds, maximumEvidenceAgeSeconds) {
		return ErrInvalid
	}
	return s.mutate(ctx, session, true, func(tx pgx.Tx, id uuid.UUID, now time.Time) error {
		if e := requireSettingsRevision(ctx, tx, "", input.ExpectedRevision); e != nil {
			return e
		}
		if _, e := tx.Exec(ctx, "UPDATE remediation_global_settings SET enabled=$1, minimum_severity=$2, minimum_confidence=$3, minimum_dwell_seconds=$4, maximum_evidence_age_seconds=$5, remediate_known_exploited=$6, manual_halted=$7, changed_by_user_id=$8, changed_at=$9 WHERE singleton=true", input.Enabled, input.MinimumSeverity, input.MinimumConfidence, minimumDwellSeconds, maximumEvidenceAgeSeconds, input.RemediateKnownExploited, input.ManualHalted, id, now); e != nil {
			return e
		}
		var auditID uuid.UUID
		if e := tx.QueryRow(ctx, "INSERT INTO remediation_configuration_audit(actor_user_id,ring,enabled,wave_limit,occurred_at) VALUES($1,NULL,$2,NULL,$3) RETURNING id", id, input.Enabled, now).Scan(&auditID); e != nil {
			return e
		}
		return auth.RecordAgentResource(ctx, tx, auditID.String())
	})
}
func (s *Store) SetRing(ctx context.Context, session auth.Session, ring Ring, enabled bool, limit, rateWindowSeconds uint64, expectedRevision int64) error {
	boundedLimit, limitOK := signed(limit)
	boundedRateWindowSeconds, windowOK := signed(rateWindowSeconds)
	if expectedRevision < 0 || !ring.Valid() || !limitOK || !windowOK || !validWaveLimit(boundedLimit) || !validDuration(boundedRateWindowSeconds) {
		return ErrInvalid
	}
	return s.mutate(ctx, session, true, func(tx pgx.Tx, id uuid.UUID, now time.Time) error {
		if e := requireSettingsRevision(ctx, tx, ring, expectedRevision); e != nil {
			return e
		}
		_, e := tx.Exec(ctx, "INSERT INTO remediation_ring_settings(ring,enabled,wave_limit,rate_window_seconds,changed_by_user_id,changed_at) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(ring) DO UPDATE SET enabled=EXCLUDED.enabled,wave_limit=EXCLUDED.wave_limit,rate_window_seconds=EXCLUDED.rate_window_seconds,changed_by_user_id=EXCLUDED.changed_by_user_id,changed_at=EXCLUDED.changed_at", ring, enabled, boundedLimit, boundedRateWindowSeconds, id, now)
		if e != nil {
			return e
		}
		var auditID uuid.UUID
		if e := tx.QueryRow(ctx, "INSERT INTO remediation_configuration_audit(actor_user_id,ring,enabled,wave_limit,occurred_at) VALUES($1,$2,$3,$4,$5) RETURNING id", id, ring, enabled, boundedLimit, now).Scan(&auditID); e != nil {
			return e
		}
		return auth.RecordAgentResource(ctx, tx, auditID.String())
	})
}

// The caller holds the scheduler lock before taking the actor lock. Retain
// the singleton row lock and count settings audit rows in a separate statement
// so the count sees the previous writer's commit. Other events do not count.
func requireSettingsRevision(ctx context.Context, tx pgx.Tx, ring Ring, expected int64) error {
	var singleton bool
	if err := tx.QueryRow(ctx, `SELECT singleton FROM remediation_global_settings WHERE singleton FOR UPDATE`).Scan(&singleton); err != nil {
		return err
	}
	var current int64
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM remediation_configuration_audit WHERE action='settings' AND ring IS NOT DISTINCT FROM NULLIF($1,'')`, ring).Scan(&current); err != nil {
		return err
	}
	if current != expected {
		return ErrConflict
	}
	return nil
}

func validControls(severity Severity, confidence float64, dwell, evidence int64) bool {
	return (severity == SeverityHigh || severity == SeverityCritical) && validConfidence(confidence) && validDuration(dwell) && validDuration(evidence)
}
func (s *Store) mutate(ctx context.Context, session auth.Session, lockScheduler bool, fn func(pgx.Tx, uuid.UUID, time.Time) error) error {
	if s == nil || s.pool == nil || ctx == nil {
		return ErrUnavailable
	}
	tx, e := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if e != nil {
		return ErrUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if lockScheduler {
		// Versioned saves must enter before locking the actor, as a wave does.
		// This also serializes the first save of a ring with no row to lock.
		if e = lockRemediationScheduler(ctx, tx); e != nil {
			return ErrUnavailable
		}
	}
	if e = s.authorize(ctx, tx, session, true); e != nil {
		return e
	}
	id, e := canonicalid.Read(session.UserID)
	if e != nil {
		return ErrForbidden
	}
	if e = fn(tx, id, s.now().UTC()); e != nil {
		if errors.Is(e, ErrConflict) {
			return ErrConflict
		}
		return ErrUnavailable
	}
	if e = tx.Commit(ctx); e != nil {
		return ErrUnavailable
	}
	return nil
}
func (s *Store) authorize(ctx context.Context, tx pgx.Tx, session auth.Session, write bool) error {
	if session.AgentGrant != nil {
		if err := auth.RequireAgentGrant(ctx, tx, session, authz.RemediationManage, write); err != nil {
			return ErrForbidden
		}
		return nil
	}
	id, e := canonicalid.Read(session.ID)
	if e != nil || session.Scope != auth.GeneralSession {
		return ErrForbidden
	}
	user, e := canonicalid.Read(session.UserID)
	if e != nil {
		return ErrForbidden
	}
	now := s.now().UTC()
	if write {
		e = auth.RequireSessionCapability(ctx, tx, user, id, now, authz.RemediationManage)
	} else {
		e = auth.RequireSessionCapabilityRead(ctx, tx, user, id, now, authz.RemediationManage)
	}
	if e != nil {
		return ErrForbidden
	}
	return nil
}
