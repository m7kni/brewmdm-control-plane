package push

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/credentialalarm"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

var ErrInvalidOutcomeRecorder = errors.New("MDM push outcome recorder is invalid")

// PostgresOutcomeRecorder couples APNs outcomes to their durable MDM state
// and audit wakeup. Its transaction either retains both facts or neither.
type PostgresOutcomeRecorder struct {
	pool     *pgxpool.Pool
	appender audit.Appender
	// A leased dispatcher supplies a transaction guard. Standalone callers
	// retain their existing token and certificate checks.
	guard func(context.Context, pgx.Tx, Enrolment) error
}

func NewPostgresOutcomeRecorder(pool *pgxpool.Pool, appender audit.Appender) (*PostgresOutcomeRecorder, error) {
	if pool == nil || appender == nil {
		return nil, ErrInvalidOutcomeRecorder
	}
	return &PostgresOutcomeRecorder{pool: pool, appender: appender}, nil
}

// Record persists operator-facing side effects, not observations. Only the
// dispatcher has both a provider reply and the exact claim that it covers.
func (recorder *PostgresOutcomeRecorder) Record(ctx context.Context, enrolment Enrolment, outcome Outcome) error {
	return recorder.record(ctx, enrolment, outcome, false)
}

func (recorder *PostgresOutcomeRecorder) record(ctx context.Context, enrolment Enrolment, outcome Outcome, providerReply bool) error {
	if recorder == nil || recorder.pool == nil || recorder.appender == nil || ctx == nil || enrolment.ID == uuid.Nil {
		return ErrInvalidOutcomeRecorder
	}
	if !outcome.isIncident() {
		return nil
	}
	return store.WithTx(ctx, recorder.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		// Only a confirmed dead token can disable an enrolment. Take the
		// eligibility prefix after provider I/O, before any dispatch guard
		// row lock. Standalone recording follows the same order.
		if outcome == OutcomeTokenDead {
			var channel string
			err := tx.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, enrolment.ID).Scan(&channel)
			if errors.Is(err, pgx.ErrNoRows) {
				if recorder.guard != nil {
					return ErrStaleDispatch
				}
				return nil
			}
			if err != nil {
				return err
			}
			if err := mdm.LockEnrolmentChange(ctx, tx, channel); err != nil {
				return err
			}
			var current string
			if err := tx.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1 FOR UPDATE`, enrolment.ID).Scan(&current); err != nil {
				return err
			}
			if current != channel {
				return mdm.ErrTargetMutationSetChanged
			}
		}
		if recorder.guard != nil {
			if err := recorder.guard(ctx, tx, enrolment); err != nil {
				return err
			}
			// Keep the per-enrolment reply even when the incident below is
			// deduplicated, or disables the token before dispatch finish.
			if providerReply {
				if err := writeProviderObservation(ctx, tx, enrolment.ID, outcome); err != nil {
					return err
				}
			}
		}
		switch outcome {
		case OutcomeTokenDead:
			return recorder.recordTokenDead(ctx, tx, enrolment)
		case OutcomeRoutingAlarm:
			return recorder.recordRoutingFailure(ctx, tx, enrolment)
		default: // OutcomeCertificateAlarm
			return recorder.recordCertificateRejected(ctx, tx)
		}
	})
}

// writeProviderObservation requires the caller to hold the dispatch guard's
// locks for this enrolment. Do not pass provider-controlled strings to SQL.
func writeProviderObservation(ctx context.Context, tx pgx.Tx, id uuid.UUID, outcome Outcome) error {
	params := mdmdb.UpsertMDMPushObservationParams{EnrolmentID: pgUUID(id), Outcome: "rejected"}
	switch outcome {
	case OutcomeDelivered:
		params.Outcome = "accepted"
	case OutcomeTokenDead:
		params.ReasonClass = pgText("token_dead")
	case OutcomeRoutingAlarm:
		params.ReasonClass = pgText("routing")
	case OutcomeRetry:
		params.ReasonClass = pgText("transient")
	case OutcomeUnknown:
		// Only reached for a confirmed HTTP rejection, not an unknown send.
		params.ReasonClass = pgText("other")
	case OutcomeCertificateAlarm:
		params.Outcome = "certificate_alarm"
	default:
		return ErrInvalidOutcomeRecorder
	}
	return mdmdb.New(tx).UpsertMDMPushObservation(ctx, params)
}

func (recorder *PostgresOutcomeRecorder) recordCertificateRejected(ctx context.Context, tx pgx.Tx) error {
	credential, err := mdmdb.New(tx).LockMDMPushCertificateForAlarm(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if !credential.ExpiresAt.Valid {
		return ErrInvalidOutcomeRecorder
	}
	expiresAt := credential.ExpiresAt.Time.UTC()
	var alreadyRecorded bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(
SELECT 1 FROM audit_events
WHERE event_type='mdm.push-certificate.rejected'
  AND (data->>'expiresAt')::timestamptz=$1
)`, credential.ExpiresAt).Scan(&alreadyRecorded); err != nil {
		return err
	}
	if alreadyRecorded {
		return nil
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	entry, err := audit.NewMDMPushCertificateRejected(audit.Server(), expiresAt, now)
	if err != nil {
		return err
	}
	return recorder.appender.Append(ctx, tx, entry)
}

func (recorder *PostgresOutcomeRecorder) recordTokenDead(ctx context.Context, tx pgx.Tx, enrolment Enrolment) error {
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	row, err := mdmdb.New(tx).MarkMDMEnrolmentPushTokenDead(ctx, mdmdb.MarkMDMEnrolmentPushTokenDeadParams{
		UpdatedAt: pgTime(now), ID: pgUUID(enrolment.ID), Topic: pgText(enrolment.Topic), TokenHex: pgText(enrolment.TokenHex),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	entry, err := audit.NewMDMPushTokenDead(audit.Server(), uuid.UUID(row.ID.Bytes).String(), now)
	if err != nil {
		return err
	}
	return recorder.appender.Append(ctx, tx, entry)
}

func (recorder *PostgresOutcomeRecorder) recordRoutingFailure(ctx context.Context, tx pgx.Tx, enrolment Enrolment) error {
	row, err := mdmdb.New(tx).LockMDMEnrolmentForPushIncident(ctx, pgUUID(enrolment.ID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if !row.Enabled || !row.Topic.Valid || row.Topic.String != enrolment.Topic || row.TokenUpdateTally < 1 {
		return nil
	}
	var alreadyRecorded bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(
SELECT 1 FROM audit_events
WHERE event_type='mdm.push.routing-failure'
  AND subject_id=$1
  AND data->>'topic'=$2
  AND (data->>'tokenUpdateTally')::integer=$3
)`, row.ID, row.Topic.String, row.TokenUpdateTally).Scan(&alreadyRecorded); err != nil {
		return err
	}
	if alreadyRecorded {
		return nil
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	entry, err := audit.NewMDMPushRoutingFailure(audit.Server(), uuid.UUID(row.ID.Bytes).String(), row.Topic.String, int(row.TokenUpdateTally), now)
	if err != nil {
		return err
	}
	return recorder.appender.Append(ctx, tx, entry)
}

// ReportInactive emits one event for each continuous token-dead absence. The
// start is the retained token-dead audit timestamp, so no second MDM alarm
// store or mutable timer column is needed.
func (recorder *PostgresOutcomeRecorder) ReportInactive(ctx context.Context, threshold time.Duration) (int, error) {
	return recorder.ReportInactiveWithRetries(ctx, threshold, nil)
}

// ReportInactiveWithRetries lets the scheduler pace failed alarm transactions
// while still reporting other inactive enrolments in the same pass.
func (recorder *PostgresOutcomeRecorder) ReportInactiveWithRetries(ctx context.Context, threshold time.Duration, retries *mdm.EnrolmentRetries) (int, error) {
	if recorder == nil || recorder.pool == nil || recorder.appender == nil || ctx == nil || threshold <= 0 {
		return 0, ErrInvalidOutcomeRecorder
	}
	rows, err := mdmdb.New(recorder.pool).ListMDMEnrolmentsPastPushInactivityThreshold(ctx, pgInterval(threshold))
	if err != nil {
		return 0, err
	}
	retries.Advance(true)
	var deferred error
	reported := 0
	for _, candidate := range rows {
		if ctx.Err() != nil {
			return reported, ctx.Err()
		}
		if !candidate.ID.Valid || !candidate.InactivityStartedAt.Valid {
			return reported, ErrInvalidOutcomeRecorder
		}
		id := uuid.UUID(candidate.ID.Bytes)
		if !retries.Ready(id) {
			continue
		}
		inserted, err := recorder.recordInactive(ctx, candidate.ID, candidate.InactivityStartedAt.Time)
		retries.Record(id, err != nil)
		if err != nil {
			deferred = mdm.ErrTargetDeferred
			continue
		}
		if inserted {
			reported++
		}
	}
	return reported, deferred
}

func (recorder *PostgresOutcomeRecorder) recordInactive(ctx context.Context, enrolmentID pgtype.UUID, startedAt time.Time) (bool, error) {
	startedAt = startedAt.UTC()
	inserted := false
	err := store.WithTx(ctx, recorder.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		queries := mdmdb.New(recorder.pool).WithTx(tx)
		row, err := queries.LockMDMEnrolmentForPushIncident(ctx, enrolmentID)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if row.Enabled || !row.LastSeenAt.Valid || row.LastSeenAt.Time.After(startedAt) {
			return nil
		}
		var alreadyRecorded bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(
SELECT 1 FROM audit_events
WHERE event_type='mdm.enrolment.inactive'
  AND subject_id=$1
  AND (data->>'inactivityStartedAt')::timestamptz=$2
)`, row.ID, pgTime(startedAt)).Scan(&alreadyRecorded); err != nil {
			return err
		}
		if alreadyRecorded {
			return nil
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if now.Before(startedAt) {
			now = startedAt
		}
		entry, err := audit.NewMDMEnrolmentInactive(audit.Server(), uuid.UUID(row.ID.Bytes).String(), startedAt, now)
		if err != nil {
			return err
		}
		if err := recorder.appender.Append(ctx, tx, entry); err != nil {
			return err
		}
		inserted = true
		return nil
	})
	return inserted, err
}

// ReportCertificateExpiring emits one event per (certificate expiry, alarm
// window) on the shared 60/30/14/7-day and expired schedule. A repeated tick
// inside one window records nothing; a replacement certificate has a
// different expiry instant and is independently reportable.
func (recorder *PostgresOutcomeRecorder) ReportCertificateExpiring(ctx context.Context) (bool, error) {
	if recorder == nil || recorder.pool == nil || recorder.appender == nil || ctx == nil {
		return false, ErrInvalidOutcomeRecorder
	}
	recorded := false
	err := store.WithTx(ctx, recorder.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		queries := mdmdb.New(recorder.pool).WithTx(tx)
		credential, err := queries.LockMDMPushCertificateForAlarm(ctx)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if !credential.ExpiresAt.Valid {
			return ErrInvalidOutcomeRecorder
		}
		expiresAt := credential.ExpiresAt.Time.UTC()
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		window, alarming := credentialalarm.WindowAt(now, expiresAt)
		if !alarming {
			return nil
		}
		_, claimed, err := credentialalarm.Claim(ctx, tx, credentialalarm.KindPushCertificate, expiresAt, window, now)
		if err != nil || !claimed {
			return err
		}
		entry, err := audit.NewMDMPushCertificateExpiring(audit.Server(), expiresAt, now)
		if err != nil {
			return err
		}
		if err := recorder.appender.Append(ctx, tx, entry); err != nil {
			return err
		}
		recorded = true
		return nil
	})
	return recorded, err
}

func pgUUID(value uuid.UUID) pgtype.UUID { return pgtype.UUID{Bytes: value, Valid: true} }

func pgText(value string) pgtype.Text { return pgtype.Text{String: value, Valid: true} }

func pgTime(value time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: value.UTC(), Valid: true}
}

func pgInterval(value time.Duration) pgtype.Interval {
	return pgtype.Interval{Microseconds: value.Microseconds(), Valid: true}
}
