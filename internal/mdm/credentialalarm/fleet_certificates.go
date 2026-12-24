package credentialalarm

import (
	"context"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

type fleetCertificateCandidate struct {
	enrolment   uuid.UUID
	channel     string
	fingerprint string
}

// Both the pick and the post-lock insert require a current receipt with a
// positive observation. An expired-first receipt never implies a crossing.
const positiveFleetCertificateReceipt = `
 AND r.last_positive_at <= $1::timestamptz AND r.last_positive_at < c.not_after
 AND c.not_after <= $3::timestamptz`

// A certificateSource finds certificates that are due and records their alerts.
type certificateSource struct {
	// due lists up to one batch of certificates with no alert yet.
	due func(ctx context.Context, tx pgx.Tx, now, until time.Time) ([]fleetCertificateCandidate, error)
	// claim records, in one statement, an alert for each candidate that is
	// still due, and returns their ids. The caller holds the candidates' device
	// channel locks, so the statement reads what no check-in is changing.
	claim func(ctx context.Context, tx pgx.Tx, candidates []fleetCertificateCandidate, ids []uuid.UUID, now, until time.Time) ([]uuid.UUID, error)
}

// ReportDeviceCertificateExpiry records at most one alert per enrolment and
// fingerprint, from the identities the server issued and from the certificates
// devices report. The alerts of one pass share one notification, so that a
// fleet's certificates that expire together do not send one each. It uses the
// existing notification subscriptions and outbox; notification delivery, retry
// and throttling remain with the dispatcher.
func ReportDeviceCertificateExpiry(ctx context.Context, pool *pgxpool.Pool, settings *runtimesettings.Store, threshold runtimesettings.FleetCertificateExpiryThreshold, publisher Publisher) (int, error) {
	fleet, err := fleetCertificates()
	if err != nil {
		return 0, err
	}
	return reportCertificates(ctx, pool, settings, threshold, publisher, identityCertificates, fleet)
}

// ReportFleetCertificateExpiry is ReportDeviceCertificateExpiry for reported
// certificates alone.
func ReportFleetCertificateExpiry(ctx context.Context, pool *pgxpool.Pool, settings *runtimesettings.Store, threshold runtimesettings.FleetCertificateExpiryThreshold, publisher Publisher) (int, error) {
	fleet, err := fleetCertificates()
	if err != nil {
		return 0, err
	}
	return reportCertificates(ctx, pool, settings, threshold, publisher, fleet)
}

func reportCertificates(ctx context.Context, pool *pgxpool.Pool, settings *runtimesettings.Store, threshold runtimesettings.FleetCertificateExpiryThreshold, publisher Publisher, sources ...certificateSource) (int, error) {
	if pool == nil || settings == nil || publisher == nil {
		return 0, ErrInvalid
	}
	window := func(tx pgx.Tx) (time.Time, time.Time, error) {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return time.Time{}, time.Time{}, err
		}
		_, ahead, err := threshold.Read(ctx, settings, tx)
		return now, now.Add(ahead), err
	}
	candidates := make([][]fleetCertificateCandidate, len(sources))
	due := 0
	err := store.WithTx(ctx, pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, until, err := window(tx)
		if err != nil {
			return err
		}
		due = 0
		for i, source := range sources {
			if candidates[i], err = source.due(ctx, tx, now, until); err != nil {
				return err
			}
			due += len(candidates[i])
		}
		return nil
	})
	if err != nil || due == 0 {
		return 0, err
	}
	count := 0
	err = store.WithTx(ctx, pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		count = 0
		// One time for every alert of the pass: the notification reads the
		// alerts that share it.
		now, until, err := window(tx)
		if err != nil {
			return err
		}
		var channels []string
		for _, batch := range candidates {
			for _, candidate := range batch {
				channels = append(channels, candidate.channel)
			}
		}
		// Every check-in of these devices waits from here to the commit, so
		// what follows takes a fixed number of statements. Don't wait behind an
		// active check-in: it settles before the next pass.
		locked, err := mdmboundary.TryLockDeviceChannels(ctx, tx, channels)
		if err != nil {
			return err
		}
		// The pass's alerts take ids from one set, which the notification reads.
		spare := notification.NewCertificateAlarmIDs(len(channels))
		var first uuid.UUID
		for i, source := range sources {
			held := slices.DeleteFunc(slices.Clone(candidates[i]), func(candidate fleetCertificateCandidate) bool { return !locked[candidate.channel] })
			if len(held) == 0 {
				continue
			}
			ids, err := source.claim(ctx, tx, held, spare[:len(held)], now, until)
			spare = spare[len(held):]
			if err != nil {
				return err
			}
			if count == 0 && len(ids) > 0 {
				first = ids[0]
			}
			count += len(ids)
		}
		if count == 0 {
			return nil
		}
		return publisher.PublishInTx(ctx, tx, notification.MDMDeviceCertificateExpiry, first.String())
	})
	if err != nil {
		return 0, err
	}
	return count, nil
}

func fleetCertificates() (certificateSource, error) {
	inspection := mdmschema.AppleAccessRightBits["AllowInspection"]
	if inspection <= 0 {
		return certificateSource{}, ErrInvalid
	}
	return certificateSource{
		due: func(ctx context.Context, tx pgx.Tx, now, until time.Time) ([]fleetCertificateCandidate, error) {
			rows, err := tx.Query(ctx, `SELECT c.enrolment_id,e.device_channel_id,c.sha256_fingerprint`+
				inventory.CurrentFleetCertificateReceiptsSQL()+positiveFleetCertificateReceipt+`
 AND NOT EXISTS (SELECT 1 FROM mdm_device_certificate_expiry_alarms a
    WHERE (a.enrolment_id,a.fingerprint)=(c.enrolment_id,c.sha256_fingerprint))
 GROUP BY c.enrolment_id,e.device_channel_id,c.sha256_fingerprint
 ORDER BY min(c.not_after),c.enrolment_id,c.sha256_fingerprint LIMIT $4`, now, inspection, until, inventory.CertificateAlarmBatch())
			if err != nil {
				return nil, err
			}
			return pgx.CollectRows(rows, scanCertificateCandidate)
		},
		claim: func(ctx context.Context, tx pgx.Tx, candidates []fleetCertificateCandidate, ids []uuid.UUID, now, until time.Time) ([]uuid.UUID, error) {
			enrolments, channels, fingerprints := candidateColumns(candidates)
			rows, err := tx.Query(ctx, `INSERT INTO mdm_device_certificate_expiry_alarms(id,enrolment_id,fingerprint,expires_at,transition,recorded_at)
 SELECT wanted.id,due.enrolment_id,due.fingerprint,due.expires_at,due.transition,$1 FROM (
   SELECT DISTINCT ON (c.enrolment_id,c.sha256_fingerprint) c.enrolment_id,e.device_channel_id,c.sha256_fingerprint AS fingerprint,c.not_after AS expires_at,
     CASE WHEN c.not_after <= $1::timestamptz THEN 'expired' ELSE 'expiring' END AS transition`+
				inventory.CurrentFleetCertificateReceiptsSQL()+positiveFleetCertificateReceipt+`
   AND c.enrolment_id=ANY($4::uuid[])
   ORDER BY c.enrolment_id,c.sha256_fingerprint,c.not_after,r.observed_at DESC,c.source,c.item_key) due
 JOIN unnest($4::uuid[],$5::text[],$6::text[],$7::uuid[]) AS wanted(enrolment_id,channel,fingerprint,id)
   ON wanted.enrolment_id=due.enrolment_id AND wanted.channel=due.device_channel_id AND wanted.fingerprint=due.fingerprint
 ON CONFLICT (enrolment_id,fingerprint) DO NOTHING RETURNING id`, now, inspection, until, enrolments, channels, fingerprints, ids)
			if err != nil {
				return nil, err
			}
			return pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		},
	}, nil
}

func candidateColumns(candidates []fleetCertificateCandidate) (enrolments []uuid.UUID, channels, fingerprints []string) {
	for _, candidate := range candidates {
		enrolments = append(enrolments, candidate.enrolment)
		channels = append(channels, candidate.channel)
		fingerprints = append(fingerprints, candidate.fingerprint)
	}
	return enrolments, channels, fingerprints
}

func scanCertificateCandidate(row pgx.CollectableRow) (fleetCertificateCandidate, error) {
	var candidate fleetCertificateCandidate
	err := row.Scan(&candidate.enrolment, &candidate.channel, &candidate.fingerprint)
	return candidate, err
}
