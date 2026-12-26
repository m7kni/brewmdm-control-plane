package pkgcatalogue

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/titles"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// titleReleaseTick is how often the worker looks for a title whose check is
// due. The configured interval decides which titles are; a short tick lets a
// saved setting apply without a restart.
const titleReleaseTick = time.Minute

// ReleaseCheckInterval reads the Owner's configured gap between two checks of
// one title. The daemon passes the runtime setting; it is read every round.
type ReleaseCheckInterval func(context.Context) (time.Duration, error)

// TitleReleaseChecker keeps each reviewed title's latest upstream version
// current. It reads one bounded metadata document per due title through the
// same reviewed-source resolver as the console's release check. Under saved
// Owner consent it also stages a newer verified release, never promoting it.
type TitleReleaseChecker struct {
	catalogue *Service
	interval  ReleaseCheckInterval
}

// NewTitleReleaseChecker creates the worker. A deployment without the package
// catalogue passes nil and gets one that waits for shutdown.
func NewTitleReleaseChecker(catalogue *Service, interval ReleaseCheckInterval) *TitleReleaseChecker {
	return &TitleReleaseChecker{catalogue: catalogue, interval: interval}
}

// Run is supervised with the other maintenance workers.
func (worker *TitleReleaseChecker) Run(ctx context.Context) error {
	if worker.catalogue == nil || worker.interval == nil {
		<-ctx.Done()
		return nil
	}
	ticker := time.NewTicker(titleReleaseTick)
	defer ticker.Stop()
	for ctx.Err() == nil {
		if err := worker.CheckDue(ctx); err != nil && ctx.Err() == nil {
			// Errors can carry SQL details. Keep them out of the log.
			obs.Logger(ctx).WarnContext(ctx, "catalogue title release check did not finish its round")
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
	return nil
}

// CheckDue checks every reviewed title whose last attempt is older than the
// configured interval, one at a time. A title is claimed in the database
// before its fetch, so another server instance or a restart cannot repeat the
// attempt inside the interval.
func (worker *TitleReleaseChecker) CheckDue(ctx context.Context) error {
	interval, err := worker.interval(ctx)
	if err != nil {
		return err
	}
	shipped, err := titles.Shipped()
	if err != nil {
		return err
	}
	client := worker.catalogue.sourceClient()
	for _, title := range shipped {
		if title.ReleaseSource == nil {
			continue
		}
		if ctx.Err() != nil {
			return nil
		}
		claimed, err := worker.catalogue.claimTitleRelease(ctx, title, interval)
		if err != nil {
			return err
		}
		if !claimed {
			continue
		}
		attemptedAt := time.Now().UTC()
		candidate, sourceErr := resolveCuratedRelease(ctx, client, *title.ReleaseSource)
		check := releaseAttempt{title: title.ID, source: title.ReleaseSource.DiscoveryURL,
			attemptedAt: attemptedAt, checkedAt: time.Now().UTC(), version: candidate.version}
		if sourceErr != nil {
			check.reason = refusalSourceUnavailable
		}
		// Finish recording even when shutdown cancelled the fetch.
		record, cancel := context.WithTimeout(context.WithoutCancel(ctx), releaseMetadataBudget)
		err = storepkg.WithTx(record, worker.catalogue.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			if err := recordTitleRelease(record, tx, check); err != nil {
				return err
			}
			return check.record(record, tx, nil)
		})
		cancel()
		if err != nil {
			return err
		}
		if sourceErr == nil && ctx.Err() == nil {
			if err := worker.catalogue.stageScheduled(ctx, title, candidate, check); err != nil {
				return err
			}
		}
	}
	return nil
}

// claimTitleRelease advances the title's attempt time and marks it pending,
// only when no attempt happened within interval. The last observed version
// stays readable while the check runs.
func (s *Service) claimTitleRelease(ctx context.Context, title titles.Title, interval time.Duration) (bool, error) {
	claimed, err := s.pool.Exec(ctx, `INSERT INTO mdm_package_catalogue_title_releases AS r (title_id, source_url, attempted_at, status)
VALUES ($1, $2, clock_timestamp(), 'pending')
ON CONFLICT (title_id) DO UPDATE
SET source_url = EXCLUDED.source_url, attempted_at = EXCLUDED.attempted_at, status = 'pending', reason = NULL
WHERE r.attempted_at <= clock_timestamp() - make_interval(secs => $3::double precision)`,
		title.ID, title.ReleaseSource.DiscoveryURL, interval.Seconds())
	if err != nil {
		return false, err
	}
	return claimed.RowsAffected() == 1, nil
}

// recordTitleRelease stores one check outcome. A failure keeps the last
// observed version. An observed version keeps its first-observed time while
// upstream keeps reporting it, and starts a new one when the version changes.
func recordTitleRelease(ctx context.Context, tx pgx.Tx, check releaseAttempt) error {
	if check.reason == "" {
		_, err := tx.Exec(ctx, `INSERT INTO mdm_package_catalogue_title_releases AS r
 (title_id, source_url, attempted_at, status, checked_at, latest_version, latest_first_observed_at)
VALUES ($1, $2, $4, 'observed', $5, $3, $5)
ON CONFLICT (title_id) DO UPDATE
SET source_url = EXCLUDED.source_url, status = 'observed', checked_at = EXCLUDED.checked_at, reason = NULL,
 latest_first_observed_at = CASE WHEN r.latest_version = EXCLUDED.latest_version THEN r.latest_first_observed_at
                                 ELSE EXCLUDED.latest_first_observed_at END,
 latest_version = EXCLUDED.latest_version
WHERE r.checked_at IS NULL OR r.checked_at <= EXCLUDED.checked_at`, check.title, check.source, check.version, check.attemptedAt, check.checkedAt)
		return err
	}
	_, err := tx.Exec(ctx, `INSERT INTO mdm_package_catalogue_title_releases AS r
 (title_id, source_url, attempted_at, status, checked_at, reason)
VALUES ($1, $2, $4, 'failed', $5, $3)
ON CONFLICT (title_id) DO UPDATE
SET source_url = EXCLUDED.source_url, status = 'failed', checked_at = EXCLUDED.checked_at, reason = EXCLUDED.reason
WHERE r.checked_at IS NULL OR r.checked_at <= EXCLUDED.checked_at`,
		check.title, check.source, check.reason, check.attemptedAt, check.checkedAt)
	return err
}
