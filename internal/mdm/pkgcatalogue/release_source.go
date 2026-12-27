package pkgcatalogue

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/url"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/titles"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// ReleaseSourceStatus shows the configured source and recent checks without
// exposing full source URLs in the catalogue read.
type ReleaseSourceStatus struct {
	CustomHost *string          `json:"customHost"`
	Checks     []ReleaseHistory `json:"checks"`
}

// ReleaseHistory separates upstream observations from verified revisions.
type ReleaseHistory struct {
	ID         string    `json:"id"`
	SourceHost string    `json:"sourceHost"`
	Trigger    string    `json:"trigger"`
	CheckedAt  time.Time `json:"checkedAt"`
	Status     string    `json:"status"`
	Version    *string   `json:"version"`
	Reason     *string   `json:"reason"`
	RevisionID *string   `json:"revisionId"`
}

func reviewedTitle(target itemTarget) (titles.Title, error) {
	shipped, err := titles.Shipped()
	if err != nil {
		return titles.Title{}, err
	}
	i := slices.IndexFunc(shipped, func(title titles.Title) bool {
		return title.ReleaseSource != nil && target.matchesTitle(title)
	})
	if i < 0 {
		return titles.Title{}, nil
	}
	return shipped[i], nil
}

// ReadReleaseSource returns the latest recorded checks for the item, including
// metadata checks for its reviewed title when one matches.
func (s *Service) ReadReleaseSource(ctx context.Context, session auth.Session, item uuid.UUID) (ReleaseSourceStatus, error) {
	who, err := browserActor(session)
	if err != nil {
		return ReleaseSourceStatus{}, err
	}
	limit, err := pageBound()
	if err != nil {
		return ReleaseSourceStatus{}, err
	}
	out := ReleaseSourceStatus{Checks: []ReleaseHistory{}}
	err = storepkg.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if _, err := who.requireRead(ctx, tx); err != nil {
			return err
		}
		target, err := loadTarget(ctx, tx, item, false)
		if err != nil {
			return err
		}
		title, err := reviewedTitle(target)
		if err != nil {
			return err
		}
		var custom string
		err = tx.QueryRow(ctx, `SELECT source_url FROM mdm_package_catalogue_release_sources WHERE item_id=$1`, item).Scan(&custom)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if custom != "" {
			host, err := releaseSourceHost(custom)
			if err != nil {
				return err
			}
			out.CustomHost = &host
		}
		rows, err := tx.Query(ctx, `SELECT id::text, source_url, trigger_kind, checked_at, status, observed_version, reason, staged_revision_id::text FROM (
 (SELECT id, source_url, trigger_kind, checked_at, status, observed_version, reason, staged_revision_id, attempted_at
  FROM mdm_package_catalogue_release_checks WHERE item_id=$1 AND checked_at IS NOT NULL
  ORDER BY attempted_at DESC, id DESC LIMIT $3)
 UNION ALL
 (SELECT id, source_url, trigger_kind, checked_at, status, observed_version, reason, staged_revision_id, attempted_at
  FROM mdm_package_catalogue_release_checks WHERE title_id=$2 AND item_id IS NULL AND checked_at IS NOT NULL
  ORDER BY attempted_at DESC, id DESC LIMIT $3)
 ) AS recent ORDER BY attempted_at DESC, id DESC LIMIT $3`, item, title.ID, limit)
		if err != nil {
			return err
		}
		out.Checks, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (ReleaseHistory, error) {
			var check ReleaseHistory
			var source string
			if err := row.Scan(&check.ID, &source, &check.Trigger, &check.CheckedAt, &check.Status, &check.Version, &check.Reason, &check.RevisionID); err != nil {
				return ReleaseHistory{}, err
			}
			check.SourceHost, err = releaseSourceHost(source)
			return check, err
		})
		return err
	})
	return out, err
}

func releaseSourceHost(source string) (string, error) {
	parsed, err := url.Parse(source)
	if err != nil || parsed.Hostname() == "" {
		return "", ErrInvalid
	}
	return parsed.Hostname(), nil
}

// SetReleaseSource saves a repeatable, operator-initiated import for an own
// item. An empty URL clears it. It does not fetch bytes or change approvals.
func (s *Service) SetReleaseSource(ctx context.Context, session auth.Session, item uuid.UUID, source string, digest *[sha256.Size]byte) error {
	who, err := browserActor(session)
	if err != nil {
		return err
	}
	var expected []byte
	if digest != nil {
		expected = digest[:]
	}
	if source == "" {
		if digest != nil {
			return ErrInvalid
		}
	} else if _, ok := parseSourceURL(source, false); !ok {
		return ErrInvalid
	}
	return storepkg.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := who.requireSoftware(ctx, tx)
		if err != nil {
			return err
		}
		target, err := loadLiveTarget(ctx, tx, item, true)
		if err != nil {
			return err
		}
		title, err := reviewedTitle(target)
		if err != nil {
			return err
		}
		if title.ReleaseSource != nil {
			return ErrConflict
		}
		var changed bool
		if source == "" {
			result, err := tx.Exec(ctx, `DELETE FROM mdm_package_catalogue_release_sources WHERE item_id=$1`, item)
			if err != nil {
				return err
			}
			changed = result.RowsAffected() != 0
		} else {
			result, err := tx.Exec(ctx, `INSERT INTO mdm_package_catalogue_release_sources AS s
 (item_id,source_url,expected_sha256,updated_by_user_id,updated_at) VALUES ($1,$2,$3,$4,$5)
 ON CONFLICT (item_id) DO UPDATE SET source_url=EXCLUDED.source_url, expected_sha256=EXCLUDED.expected_sha256,
 updated_by_user_id=EXCLUDED.updated_by_user_id, updated_at=EXCLUDED.updated_at
 WHERE (s.source_url,s.expected_sha256) IS DISTINCT FROM (EXCLUDED.source_url,EXCLUDED.expected_sha256)`, item, source, expected, who.user, now)
			if err != nil {
				return err
			}
			changed = result.RowsAffected() != 0
		}
		if !changed {
			return nil
		}
		if err := auth.RecordAgentResource(ctx, tx, item.String()); err != nil {
			return err
		}
		return s.append(ctx, tx, audit.MDMPackageCatalogue{Event: audit.MDMPackageCatalogueReleaseSourceChanged,
			Actor: who.user, Session: who.session, AgentCredential: who.token, AgentUse: session.AgentUseID().UUID,
			Item: item, Configured: source != "", At: now})
	})
}

// ImportSavedRelease fetches the saved HTTPS source on request. The signed
// bundle supplies the version. Admission never approves or promotes it.
func (s *Service) ImportSavedRelease(ctx context.Context, session auth.Session, item uuid.UUID) (Revision, bool, error) {
	who, target, now, err := s.beginAdmission(ctx, session, item, nil)
	if err != nil {
		return Revision{}, false, err
	}
	title, err := reviewedTitle(target)
	if err != nil {
		return Revision{}, false, err
	}
	if title.ReleaseSource != nil {
		return Revision{}, false, ErrConflict
	}
	var source string
	var digest []byte
	if err := s.pool.QueryRow(ctx, `SELECT source_url,expected_sha256 FROM mdm_package_catalogue_release_sources WHERE item_id=$1`, item).Scan(&source, &digest); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			err = ErrConflict
		}
		return Revision{}, false, err
	}
	if _, ok := parseSourceURL(source, false); !ok || (digest != nil && len(digest) != sha256.Size) {
		return Revision{}, false, ErrInvalid
	}
	var expected *[sha256.Size]byte
	if digest != nil {
		expected = (*[sha256.Size]byte)(digest)
	}
	if !s.acquireImport() {
		return Revision{}, false, ErrImportBusy
	}
	defer s.releaseImport()
	revision, created, err := s.fetchAndAdmit(ctx, who, item, target, now, s.sourceClient(), source, expected, nil, sourcePackageOrZIP)
	s.recordStageCheck(ctx, who, item, "", source, now, revision, err)
	return revision, created, err
}

type releaseAttempt struct {
	item                        uuid.UUID
	title, source               string
	attemptedAt, checkedAt      time.Time
	version, reason, revisionID string
}

func (c releaseAttempt) record(ctx context.Context, tx pgx.Tx, who *actor) error {
	trigger, status := "scheduled", "observed"
	var user any
	if who != nil {
		trigger, user = "manual", who.user
	}
	if c.reason != "" {
		status = "failed"
	}
	_, err := tx.Exec(ctx, `INSERT INTO mdm_package_catalogue_release_checks
 (id,item_id,title_id,source_url,trigger_kind,checked_by_user_id,attempted_at,status,checked_at,reason,observed_version,staged_revision_id)
 VALUES ($1,$2,NULLIF($3,''),$4,$5,$6,$7,$8,$9,NULLIF($10,''),NULLIF($11,''),NULLIF($12,'')::uuid)`,
		uuid.New(), pgconv.ZeroToNullUUID(c.item), c.title, c.source, trigger, user, c.attemptedAt, status, c.checkedAt, c.reason, c.version, c.revisionID)
	return err
}

func (s *Service) recordManualRelease(ctx context.Context, tx pgx.Tx, who actor, c releaseAttempt) error {
	if err := c.record(ctx, tx, &who); err != nil {
		return err
	}
	status := "observed"
	if c.reason != "" {
		status = "failed"
	}
	var use uuid.UUID
	if who.agent != nil {
		use = who.agent.AgentUseID().UUID
	}
	return s.append(ctx, tx, audit.MDMPackageCatalogue{Event: audit.MDMPackageCatalogueReleaseChecked,
		Actor: who.user, Session: who.session, AgentCredential: who.token, AgentUse: use,
		Item: c.item, Status: status, Reason: c.reason, At: c.checkedAt})
}

func (s *Service) recordStageCheck(ctx context.Context, who actor, item uuid.UUID, title, source string, start time.Time, revision Revision, admitErr error) {
	check := releaseAttempt{item: item, title: title, source: source, attemptedAt: start, checkedAt: time.Now().UTC(), version: revision.TargetVersion, revisionID: revision.ID}
	if admitErr != nil {
		var refused RefusedError
		if !errors.Is(admitErr, ErrSourceUnavailable) && !errors.As(admitErr, &refused) {
			return
		}
		// The admission audit carries the specific verifier refusal. The
		// check history only promises a closed, safe source outcome.
		check.reason = refusalSourceUnavailable
	}
	if err := storepkg.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := who.requireSoftware(ctx, tx); err != nil {
			return err
		}
		return s.recordManualRelease(ctx, tx, who, check)
	}); err != nil {
		// A missing history write cannot undo or hide a committed admission.
		obs.Logger(ctx).WarnContext(ctx, "catalogue staging check not recorded")
	}
}
