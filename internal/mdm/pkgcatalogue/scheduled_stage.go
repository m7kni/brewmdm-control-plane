package pkgcatalogue

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/titles"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// Metadata is useful independently of staging. Keep its successful observation
// even if the installer is unavailable or verification fails.
func (s *Service) stageScheduled(ctx context.Context, title titles.Title, candidate curatedRelease, check releaseAttempt) error {
	if !s.admissionEnabled() {
		return nil
	}
	var target itemTarget
	var now time.Time
	var who actor
	err := storepkg.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT id FROM mdm_package_catalogue_items
 WHERE installer_identifier=$1 AND curated_title_id=$2 AND curated_authorised_by_user_id IS NOT NULL AND retired_at IS NULL`, title.InstallerIdentifier, check.title).Scan(&check.item)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		state, err := readCuratedState(ctx, tx, check.item)
		if err != nil {
			return err
		}
		if !state.authorisedBy.Valid || state.title != check.title || !state.change.Valid || !state.active.Valid {
			return nil
		}
		who = actor{user: state.authorisedBy.Bytes, scheduled: &curatedAdmission{before: state, check: check}}
		target, now, err = who.lockAdmission(ctx, tx, check.item)
		if errors.Is(err, ErrNotFound) || errors.Is(err, ErrConflict) || errors.Is(err, ErrForbidden) {
			who.scheduled = nil
			return nil
		}
		return err
	})
	if err != nil {
		return err
	}
	if who.scheduled == nil || !s.acquireImport() {
		return nil
	}
	defer s.releaseImport()
	_, _, err = s.fetchCurated(ctx, who, target, now, s.sourceClient(), candidate, who.scheduled)
	if err == nil {
		return nil
	}
	// No session or agent use survives the original policy decision. Attribute
	// even a withdrawal during the download to the exact choice that started it.
	reason := "unsupported"
	var refused RefusedError
	switch {
	case errors.Is(err, ErrSourceUnavailable), errors.Is(err, ErrInvalid), errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		reason = refusalSourceUnavailable
	case errors.As(err, &refused) && refused.Reason == refusalSourceAddress:
		reason = refusalSourceAddress
	case errors.Is(err, ErrConflict), errors.Is(err, ErrForbidden), errors.Is(err, ErrNotFound), errors.As(err, &refused):
		// No raw verifier output or policy details in the release history.
	default:
		return err
	}
	record, cancel := context.WithTimeout(context.WithoutCancel(ctx), releaseMetadataBudget)
	defer cancel()
	return storepkg.WithTx(record, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		at, err := storepkg.DatabaseNow(record, tx)
		if err != nil {
			return err
		}
		return s.recordScheduledStage(record, tx, *who.scheduled, at, uuid.Nil, nil, reason)
	})
}

// lockAdmission preserves interactive authority. A scheduled stage instead
// locks the consenting Owner or Admin and the live item both before fetching and when
// recording verified bytes. Neither lock spans a network request.
func (who actor) lockAdmission(ctx context.Context, tx pgx.Tx, item uuid.UUID) (itemTarget, time.Time, error) {
	if who.scheduled == nil {
		now, err := who.requireSoftware(ctx, tx)
		if err != nil {
			return itemTarget{}, time.Time{}, err
		}
		target, err := loadLiveTarget(ctx, tx, item, true)
		return target, now, err
	}
	principal, err := auth.ResolveActiveUserPrincipal(ctx, tx, who.user, auth.LockShare)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return itemTarget{}, time.Time{}, ErrForbidden
	}
	if err != nil {
		return itemTarget{}, time.Time{}, err
	}
	decision, err := auth.Decide(ctx, tx, auth.Actor{Principal: principal}, auth.Operation{
		Key: "package-catalogue.scheduled-stage", AnyOf: []auth.Requirement{{Presets: authz.AdministrativePresets(), All: []authz.Capability{authz.SoftwareManage}}},
	})
	if err != nil {
		return itemTarget{}, time.Time{}, err
	}
	if decision.Result != auth.Permit {
		return itemTarget{}, time.Time{}, ErrForbidden
	}
	target, err := loadLiveTarget(ctx, tx, item, true)
	if err != nil {
		return itemTarget{}, time.Time{}, err
	}
	if err := who.scheduled.checkStage(ctx, tx, item, target); err != nil {
		return itemTarget{}, time.Time{}, err
	}
	now, err := storepkg.DatabaseNow(ctx, tx)
	return target, now, err
}

func (a curatedAdmission) checkStage(ctx context.Context, tx pgx.Tx, item uuid.UUID, target itemTarget) error {
	state, err := readCuratedState(ctx, tx, item)
	if err != nil {
		return err
	}
	reviewed, err := reviewedTitle(target)
	if err != nil {
		return err
	}
	if item != a.check.item || state != a.before || reviewed.ID != a.check.title || reviewed.ReleaseSource == nil || reviewed.ReleaseSource.DiscoveryURL != a.check.source {
		return ErrConflict
	}
	previous, err := readRevision(ctx, tx, item, "r.id = $2", state.active)
	if err != nil {
		return err
	}
	limits, err := observation.LimitsV1()
	if err != nil {
		return err
	}
	if !previous.Active || previous.Approval == nil || previous.RetiredAt != nil || observation.CompareVersions(a.check.version, previous.TargetVersion, limits) != 1 {
		return ErrConflict
	}
	// Do not fetch the same release every interval, or resurrect a retired one.
	var known bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mdm_package_catalogue_revisions WHERE item_id=$1 AND target_version=$2)`, item, a.check.version).Scan(&known); err != nil {
		return err
	}
	if known {
		return ErrConflict
	}
	return nil
}

func (s *Service) recordScheduledStage(ctx context.Context, tx pgx.Tx, a curatedAdmission, at time.Time, id uuid.UUID, digest []byte, reason string) error {
	check := a.check
	check.attemptedAt, check.checkedAt, check.reason = check.checkedAt, at, reason
	if id != uuid.Nil {
		check.revisionID = id.String()
	} else {
		check.version = ""
	}
	if err := check.record(ctx, tx, nil); err != nil {
		return err
	}
	return s.append(ctx, tx, audit.MDMPackageCatalogue{
		Event: audit.MDMPackageCatalogueScheduledStage, At: at, Item: check.item, Actor: a.before.authorisedBy.Bytes,
		CuratedTitleID: check.title, PolicyChange: a.before.change.Bytes, PreviousRevision: a.before.active.Bytes,
		Revision: id, PackageSHA256: digest, Reason: reason,
	})
}
