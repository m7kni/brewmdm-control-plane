package softwareupdate

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ReadCurrentMacOSCatalogue returns the macOS releases of the snapshot the
// daily poller last accepted and that snapshot's identifier, by the rule the
// enforce-latest reads use: only when the latest reserved poll succeeded. An
// absent, failed-since or unparseable snapshot is unavailable (false), never an
// error; a database failure is an error.
func ReadCurrentMacOSCatalogue(ctx context.Context, tx pgx.Tx) (Catalogue, uuid.UUID, bool, error) {
	if tx == nil {
		return Catalogue{}, uuid.Nil, false, errors.New("catalogue read requires a transaction")
	}
	var id uuid.UUID
	var body []byte
	var lastError *string
	var current bool
	err := tx.QueryRow(ctx, `SELECT snapshot.id,snapshot.body,state.last_error_code,COALESCE(state.last_success_at>=state.last_attempt_at,false) FROM mdm_software_update_catalogue_state state JOIN mdm_software_update_catalogue_snapshots snapshot ON snapshot.id=state.current_snapshot_id WHERE state.singleton`).Scan(&id, &body, &lastError, &current)
	if errors.Is(err, pgx.ErrNoRows) {
		return Catalogue{}, uuid.Nil, false, nil
	}
	if err != nil {
		return Catalogue{}, uuid.Nil, false, err
	}
	if lastError != nil || !current || id == uuid.Nil {
		return Catalogue{}, uuid.Nil, false, nil
	}
	catalogue, parseErr := ParseCatalogue(body)
	if parseErr != nil {
		return Catalogue{}, uuid.Nil, false, nil
	}
	return catalogue, id, true, nil
}

// ADEMinimumTarget names the macOS version an ADE enrolment below the minimum
// must update to: the lowest ordinary (non-supplemental) release, at or above
// minimum, that a public or managed catalogue source offers for this
// software-update device identifier today (UTC). The lowest, not the highest,
// so a Mac is never pushed further than the minimum requires. It reads no
// cohort state. It reports false when no release qualifies or an input is
// missing; a version is never invented.
func ADEMinimumTarget(catalogue Catalogue, deviceID, minimum string, now time.Time) (string, bool) {
	if catalogue.ParserVersion != 1 || deviceID == "" || now.IsZero() {
		return "", false
	}
	if _, err := compareVersions(minimum, "0"); err != nil {
		return "", false
	}
	target := ""
	for _, release := range catalogue.Releases {
		if release.OSFamily != "macOS" || release.ProductVersionExtra != nil || release.PrerequisiteBuild != nil {
			continue
		}
		if order, err := compareVersions(release.ProductVersion, minimum); err != nil || order < 0 {
			continue
		}
		offered := false
		for _, source := range release.Sources {
			if (source.SourceSet == "public" || source.SourceSet == "managed") && witnessAvailable(source, deviceID, now) {
				offered = true
				break
			}
		}
		if !offered {
			continue
		}
		if target == "" {
			target = release.ProductVersion
			continue
		}
		if order, err := compareVersions(release.ProductVersion, target); err == nil && order < 0 {
			target = release.ProductVersion
		}
	}
	return target, target != ""
}
