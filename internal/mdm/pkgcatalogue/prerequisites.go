package pkgcatalogue

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// ErrPrerequisiteCycle means adding the requirement would create a cycle
// among live assignments, including a direct dependency on the same item.
var ErrPrerequisiteCycle = errors.New("package catalogue prerequisite cycle")

// A package names the oldest macOS that it installs on. These refuse an install
// that an administrator or a Mac's user asked for. Each is a conflict with the
// recorded state of the Mac.
var (
	ErrOSBelowMinimum         = fmt.Errorf("%w: the Mac's macOS version is below the package's minimum", ErrConflict)
	ErrOSInventoryUnavailable = fmt.Errorf("%w: the package has a macOS minimum and the Mac's version is not known", ErrConflict)
)

// Reasons for an assignment's waiting-for-prerequisite state.
const (
	PrerequisiteOSInventoryUnavailable  = "os-inventory-unavailable"
	PrerequisiteOSBelowMinimum          = "os-below-minimum"
	PrerequisiteAppInventoryUnavailable = "app-inventory-unavailable"
	PrerequisiteAppNotInstalled         = "app-not-installed"
	PrerequisiteAppScriptUnfinished     = "app-script-unfinished"
)

// PrerequisiteWait describes the first unmet requirement and the inventory
// behind that decision. It does not report a command or consume an attempt.
// ItemID is set for an app; MinimumOSVersion for an OS requirement.
type PrerequisiteWait struct {
	Reason            string     `json:"reason"`
	ItemID            string     `json:"itemId,omitempty"`
	MinimumOSVersion  string     `json:"minimumOsVersion,omitempty"`
	ObservedOSVersion string     `json:"observedOsVersion,omitempty"`
	ObservedAt        *time.Time `json:"observedAt,omitempty"`
}

// CheckPrerequisiteTx refuses a requirement that is part of a cycle among all
// live assignments: group membership can later change which edges overlap. The
// caller holds PrerequisiteLock since before the transaction's snapshot.
func CheckPrerequisiteTx(ctx context.Context, tx pgx.Tx, item, prerequisite uuid.UUID) error {
	var exists, cyclic bool
	err := tx.QueryRow(ctx, `WITH RECURSIVE needed(id) AS (
  SELECT $2::uuid
  UNION
  SELECT a.prerequisite_item_id FROM mdm_package_catalogue_assignments a
  JOIN needed ON a.item_id=needed.id WHERE `+effectiveAssignmentSQL+` AND a.prerequisite_item_id IS NOT NULL
)
SELECT EXISTS(SELECT 1 FROM mdm_package_catalogue_items WHERE id=$2 AND delivery_route <> 'definitions'),
 EXISTS(SELECT 1 FROM needed WHERE id=$1)`, item, prerequisite).Scan(&exists, &cyclic)
	switch {
	case err != nil:
		return err
	case !exists:
		return ErrNotFound
	case cyclic:
		return ErrPrerequisiteCycle
	default:
		return nil
	}
}

type installPrerequisites struct {
	minimumOSVersion string
	apps             []requiredApp
	missingApp       string
}

type requiredApp struct{ itemID, bundle string }

// Covering assignments are conjunctive. An unconditional assignment for the
// same revision does not override a requirement on another covering target. The
// macOS minimum that the selected package names itself counts as one more.
func assignmentPrerequisites(ctx context.Context, tx pgx.Tx, desired *desiredRevision, assignments []uuid.UUID, limits Limits) (installPrerequisites, error) {
	var revision *uuid.UUID
	if desired != nil {
		revision = &desired.id
	}
	rows, err := tx.Query(ctx, `SELECT a.prerequisite_item_id::text AS prerequisite, i.target_bundle_identifier, a.minimum_os_version
 FROM mdm_package_catalogue_assignments a LEFT JOIN mdm_package_catalogue_items i ON i.id=a.prerequisite_item_id
 WHERE a.id=ANY($1::uuid[]) AND `+effectiveAssignmentSQL+` AND (a.prerequisite_item_id IS NOT NULL OR a.minimum_os_version IS NOT NULL)
 UNION SELECT NULL, NULL, r.minimum_macos FROM mdm_package_catalogue_revisions r WHERE r.id=$2::uuid AND r.minimum_macos IS NOT NULL
 ORDER BY prerequisite, minimum_os_version`, assignments, revision)
	if err != nil {
		return installPrerequisites{}, err
	}
	defer rows.Close()
	var out installPrerequisites
	var lastApp string
	for rows.Next() {
		var item, bundle, minimum *string
		if err := rows.Scan(&item, &bundle, &minimum); err != nil {
			return installPrerequisites{}, err
		}
		if minimum != nil && (out.minimumOSVersion == "" || observation.CompareAssignmentVersions(*minimum, out.minimumOSVersion, limits) == 1) {
			out.minimumOSVersion = *minimum
		}
		if item != nil && *item != lastApp {
			// Older assignments could name definition files. They have
			// no app bundle that inventory could ever confirm.
			if bundle == nil {
				if out.missingApp == "" {
					out.missingApp = *item
				}
				continue
			}
			lastApp = *item
			out.apps = append(out.apps, requiredApp{itemID: *item, bundle: *bundle})
		}
	}
	return out, rows.Err()
}

// packageMinimumWait reports why the Mac cannot take the revision yet, from the
// minimum that the package itself names. Nil means that it can.
func packageMinimumWait(ctx context.Context, tx pgx.Tx, revision, enrolment uuid.UUID, now time.Time, limits Limits) (*PrerequisiteWait, error) {
	needs, err := assignmentPrerequisites(ctx, tx, &desiredRevision{id: revision}, nil, limits)
	if err != nil {
		return nil, err
	}
	return needs.waiting(ctx, tx, enrolment, now, limits)
}

// requirePackageMinimum refuses an install that no assignment is waiting to
// repeat, so the person who asked is told now.
func requirePackageMinimum(ctx context.Context, tx pgx.Tx, revision, enrolment uuid.UUID) error {
	limits, err := LimitsV1()
	if err != nil {
		return err
	}
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	wait, err := packageMinimumWait(ctx, tx, revision, enrolment, now, limits)
	switch {
	case err != nil:
		return err
	case wait == nil:
		return nil
	case wait.Reason == PrerequisiteOSBelowMinimum:
		return ErrOSBelowMinimum
	default:
		return ErrOSInventoryUnavailable
	}
}

func (p installPrerequisites) waiting(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, now time.Time, limits Limits) (*PrerequisiteWait, error) {
	if p.missingApp != "" {
		return &PrerequisiteWait{Reason: PrerequisiteAppNotInstalled, ItemID: p.missingApp}, nil
	}
	if p.minimumOSVersion != "" {
		_, seen, err := validationtarget.ReadWithOSObservation(ctx, tx, enrolment)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return nil, err
		}
		wait := PrerequisiteWait{Reason: PrerequisiteOSInventoryUnavailable, MinimumOSVersion: p.minimumOSVersion}
		if seen == nil || seen.ObservedAt.After(now) {
			return &wait, nil
		}
		switch observation.CompareAssignmentVersions(seen.Value, p.minimumOSVersion, limits) {
		case 0, 1:
			// A current-generation OS observation satisfies the minimum.
		case -1:
			at := seen.ObservedAt.UTC()
			wait.Reason, wait.ObservedOSVersion, wait.ObservedAt = PrerequisiteOSBelowMinimum, seen.Value, &at
			return &wait, nil
		default:
			return &wait, nil
		}
	}
	if len(p.apps) == 0 {
		return nil, nil
	}
	// Use the latest complete, authenticated InstalledApplicationList for
	// this enrolment. An incomplete newer answer must not revive an older one.
	var raw []byte
	var at time.Time
	err := tx.QueryRow(ctx, `SELECT CASE WHEN octet_length(proof.raw_payload)<=$2 THEN proof.raw_payload END, proof.received_at`+
		observation.CurrentStandingInventory+` WHERE proof.enrolment_id=$1 ORDER BY proof.received_at DESC, proof.queue_id DESC LIMIT 1`,
		enrolment, limits.SweepInventoryBytes).Scan(&raw, &at)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	at = at.UTC()
	var installed map[string]bool
	if err == nil && raw != nil && !at.After(now) && !at.Before(now.Add(-limits.InventoryFreshness)) {
		installed = observation.SettledInstalledBundles(raw)
	}
	for _, app := range p.apps {
		settled, present := installed[app.bundle]
		switch {
		case settled:
			if removing, err := uninstallOpen(ctx, tx, app.itemID, enrolment); err != nil {
				return nil, err
			} else if removing {
				return &PrerequisiteWait{Reason: PrerequisiteAppInventoryUnavailable, ItemID: app.itemID, ObservedAt: &at}, nil
			}
			unfinished, err := postinstallUnfinished(ctx, tx, app, enrolment, raw, at, now, limits)
			if err != nil {
				return nil, err
			}
			if unfinished {
				return &PrerequisiteWait{Reason: PrerequisiteAppScriptUnfinished, ItemID: app.itemID, ObservedAt: &at}, nil
			}
		case installed == nil:
			wait := &PrerequisiteWait{Reason: PrerequisiteAppInventoryUnavailable, ItemID: app.itemID}
			if !at.IsZero() && !at.After(now) {
				wait.ObservedAt = &at
			}
			return wait, nil
		case present:
			return &PrerequisiteWait{Reason: PrerequisiteAppInventoryUnavailable, ItemID: app.itemID, ObservedAt: &at}, nil
		default:
			return &PrerequisiteWait{Reason: PrerequisiteAppNotInstalled, ItemID: app.itemID, ObservedAt: &at}, nil
		}
	}
	return nil, nil
}

// postinstallUnfinished reports that a required app still waits for its post-install
// script, by the rule that starts the script. raw is the app list from at.
func postinstallUnfinished(ctx context.Context, tx pgx.Tx, app requiredApp, enrolment uuid.UUID, raw []byte, at, now time.Time, limits Limits) (bool, error) {
	id, err := uuid.Parse(app.itemID)
	if err != nil {
		return false, err
	}
	item, err := loadCatalogueItem(ctx, tx, id, false)
	if err != nil {
		return false, err
	}
	known, err := item.macReleasesTx(ctx, tx, "", enrolment, at)
	if err != nil {
		return false, err
	}
	seen := Observation{ObservedAt: &at}
	var version string
	if seen.State, version, _ = observation.ObserveAssignmentApplication(raw, item.bundle, item.versionField, limits.ObservedVersionBytes, known...); seen.State == "reported" {
		seen.Version, seen.builds = &version, observation.SharedBuilds(version, known)
	}
	steps, err := readScriptSteps(ctx, tx, id, enrolment, pgtype.UUID{}, now, limits.SweepHistoryRows)
	if err != nil {
		return false, err
	}
	debt, err := readPostinstallDebt(ctx, tx, id, enrolment, seen, steps, now, limits)
	if err != nil || debt == nil {
		return false, err
	}
	if debt.asked {
		// The ask runs it, then an assignment. Without one a person can ask again, until
		// another route owns the app.
		held, err := nativeDeliveryHeld(ctx, tx, enrolment, item.bundle)
		return !held, err
	}
	// A script that nothing will run does not hold others back: nothing assigns the app
	// any more, or another route owns it.
	assignments, err := standingAssignments(ctx, tx, id, enrolment)
	if err != nil || len(assignments) == 0 {
		return false, err
	}
	wanted, _, err := decideAssignments(ctx, tx, item, enrolment, assignments, now, limits, true)
	if err != nil {
		return false, err
	}
	switch wanted.decision.state {
	case StateNoRevision, StateIneligible:
		return false, nil
	case StateVerified, StateNewerInstalled:
		// No package comes any more, so only the script of the wanted version still runs.
		return wanted.desired.id == debt.revision, nil
	}
	return true, nil
}
