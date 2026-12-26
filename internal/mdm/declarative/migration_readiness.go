package declarative

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// appManagedDeclarationType is the declaration an assigned managed app travels
// in. Apple reports its install under the declaration identifier only.
const appManagedDeclarationType = "com.apple.configuration.app.managed"

// updateMigrationDeclarationEvidence runs under the same target lock as the
// release decision. An accepted item error or replacement withdraws evidence;
// only an eligible first receipt can replace it. Unrelated changes and exact
// last-applied replays do not advance it. This cursor belongs to the pending
// migration, not the ordinary status projection.
func updateMigrationDeclarationEvidence(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, receipt *StatusReceipt, projection StatusProjection) error {
	if receipt.generation == uuid.Nil || receipt.classification == "last-applied-replay" ||
		!projection.touchesMigrationDeclarations {
		return nil
	}
	var report *uuid.UUID
	if receipt.EligibleFor(tx, scope, receipt.enrolment) {
		report = &receipt.report
	}
	_, err := tx.Exec(ctx, `UPDATE mdm_ade_managed_migrations SET declaration_receipt_id=$3
		WHERE enrolment_id=$1 AND authentication_generation=$2 AND released_at IS NULL
		  AND declaration_receipt_id IS DISTINCT FROM $3`, receipt.enrolment, receipt.generation, report)
	return err
}

// MigrationDeclarationsInstalled reads the target's assigned declarations under
// the caller's target enrolment lock, which also serialises status ingestion
// and assignment. The caller must establish that effective assignments have
// been evaluated before relying on an empty result.
//
// An assigned managed app is ready when the device's current
// app.managed.list reports it installed and managed under the assigned
// declaration identifier. Apple reports no revision for an app, so the
// revision is not checked: a later update corrects an older one. Every other
// assigned declaration must be active, valid and at its assigned revision in
// the first complete declaration report of this migration.
func MigrationDeclarationsInstalled(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (bool, error) {
	queries := mdmdb.New(tx)
	id := pgconv.ZeroToNullUUID(enrolment)
	rows, err := queries.GetMDMDeclarativeManifest(ctx, id)
	if err != nil {
		return false, err
	}
	rows = withoutReservedRows(rows)
	if len(rows) == 0 {
		return true, nil
	}
	basis, err := readServedEligibility(ctx, queries, id)
	if errors.Is(err, errEligibilityUnavailable) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	eligible, err := basis.judgeAssigned(ctx, queries, id, rows)
	if errors.Is(err, errEligibilityUnavailable) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	// Serving filters what this client can receive, not what's required for
	// release. Every assigned revision must be judgeable and eligible before
	// status can prove it installed. Only the empty assignment above is known empty.
	if len(eligible) != len(rows) {
		return false, nil
	}
	// An app that is missing, still installing, failed or reported under a
	// different declaration holds the release until the timeout.
	others := make([]mdmdb.GetMDMDeclarativeManifestRow, 0, len(rows))
	for _, row := range rows {
		if row.DeclarationType != appManagedDeclarationType {
			others = append(others, row)
			continue
		}
		managed, err := appManagedUnderDeclaration(ctx, tx, enrolment, row.Identifier)
		if err != nil || !managed {
			return false, err
		}
	}
	if len(others) == 0 {
		return true, nil
	}
	var raw []byte
	err = tx.QueryRow(ctx, `SELECT r.declarations
		FROM mdm_ade_managed_migrations m
		JOIN mdm_enrolments e ON e.id=m.enrolment_id
		JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
		JOIN mdm_c2_status_first_receipts r ON r.report_id=m.declaration_receipt_id
		 AND r.enrolment_id=e.id AND r.device_channel_id=d.device_channel_id
		 AND r.authentication_generation=m.authentication_generation
		WHERE m.enrolment_id=$1 AND m.authentication_generation=d.authentication_generation
		 AND m.released_at IS NULL AND e.enabled AND NOT e.checked_out AND r.disposition='complete'`, enrolment).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var observed map[string][]statusDeclarationEntry
	if json.Unmarshal(raw, &observed) != nil {
		return false, nil
	}
	for _, row := range others {
		category := row.DeclarationClass
		if category != "management" {
			category += "s"
		}
		if !migrationDeclarationActive(observed[category], row.Identifier, row.ServerToken) {
			return false, nil
		}
	}
	return true, nil
}

// appManagedUnderDeclaration reads the device's current app.managed.list. The
// declaration identifier is the only key Apple reports, so every entry that
// names it must be managed, and at least one must. Facts from an earlier
// authentication generation are not current, and a list the device reported
// an error for is not usable until it is reported again.
func appManagedUnderDeclaration(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, declaration string) (bool, error) {
	// An item error withdraws the list while its raw facts are retained, so
	// the typed item decides whether the list is usable at all.
	typed, err := statusfacts.ReadEnrolment(ctx, tx, enrolment)
	if err != nil {
		return false, err
	}
	for _, item := range typed.Items {
		if item.StatusItem == "app.managed.list" && item.State == "invalid" {
			return false, nil
		}
	}
	var managed bool
	err = tx.QueryRow(ctx, `SELECT COALESCE(bool_or(COALESCE(f.value->>'state','')='managed'),false)
		AND COALESCE(bool_and(COALESCE(f.value->>'state','')='managed'),false)
		FROM mdm_declaration_status_facts f
		WHERE f.enrolment_id=$1 AND f.status_item='app.managed.list'
		  AND f.value->>'declaration-identifier'=$2 AND `+statusfacts.CurrentGenerationFactPredicate("f"), enrolment, declaration).Scan(&managed)
	return managed, err
}

func migrationDeclarationActive(entries []statusDeclarationEntry, identifier, token string) bool {
	found := false
	for _, entry := range entries {
		if entry.Identifier != identifier {
			continue
		}
		if found || token == "" || entry.Token != token || !entry.Active || entry.Valid != "valid" {
			return false
		}
		for _, reason := range entry.Reasons {
			if strings.HasPrefix(reason.Code, "Error.") || strings.HasPrefix(reason.Code, "Info.NotReferencedBy") {
				return false
			}
		}
		found = true
	}
	return found
}
