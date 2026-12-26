package declarative

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// InvalidateCheckedOutLayerProfilesTx forgets a checked-out device enrolment's
// effective layer deliveries and withdraws their declaration pairs. Server-side
// release or re-entry alone cannot establish on-device absence. The caller holds
// scope for enrolmentID and has already marked the enrolment checked out.
func InvalidateCheckedOutLayerProfilesTx(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, enrolmentID uuid.UUID) error {
	return invalidateCheckedOutLayerProfilesTx(ctx, tx, scope, enrolmentID, false)
}

// ConfirmLayerProfilesAbsentAfterCheckOutTx also records absence when a signed
// device CheckOut has succeeded in the same transaction. Neither path changes
// the standing intent, operator declarations or status subscriptions.
func ConfirmLayerProfilesAbsentAfterCheckOutTx(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, enrolmentID uuid.UUID) error {
	return invalidateCheckedOutLayerProfilesTx(ctx, tx, scope, enrolmentID, true)
}

func invalidateCheckedOutLayerProfilesTx(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, enrolmentID uuid.UUID, confirmed bool) error {
	if err := scope.Require(tx, []uuid.UUID{enrolmentID}); err != nil {
		return err
	}
	if tx == nil || enrolmentID == uuid.Nil {
		return errors.New("checked-out layer profile invalidation request is invalid")
	}
	rows, err := tx.Query(ctx, `SELECT DISTINCT d.id, d.identifier
FROM mdm_enrolments e
JOIN mdm_profile_assignments a ON a.enrolment_id=e.id
JOIN mdm_declarations d ON d.id=a.profile_declaration_id
WHERE e.id=$1 AND e.checked_out AND NOT e.enabled
  AND e.user_channel_id IS NULL AND e.enrolment_type='device'
  AND a.owner='layer'
  AND d.origin='profile_route'
  AND d.declaration_type='com.apple.configuration.legacy'
ORDER BY d.id`, enrolmentID)
	if err != nil {
		return err
	}
	if err := removeProfileRoutePairsTx(ctx, tx, rows, enrolmentID); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE mdm_profile_assignments a SET effective_profile_id=NULL,effective_route=NULL,profile_declaration_id=NULL,
transition_state=CASE WHEN $2 OR NOT a.desired_present THEN 'absent'
 WHEN a.transition_state IN ('effective','declarative_withdrawal_observation_pending','declarative_withdrawal_pending','removal_verification_pending') THEN
  CASE WHEN a.desired_route='declarative' THEN 'declarative_apply_pending' ELSE 'imperative_install_pending' END
 ELSE a.transition_state END,updated_at=clock_timestamp()
FROM mdm_enrolments e WHERE e.id=$1 AND a.enrolment_id=e.id AND e.checked_out AND NOT e.enabled
AND e.user_channel_id IS NULL AND e.enrolment_type='device' AND a.owner='layer'
AND (a.effective_profile_id IS NOT NULL OR a.effective_route IS NOT NULL OR a.profile_declaration_id IS NOT NULL
 OR a.transition_state IN ('effective','declarative_withdrawal_observation_pending','declarative_withdrawal_pending','removal_verification_pending')
 OR (($2 OR NOT a.desired_present) AND a.transition_state<>'absent'))`, enrolmentID, confirmed)
	return err
}

// removeProfileRoutePairsTx unassigns the profile-route configurations in rows
// (id, identifier), with their activations and assets, and takes them out of
// the stored manifest. It closes rows.
func removeProfileRoutePairsTx(ctx context.Context, tx pgx.Tx, rows pgx.Rows, enrolmentID uuid.UUID) error {
	var configIDs []uuid.UUID
	var activationIdentifiers []string
	removedIdentifiers := map[string]bool{}
	for rows.Next() {
		var id uuid.UUID
		var identifier string
		if err := rows.Scan(&id, &identifier); err != nil {
			rows.Close()
			return err
		}
		configIDs = append(configIDs, id)
		activationIdentifier := ProfileRouteActivationIdentifier(identifier)
		activationIdentifiers = append(activationIdentifiers, activationIdentifier, identifier+".asset")
		removedIdentifiers[identifier+".asset"] = true
		removedIdentifiers[identifier] = true
		removedIdentifiers[activationIdentifier] = true
	}
	err := rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	if len(configIDs) > 0 {
		actRows, err := tx.Query(ctx, `SELECT id
FROM mdm_declarations
WHERE origin='profile_route'
  AND declaration_type IN ('com.apple.activation.simple','com.apple.asset.data')
  AND identifier=ANY($1::text[])
ORDER BY id`, activationIdentifiers)
		if err != nil {
			return err
		}
		var activationIDs []uuid.UUID
		for actRows.Next() {
			var id uuid.UUID
			if err := actRows.Scan(&id); err != nil {
				actRows.Close()
				return err
			}
			activationIDs = append(activationIDs, id)
		}
		err = actRows.Err()
		actRows.Close()
		if err != nil {
			return err
		}
		lockIDs := make([]uuid.UUID, 0, len(configIDs)+len(activationIDs))
		lockIDs = append(lockIDs, configIDs...)
		lockIDs = append(lockIDs, activationIDs...)
		sort.Slice(lockIDs, func(left, right int) bool {
			return bytes.Compare(lockIDs[left][:], lockIDs[right][:]) < 0
		})
		queries := mdmdb.New(tx)
		for i, id := range lockIDs {
			if i > 0 && lockIDs[i-1] == id {
				continue
			}
			if err := queries.LockMDMDeclarationManifest(ctx, pgconv.ZeroToNullUUID(id)); err != nil {
				return err
			}
		}
		if err := lockEnrolmentManifests(ctx, queries, []pgtype.UUID{pgconv.ZeroToNullUUID(enrolmentID)}); err != nil {
			return err
		}
		for _, id := range activationIDs {
			if _, err := queries.DeleteMDMDeclarationAssignment(ctx, mdmdb.DeleteMDMDeclarationAssignmentParams{DeclarationID: pgconv.ZeroToNullUUID(id), EnrolmentID: pgconv.ZeroToNullUUID(enrolmentID)}); err != nil {
				return err
			}
		}
		for _, id := range configIDs {
			if _, err := queries.DeleteMDMDeclarationAssignment(ctx, mdmdb.DeleteMDMDeclarationAssignmentParams{DeclarationID: pgconv.ZeroToNullUUID(id), EnrolmentID: pgconv.ZeroToNullUUID(enrolmentID)}); err != nil {
				return err
			}
		}
		stored, err := queries.GetMDMEnrolmentDeclarationManifest(ctx, pgconv.ZeroToNullUUID(enrolmentID))
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err == nil {
			var current Manifest
			if err := json.Unmarshal(stored.Manifest, &current); err != nil {
				return fmt.Errorf("decode declarative manifest: %w", err)
			}
			updated := BuildManifest(Snapshot{
				Activations:    filterOutManifestItems(current.Declarations.Activations, removedIdentifiers),
				Configurations: filterOutManifestItems(current.Declarations.Configurations, removedIdentifiers),
				Assets:         filterOutManifestItems(current.Declarations.Assets, removedIdentifiers),
				Management:     current.Declarations.Management,
			})
			if updated.DeclarationsToken != stored.DeclarationsToken {
				encoded, err := json.Marshal(updated)
				if err != nil {
					return fmt.Errorf("encode declarative manifest: %w", err)
				}
				if _, err := queries.UpsertMDMEnrolmentDeclarationManifest(ctx, mdmdb.UpsertMDMEnrolmentDeclarationManifestParams{
					EnrolmentID:        pgconv.ZeroToNullUUID(enrolmentID),
					DeclarationsToken:  updated.DeclarationsToken,
					Manifest:           encoded,
					ManifestGeneration: 1,
				}); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func filterOutManifestItems(items []Item, removed map[string]bool) []Item {
	kept := make([]Item, 0, len(items))
	for _, item := range items {
		if !removed[item.Identifier] {
			kept = append(kept, item)
		}
	}
	return kept
}
