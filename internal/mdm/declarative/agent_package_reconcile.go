package declarative

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// ReconcileAgentPackageInstallBehavior revises every agent-package
// configuration whose current revision omits InstallBehavior.Install (written
// before the producer set it Required) so it requests an automatic install. It
// goes through the normal save path, so each assigned Mac's manifest and
// declarations token are recomputed and the new token reaches it on its next
// sync. A revision that states Install itself, optional or required, is left
// alone, as is any declaration of another origin (catalogue items stay
// optional). Every other payload key is preserved. It returns how many
// declarations it revised. An enrolment that no longer has DDM enabled is
// skipped, and a declaration that no longer validates is logged and skipped.
func (engine *PostgresEngine) ReconcileAgentPackageInstallBehavior(ctx context.Context) (int, error) {
	if engine == nil || engine.pool == nil {
		return 0, errors.New("declarative store is unavailable")
	}
	after := uuid.Nil
	revised := 0
	for {
		rows, err := engine.pool.Query(ctx, `SELECT declaration.id FROM mdm_declarations declaration
 JOIN mdm_declaration_revisions revision ON revision.id=declaration.current_revision_id
 JOIN mdm_agent_package_deliveries delivery ON delivery.declaration_id=declaration.id AND delivery.route='declaration'
 JOIN mdm_declaration_assignments assignment ON assignment.declaration_id=declaration.id AND assignment.enrolment_id=delivery.enrolment_id
 JOIN mdm_enrolments enrolment ON enrolment.id=assignment.enrolment_id
 JOIN mdm_devices device ON device.device_channel_id=enrolment.device_channel_id AND device.authentication_generation=delivery.authentication_generation
 WHERE declaration.origin='agent_package' AND declaration.declaration_type='com.apple.configuration.package'
 AND enrolment.enabled AND NOT enrolment.checked_out AND enrolment.user_channel_id IS NULL
 AND revision.payload #>> '{InstallBehavior,Install}' IS NULL AND declaration.id>$1
 ORDER BY declaration.id LIMIT 100`, after)
		if err != nil {
			return revised, err
		}
		var ids []uuid.UUID
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return revised, err
			}
			ids = append(ids, id)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return revised, err
		}
		if len(ids) == 0 {
			return revised, nil
		}
		for _, id := range ids {
			after = id
			changed, err := engine.reviseAgentPackageInstall(ctx, id)
			if err != nil {
				if ctx.Err() != nil {
					return revised, ctx.Err()
				}
				obs.Logger(ctx).WarnContext(ctx, "agent package install behaviour revision skipped")
				continue
			}
			if changed {
				revised++
			}
		}
	}
}

func (engine *PostgresEngine) reviseAgentPackageInstall(ctx context.Context, id uuid.UUID) (bool, error) {
	changed := false
	err := storepkg.WithTx(ctx, engine.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		request := SaveRequest{DeclarationID: id, DeclarationType: "com.apple.configuration.package", agentPackageRevision: true}
		scope, err := lockSaveTargetScope(ctx, tx, request)
		if err != nil {
			return err
		}
		var identifier, manifestURL string
		var current []byte
		var enrolled uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT declaration.identifier, revision.payload, enrolment.id, delivery.manifest_url FROM mdm_declarations declaration
 JOIN mdm_declaration_revisions revision ON revision.id=declaration.current_revision_id
 JOIN mdm_agent_package_deliveries delivery ON delivery.declaration_id=declaration.id AND delivery.route='declaration'
 JOIN mdm_declaration_assignments assignment ON assignment.declaration_id=declaration.id AND assignment.enrolment_id=delivery.enrolment_id
 JOIN mdm_enrolments enrolment ON enrolment.id=assignment.enrolment_id
 JOIN mdm_devices device ON device.device_channel_id=enrolment.device_channel_id AND device.authentication_generation=delivery.authentication_generation
 WHERE declaration.id=$1 AND declaration.origin='agent_package' AND declaration.declaration_type='com.apple.configuration.package'
 AND enrolment.enabled AND NOT enrolment.checked_out AND enrolment.user_channel_id IS NULL`, id).Scan(&identifier, &current, &enrolled, &manifestURL); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			return err
		}
		if err := scope.Require(tx, []uuid.UUID{enrolled}); err != nil {
			return err
		}
		queries := mdmdb.New(tx)
		// Like initial delivery and serving, revising an offer to an automatic
		// install requires DDM to be enabled for this enrolment.
		if _, err := queries.GetMDMEnrolmentDeclarativeState(ctx, pgconv.ZeroToNullUUID(enrolled)); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			return err
		}
		var payload map[string]any
		if err := json.Unmarshal(current, &payload); err != nil || payload == nil || payload["ManifestURL"] != manifestURL {
			return errDeclarationValidation
		}
		behaviour := map[string]any{}
		if existing, present := payload["InstallBehavior"]; present {
			object, ok := existing.(map[string]any)
			if !ok {
				return errDeclarationValidation
			}
			if _, stated := object["Install"]; stated {
				return nil
			}
			behaviour = object
		}
		behaviour["Install"] = agentPackageInstallRequired
		payload["InstallBehavior"] = behaviour
		revised, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		request.DeclarationClass, request.Identifier, request.Payload = "configuration", identifier, revised
		var affected []pgtype.UUID
		request.deferredManifests = &affected
		if _, err := engine.saveTxWithOrigin(ctx, tx, request, "agent_package", scope); err != nil {
			return err
		}
		for _, enrolmentID := range affected {
			if enrolmentID != pgconv.ZeroToNullUUID(enrolled) {
				return ErrAgentPackageReserved
			}
			if err := engine.finishPackagePairManifest(ctx, queries, enrolmentID, identifier, ErrAgentPackageReserved); err != nil {
				return err
			}
		}
		changed = true
		return nil
	})
	return changed, err
}
