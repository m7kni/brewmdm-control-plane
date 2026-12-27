package profiles

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
)

// UploadInteractive offers a profile to a single device. A layer must never
// turn this choice into an automatic install.
func (service *Service) UploadInteractive(ctx context.Context, session auth.Session, enrolmentID string, raw []byte, key, name string) (Delivery, error) {
	if service == nil || service.validator == nil || name == "" || !declarative.ValidOperatorDisplayName(name) {
		return Delivery{}, ErrInvalidDelivery
	}
	store, ok := service.store.(*PostgresStore)
	if !ok {
		return Delivery{}, ErrInvalidDelivery
	}
	if err := validateRawUpload(service.validator, raw); err != nil {
		return Delivery{}, err
	}
	command := uuid.NewString()
	payload, err := installProfileCommand(command, raw)
	if err != nil {
		return Delivery{}, err
	}
	return store.storeProfile(ctx, session, service.validator, raw, enrolmentID, command, payload, key, "raw_upload", "upload", name)
}

// Only a Mac's observed command installation pins the layer. An iPhone or
// iPad can take up declarative delivery when it reports capabilities after
// enrolment. Use the same canonical platform as the route selector.
const commandOwnedLayer = `(a.owner='layer' AND a.effective_profile_id IS NOT NULL AND a.effective_route IS NOT DISTINCT FROM 'imperative'
 AND EXISTS (SELECT 1 FROM mdm_enrolment_validation_target target WHERE target.enrolment_id=a.enrolment_id AND target.platform='macos'))`

func loadPresentation(ctx context.Context, tx pgx.Tx, id uuid.UUID, input *RouteInputs) error {
	return tx.QueryRow(ctx, `SELECT COALESCE(a.visible_name,''),a.owner='patcher',`+commandOwnedLayer+` FROM mdm_profile_assignments a
 JOIN mdm_profile_intent_receipts r ON r.id=a.authority_receipt_id AND r.assignment_id=a.id AND r.generation=a.generation
 AND r.presentation=a.presentation AND r.visible_name IS NOT DISTINCT FROM a.visible_name WHERE a.id=$1`, id).Scan(&input.VisibleName, &input.ImperativeOnly, &input.commandOwnedLayer)
}

func (store *PostgresStore) publishProfile(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolment, assignment, profile, current uuid.UUID, input RouteInputs, raw []byte, layer bool) (uuid.UUID, error) {
	engine := declarative.NewPostgresEngine(store.pool, false).WithStatusSubscriptionsEnabled(store.routing.DDMStatusSubscriptionsEnabled)
	identifier := "com.brewmdm.profile." + assignment.String()
	if input.VisibleName != "" {
		identifier += ".interactive"
	}
	return engine.PublishProfileTx(ctx, tx, scope, declarative.SaveRequest{DeclarationID: current, DeclarationClass: "configuration", DeclarationType: input.configurationType(), Identifier: identifier, EnrolmentIDs: []uuid.UUID{enrolment}}, store.routing.ProfileOrigin+"/mdm/v1/profiles/"+profile.String(), input.VisibleName, raw, input.profileAsset(), layer)
}

const insertProfileRouteAction = `INSERT INTO mdm_profile_route_actions(id,assignment_id,generation,action,profile_id,declaration_id,declaration_server_token,asset_server_token,state)
VALUES($1,$2,$3,$4,$5,$6,
 (SELECT r.server_token FROM mdm_declarations d JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id WHERE d.id=$6),
 (SELECT ar.server_token FROM mdm_declarations d JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id
 JOIN mdm_declarations asset ON asset.identifier=r.payload->>'ProfileAssetReference' AND asset.origin='profile_route'
 JOIN mdm_declaration_revisions ar ON ar.id=asset.current_revision_id WHERE d.id=$6),'pending')`

func profileTransportChanged(ctx context.Context, tx pgx.Tx, declaration uuid.UUID, input RouteInputs) (bool, error) {
	var asset bool
	err := tx.QueryRow(ctx, `SELECT r.payload ? 'ProfileAssetReference' FROM mdm_declarations d JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id WHERE d.id=$1`, declaration).Scan(&asset)
	return asset != input.profileAsset(), err
}
