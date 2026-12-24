package declarative

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

const interactiveProfile = "com.apple.configuration.legacy.interactive"

// PublishProfileTx keeps the bytes with the profile owner and requires raw to
// be validator-approved unsigned XML when asset is true. Both forms use the
// profile owner's authenticated URL and immutable bytes.
func (engine *PostgresEngine) PublishProfileTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, request SaveRequest, url, name string, raw []byte, asset, layer bool) (uuid.UUID, error) {
	if len(request.EnrolmentIDs) != 1 || (layer && name != "") || (request.DeclarationType == interactiveProfile) != (name != "") {
		return uuid.Nil, ErrProfileRouteDeclarationReserved
	}
	if err := scope.Require(tx, request.EnrolmentIDs); err != nil {
		return uuid.Nil, err
	}
	fields := map[string]string{}
	if name != "" {
		fields["VisibleName"] = name
	}
	identifier := request.Identifier + ".asset"
	if asset {
		digest := sha256.Sum256(raw)
		payload, err := json.Marshal(map[string]any{"Authentication": map[string]string{"Type": "MDM"}, "Reference": map[string]any{"DataURL": url, "ContentType": "application/xml", "Size": len(raw), "Hash-SHA-256": hex.EncodeToString(digest[:])}})
		if err != nil {
			return uuid.Nil, err
		}
		var affected []pgtype.UUID
		file := SaveRequest{DeclarationClass: "asset", DeclarationType: dataAssetType, Identifier: identifier, Payload: payload, EnrolmentIDs: request.EnrolmentIDs, deferredManifests: &affected}
		err = tx.QueryRow(ctx, `SELECT id FROM mdm_declarations WHERE identifier=$1 AND origin='profile_route' FOR UPDATE`, identifier).Scan(&file.DeclarationID)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return uuid.Nil, err
		}
		if _, err = engine.saveTxWithOrigin(ctx, tx, file, "profile_route", scope); err != nil {
			return uuid.Nil, err
		}
		fields["ProfileAssetReference"] = identifier
	} else {
		if err := detachProfileAsset(ctx, tx, request.EnrolmentIDs[0], request.Identifier); err != nil {
			return uuid.Nil, err
		}
		fields["ProfileURL"] = url
	}
	payload, err := json.Marshal(fields)
	if err != nil {
		return uuid.Nil, err
	}
	request.Payload = payload
	if layer {
		return engine.StoreLayerProfileRouteLegacyTx(ctx, tx, scope, request)
	}
	return engine.SaveProfileRouteLegacyTx(ctx, tx, scope, request)
}

func detachProfileAsset(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, configuration string) error {
	_, err := tx.Exec(ctx, `DELETE FROM mdm_declaration_assignments a USING mdm_declarations d WHERE a.declaration_id=d.id AND a.enrolment_id=$1 AND d.identifier=$2 AND d.origin='profile_route' AND d.declaration_type='com.apple.asset.data'`, enrolment, configuration+".asset")
	return err
}
