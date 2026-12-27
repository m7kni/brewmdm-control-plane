package declarative

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appconfig"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// BindAppConfigurations connects the maintenance sweep to this engine's
// authenticated asset origin without giving the asset listener Library access.
func (engine *PostgresEngine) BindAppConfigurations(queue *mdmcommand.PostgresQueue, envelope *brewcrypto.InstanceDEKManager) {
	queue.WithDeclarativeAppConfigurations(&appconfig.DeclarativeDelivery{Envelope: envelope, Publisher: engine})
}

// PublishAppConfigurationTx changes only the legacy configuration reference.
// The app identifier, install behaviour, licence and activation survive clear.
func (engine *PostgresEngine) PublishAppConfigurationTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, m appconfig.ManagedInstall, content []byte) error {
	if err := scope.Require(tx, []uuid.UUID{m.Enrolment}); err != nil {
		return err
	}
	if engine.hostedAssetCipher == nil || engine.assetOrigin == "" || m.Intent == uuid.Nil {
		return ErrManagedAppUnavailable
	}
	identifier := ManagedAppPrefix + m.Install.String()
	var payload []byte
	err := tx.QueryRow(ctx, `SELECT r.payload FROM mdm_declarations d JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id
 JOIN mdm_declaration_assignments a ON a.declaration_id=d.id AND a.enrolment_id=$1
 JOIN mdm_apps_books_installs i ON i.declaration_id=d.id AND i.enrolment_id=a.enrolment_id AND i.retired_at IS NULL
 WHERE d.id=$2 AND d.identifier=$3 AND r.id=$4 AND i.id=$5 AND d.declaration_type='com.apple.configuration.app.managed'`, m.Enrolment, m.Declaration, identifier, m.Revision, m.Install).Scan(&payload)
	if err != nil {
		return err
	}
	var app map[string]json.RawMessage
	if json.Unmarshal(payload, &app) != nil || app == nil {
		return ErrManagedAppUnavailable
	}
	const key = "LegacyAppConfigAssetReference"
	var old string
	if raw, ok := app[key]; ok && (json.Unmarshal(raw, &old) != nil || !strings.HasPrefix(old, identifier+".config.")) {
		return ErrManagedAppUnavailable
	}
	if old == "" && content == nil {
		return nil
	}
	var affected []pgtype.UUID
	ref := ""
	if content != nil {
		prefix := identifier + ".config." + m.Generation.String() + "." + m.Intent.String() + "."
		if strings.HasPrefix(old, prefix) {
			same, err := engine.sameAppConfiguration(ctx, tx, m.Enrolment, old, content)
			if err != nil || same {
				return err
			}
		}
		// A fresh locator makes an old URL incapable of serving new bytes. The
		// declaration assignment and the reference switch in one transaction.
		ref = prefix + uuid.NewString()
		_, err = engine.saveTx(ctx, tx, SaveRequest{DeclarationClass: "asset", DeclarationType: dataAssetType, Identifier: ref, Payload: []byte(`{"Authentication":{"Type":"MDM"}}`), Asset: &AssetInput{ContentType: "application/plist", Content: content}, EnrolmentIDs: []uuid.UUID{m.Enrolment}, managedApp: true, deferredManifests: &affected}, scope)
		if err != nil {
			return err
		}
		app[key], err = json.Marshal(ref)
		if err != nil {
			return err
		}
	} else {
		delete(app, key)
	}
	payload, err = json.Marshal(app)
	if err != nil {
		return err
	}
	if _, err = engine.saveTx(ctx, tx, SaveRequest{DeclarationID: m.Declaration, DeclarationClass: "configuration", DeclarationType: managedAppDeclarationType, Identifier: identifier, Payload: payload, managedApp: true, deferredManifests: &affected}, scope); err != nil {
		return err
	}
	if old != "" {
		if _, err := tx.Exec(ctx, `DELETE FROM mdm_declaration_assignments a USING mdm_declarations d WHERE a.declaration_id=d.id AND d.identifier=$1 AND d.declaration_type='com.apple.asset.data' AND a.enrolment_id=$2 AND a.cohort_workload_id IS NULL`, old, m.Enrolment); err != nil {
			return err
		}
	}
	queries := mdmdb.New(tx)
	if err := engine.finishPackagePairManifest(ctx, queries, pgconv.ZeroToNullUUID(m.Enrolment), identifier, ErrManagedAppUnavailable); err != nil {
		return err
	}
	manifest, err := queries.GetMDMEnrolmentDeclarationManifest(ctx, pgconv.ZeroToNullUUID(m.Enrolment))
	if err != nil {
		return err
	}
	var listed Manifest
	if json.Unmarshal(manifest.Manifest, &listed) != nil || ref != "" && !hasManifestItem(listed.Declarations.Assets, ref) || old != "" && hasManifestItem(listed.Declarations.Assets, old) {
		return ErrManagedAppUnavailable
	}
	return nil
}

func (engine *PostgresEngine) sameAppConfiguration(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, ref string, content []byte) (bool, error) {
	var id uuid.UUID
	var version int32
	var packed []byte
	err := tx.QueryRow(ctx, `SELECT d.id,s.content_key_version,s.content FROM mdm_declarations d JOIN mdm_declaration_assets s ON s.declaration_id=d.id
 JOIN mdm_declaration_assignments a ON a.declaration_id=d.id WHERE d.identifier=$1 AND a.enrolment_id=$2 AND s.content_type='application/plist' AND s.content_key_version IS NOT NULL`, ref, enrolment).Scan(&id, &version, &packed)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	previous, err := engine.hostedAssetCipher.Open(id, "application/plist", version, packed)
	if err != nil {
		return false, err
	}
	defer clear(previous)
	return bytes.Equal(previous, content), nil
}
