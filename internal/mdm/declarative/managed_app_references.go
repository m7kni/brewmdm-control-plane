package declarative

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/builderread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// Only a matching install source contributes values. Overlap is checked across
// the whole store app, as at selection time. A missing or conflicting reference
// invalidates the whole set, never the underlying app or its Library dictionary.
func effectiveAppReferences(ctx context.Context, tx pgx.Tx, enrolment, install uuid.UUID, adam string) (map[string]any, error) {
	rows, err := tx.Query(ctx, `WITH requested AS (
 SELECT k.key kind,v.key name,min(v.value)::uuid asset,count(DISTINCT v.value)=1 consistent
 FROM mdm_apps_books_installs i JOIN mdm_apps_books_group_assignments a ON a.adam_id=i.adam_id AND a.removed_at IS NULL
 CROSS JOIN LATERAL (WITH groups AS (SELECT id,current_revision FROM device_groups WHERE id=a.group_id) `+appconfig.AssignmentMembersSQL+`) m
 CROSS JOIN LATERAL jsonb_each(a.credential_refs) k CROSS JOIN LATERAL jsonb_each_text(k.value) v
 WHERE i.id=$2 AND i.enrolment_id=$1 AND i.adam_id=$3 AND i.retired_at IS NULL AND m.enrolment_id=$1
 GROUP BY k.key,v.key HAVING bool_or((a.unit_id,a.pricing_param)=(i.unit_id,i.pricing_param))
 ) SELECT r.kind,r.name,COALESCE(d.identifier,''),issued.rights_mask
 FROM requested r JOIN mdm_enrolments e ON e.id=$1 AND e.enabled AND NOT e.checked_out AND e.enrolment_type='device' AND e.user_channel_id IS NULL
 JOIN mdm_devices dev ON dev.device_channel_id=e.device_channel_id AND dev.authentication_generation IS NOT NULL
 JOIN mdm_apps_books_installs src ON src.id=$2 AND src.serial_number=dev.serial_number
 JOIN mdm_issued_access_rights issued ON issued.enrolment_id=e.id
 LEFT JOIN mdm_declarations d ON d.id=r.asset AND r.consistent AND `+builderread.OperatorDeclarationSQL()+` AND d.declaration_class='asset'
 AND CASE r.kind WHEN 'password' THEN d.declaration_type='com.apple.asset.credential.userpassword'
 WHEN 'identity' THEN d.declaration_type IN ('com.apple.asset.credential.identity','com.apple.asset.credential.scep','com.apple.asset.credential.acme')
 WHEN 'certificate' THEN d.declaration_type='com.apple.asset.credential.certificate' ELSE false END
 AND EXISTS (SELECT FROM mdm_declaration_assignments a WHERE a.declaration_id=d.id AND a.enrolment_id=e.id AND a.cohort_workload_id IS NULL)
 AND (EXISTS (SELECT FROM mdm_declaration_asset_revisions ar WHERE ar.revision_id=d.current_revision_id AND ar.declaration_id=d.id AND ar.content_key_version IS NOT NULL)
 OR EXISTS (SELECT FROM mdm_declaration_assets a WHERE a.declaration_id=d.id AND a.content_key_version IS NOT NULL))
 WHERE (`+statusfacts.CurrentCapabilitiesExpression("e")+`) @> '{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.app.managed"],"activations":["com.apple.activation.simple"]}}}'::jsonb
 ORDER BY r.kind,r.name COLLATE "C"`, enrolment, install, adam)
	if err != nil {
		return nil, err
	}
	type reference struct {
		Kind, Name, Asset string
		Rights            int64
	}
	refs, err := pgx.CollectRows(rows, pgx.RowToStructByPos[reference])
	if err != nil || len(refs) == 0 {
		return nil, err
	}
	queries := mdmdb.New(tx)
	basis, err := readServedEligibility(ctx, queries, pgconv.ZeroToNullUUID(enrolment))
	if err != nil {
		return nil, err
	}
	if !schema.AllowsAccessRight(refs[0].Rights, "AllowAppInstallation") || schema.ValidateKey(schema.FamilyDeclaration, managedAppDeclarationType, "AppConfig", basis.target) != nil {
		return nil, nil
	}
	// The metadata checks are not enough: the ordinary asset has to survive
	// the same capability and platform filters as the device's manifest.
	eligible, err := eligibleRows(ctx, queries, pgconv.ZeroToNullUUID(enrolment), basis)
	if err != nil {
		return nil, err
	}
	config := map[string]any{}
	for _, ref := range refs {
		if ref.Asset == "" || !hasIdentifier(eligible, ref.Asset) || strings.TrimSpace(ref.Name) == "" {
			return nil, nil
		}
		key := map[string]string{"password": "Passwords", "identity": "Identities", "certificate": "Certificates"}[ref.Kind]
		entries, _ := config[key].([]any)
		config[key] = append(entries, map[string]any{"Identifier": ref.Name, "AssetReference": ref.Asset})
	}
	return config, nil
}

// withAppReferences changes only AppConfig on a server-published payload. Its
// identifiers are literal, never templates. Library material has its own key.
func withAppReferences(ctx context.Context, tx pgx.Tx, enrolment, install uuid.UUID, raw []byte) ([]byte, bool, error) {
	var app map[string]any
	if json.Unmarshal(raw, &app) != nil || app == nil {
		return nil, false, ErrManagedAppUnavailable
	}
	adam, _ := app["AppStoreID"].(string)
	desired, err := effectiveAppReferences(ctx, tx, enrolment, install, adam)
	if err != nil {
		return nil, false, err
	}
	current, exists := app["AppConfig"]
	if !exists && desired == nil || reflect.DeepEqual(current, desired) {
		return raw, false, nil
	}
	if desired == nil {
		delete(app, "AppConfig")
	} else {
		app["AppConfig"] = desired
	}
	next, err := json.Marshal(app)
	return next, true, err
}

// A saved item is only a hint: reselect it under the lifecycle and group
// locks. Never substitute a different payload under an existing server token.
func (engine *PostgresEngine) managedAppReferenceItem(ctx context.Context, request Request, identifier string) (Response, error) {
	install, err := canonicalid.Read(strings.TrimPrefix(identifier, ManagedAppPrefix))
	if err != nil || identifier != ManagedAppPrefix+install.String() || request.Channel.UserChannelID != "" {
		return Response{}, ErrDeclarationNotFound
	}
	unsigned := !request.RequireIssuedIdentity && request.DeferDispatch == nil && len(request.SignerCertificateDER) == 0
	signer, err := declarationReadSigner(request, request.RequireIssuedIdentity, unsigned)
	if err != nil {
		return Response{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, protectedReadBudget)
	defer cancel()
	return engine.lockedDeclarationAttempt(ctx, request, signer, false, nil, func(ctx context.Context, tx pgx.Tx, queries *mdmdb.Queries, generation uuid.UUID) (Response, error) {
		if (!unsigned || request.AuthenticationGeneration != uuid.Nil) && generation != request.AuthenticationGeneration {
			return Response{}, ErrDeclarationNotFound
		}
		if err := secrettarget.LockGroupDelivery(ctx, tx); err != nil {
			return Response{}, err
		}
		var owned bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 `+ownedManagedAppSource()+` AND i.id=$2 FOR SHARE OF i)`, request.EnrolmentID, install).Scan(&owned); err != nil {
			return Response{}, err
		}
		if !owned {
			return Response{}, ErrDeclarationNotFound
		}
		row, err := servedRow(ctx, queries, pgconv.ZeroToNullUUID(request.EnrolmentID), identifier)
		if err != nil {
			return Response{}, err
		}
		if row.DeclarationType != managedAppDeclarationType || row.DeclarationClass != "configuration" {
			return Response{}, ErrDeclarationNotFound
		}
		_, stale, err := withAppReferences(ctx, tx, request.EnrolmentID, install, row.Payload)
		if stale || errors.Is(err, errEligibilityUnavailable) {
			return Response{}, ErrDeclarationNotFound
		}
		if err != nil {
			return Response{}, err
		}
		body, err := engine.renderOrdinaryDeclaration(ctx, tx, request, row, nil)
		if err != nil {
			return Response{}, err
		}
		return encodeAssignedDeclaration(row, body, "configuration")
	}, nil)
}

// The activation and configuration must still be the install's single-target
// pair. The reserved identifier alone is not proof of ownership.
func ownedManagedAppSource() string {
	return `FROM mdm_apps_books_installs i
 JOIN mdm_declarations d ON d.id=i.declaration_id AND d.identifier='app.brewmdm.managed-app.'||i.id::text
 AND d.declaration_type='com.apple.configuration.app.managed' AND ` + builderread.OperatorDeclarationSQL() + `
 JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id AND r.payload->>'AppStoreID'=i.adam_id
 JOIN mdm_declarations act ON act.identifier=d.identifier||'.activation' AND act.declaration_type='com.apple.activation.simple' AND act.archived_at IS NULL
 JOIN mdm_declaration_revisions ar ON ar.id=act.current_revision_id AND ar.payload=jsonb_build_object('StandardConfigurations',jsonb_build_array(d.identifier))
 JOIN mdm_declaration_assignments ca ON ca.declaration_id=d.id AND ca.enrolment_id=i.enrolment_id AND ca.cohort_workload_id IS NULL
 JOIN mdm_declaration_assignments aa ON aa.declaration_id=act.id AND aa.enrolment_id=i.enrolment_id AND aa.cohort_workload_id IS NULL
 JOIN mdm_enrolment_declarative_state ddm ON ddm.enrolment_id=i.enrolment_id
 WHERE i.enrolment_id=$1 AND i.retired_at IS NULL
 AND NOT EXISTS(SELECT FROM mdm_declaration_assignments x WHERE x.declaration_id IN (d.id,act.id) AND x.enrolment_id<>i.enrolment_id)`
}

// ReconcileManagedAppReferencesTx runs in the bounded configuration sweep. It
// brings each published app's credential references and automatic update choice
// up to date in one revision, and leaves an app that already has both alone. A
// credential-only target may have no Library target (and no data capability).
func (engine *PostgresEngine) ReconcileManagedAppReferencesTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolment uuid.UUID) error {
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return err
	}
	if err := secrettarget.LockGroupDelivery(ctx, tx); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT i.id,d.id,r.payload `+ownedManagedAppSource()+` ORDER BY i.id FOR SHARE OF i`, enrolment)
	if err != nil {
		return err
	}
	type candidate struct {
		Install, Declaration uuid.UUID
		Payload              []byte
	}
	apps, err := pgx.CollectRows(rows, pgx.RowToStructByPos[candidate])
	if err != nil {
		return err
	}
	for _, app := range apps {
		next, changed, err := withAppReferences(ctx, tx, enrolment, app.Install, app.Payload)
		if errors.Is(err, errEligibilityUnavailable) {
			continue
		}
		if err != nil {
			return err
		}
		next, updates, err := withUpdateBehavior(ctx, tx, enrolment, app.Install, next)
		if err != nil {
			return err
		}
		if !changed && !updates {
			continue
		}
		identifier := ManagedAppPrefix + app.Install.String()
		// Do not stall the rest of the page on a target that has stopped
		// advertising this pair. Item reads independently refuse stale references.
		if _, err = tx.Exec(ctx, `SAVEPOINT managed_app_references`); err != nil {
			return err
		}
		var affected []pgtype.UUID
		_, err = engine.saveTx(ctx, tx, SaveRequest{DeclarationID: app.Declaration, DeclarationClass: "configuration", DeclarationType: managedAppDeclarationType, Identifier: identifier, Payload: next, managedApp: true, deferredManifests: &affected}, scope)
		if err == nil {
			err = engine.finishPackagePairManifest(ctx, mdmdb.New(tx), pgconv.ZeroToNullUUID(enrolment), identifier, ErrManagedAppUnavailable)
		}
		if errors.Is(err, ErrManagedAppUnavailable) || errors.Is(err, errDeclarationValidation) || errors.Is(err, errEligibilityUnavailable) {
			_, err = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT managed_app_references`)
		}
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `RELEASE SAVEPOINT managed_app_references`); err != nil {
			return err
		}
	}
	return nil
}
