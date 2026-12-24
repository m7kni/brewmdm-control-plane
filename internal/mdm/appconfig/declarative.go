package appconfig

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
	mdm "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/configvariable"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// AssignmentMembersSQL expands an Apps and Books group selection for both
// authoring and delivery. The groups CTE supplies id and current_revision.
const AssignmentMembersSQL = `SELECT m.enrolment_id FROM groups g JOIN device_group_enrolment_memberships m ON m.group_id=g.id AND m.revision=g.current_revision
 UNION
 SELECT e.id FROM groups g JOIN device_group_memberships m ON m.group_id=g.id AND m.revision=g.current_revision
 JOIN managed_endpoints endpoint ON endpoint.id=m.endpoint_id AND endpoint.status='active'
 JOIN mdm_agent_device_correlations c ON c.agent_device_id=endpoint.id AND c.status='verified'
 JOIN mdm_enrolments e ON e.device_channel_id=c.device_channel_id
 WHERE NOT EXISTS (SELECT 1 FROM mdm_agent_device_correlations other
  WHERE other.agent_device_id=endpoint.id AND other.id<>c.id AND other.status IN ('verified','high'))`

// ManagedInstall identifies one assigned Apps and Books declaration at the
// revision authorised for this reconciliation. It is not install evidence.
type ManagedInstall struct {
	Enrolment, Generation, Install, Declaration, Revision, Intent uuid.UUID
}

// Publisher revises the existing app in the same lifecycle transaction. A nil
// dictionary detaches only its managed configuration.
type Publisher interface {
	ReconcileManagedAppReferencesTx(context.Context, pgx.Tx, *mdm.TargetMutationScope, uuid.UUID) error
	PublishAppConfigurationTx(context.Context, pgx.Tx, *mdm.TargetMutationScope, ManagedInstall, []byte) error
}

// DeclarativeDelivery is wired only on the maintenance sweep. Command polls
// still veto all declarative ownership, including a pending installation.
type DeclarativeDelivery struct {
	Envelope  *brewcrypto.InstanceDEKManager
	Publisher Publisher
}

// A reported app, a sticky ownership row or a hand-authored declaration alone
// is a Settings veto, never a source of declarative delivery authority.
func managedInstall(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, bundle string) (ManagedInstall, error) {
	var m ManagedInstall
	m.Enrolment = enrolment
	var rights int64
	err := tx.QueryRow(ctx, `SELECT d.authentication_generation,i.id,cfg.id,cfg.current_revision_id,issued.rights_mask
 FROM mdm_apps_books_installs i JOIN mdm_apps_books_asset_bundles b USING(adam_id)
 JOIN mdm_enrolments e ON e.id=i.enrolment_id AND e.enabled AND NOT e.checked_out AND e.enrolment_type='device' AND e.user_channel_id IS NULL
 JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.serial_number=i.serial_number AND d.authentication_generation IS NOT NULL
 JOIN mdm_issued_access_rights issued ON issued.enrolment_id=e.id
 JOIN mdm_enrolment_declarative_state ddm ON ddm.enrolment_id=e.id
 JOIN mdm_declarations cfg ON cfg.id=i.declaration_id AND cfg.identifier='app.brewmdm.managed-app.'||i.id::text
 AND cfg.declaration_type='com.apple.configuration.app.managed' AND cfg.origin='operator' AND cfg.archived_at IS NULL
 JOIN mdm_declaration_revisions cr ON cr.id=cfg.current_revision_id AND cr.payload->>'AppStoreID'=i.adam_id
 JOIN mdm_declarations act ON act.identifier=cfg.identifier||'.activation' AND act.declaration_type='com.apple.activation.simple' AND act.archived_at IS NULL
 JOIN mdm_declaration_revisions ar ON ar.id=act.current_revision_id AND ar.payload=jsonb_build_object('StandardConfigurations',jsonb_build_array(cfg.identifier))
 JOIN mdm_declaration_assignments ca ON ca.declaration_id=cfg.id AND ca.enrolment_id=e.id AND ca.cohort_workload_id IS NULL
 JOIN mdm_declaration_assignments aa ON aa.declaration_id=act.id AND aa.enrolment_id=e.id AND aa.cohort_workload_id IS NULL
 WHERE e.id=$1 AND i.retired_at IS NULL AND b.bundle_identifier=$2
 AND NOT EXISTS(SELECT FROM mdm_declaration_assignments x WHERE x.declaration_id IN (cfg.id,act.id) AND x.enrolment_id<>e.id)
 AND NOT EXISTS(SELECT FROM mdm_apps_books_installs x JOIN mdm_apps_books_asset_bundles xb USING(adam_id)
 WHERE x.enrolment_id=e.id AND x.retired_at IS NULL AND x.id<>i.id AND lower(xb.bundle_identifier)=lower($2))
 AND (`+statusfacts.CurrentCapabilitiesExpression("e")+`) @> '{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.app.managed"],"activations":["com.apple.activation.simple"],"assets":["com.apple.asset.data"]}}}'::jsonb`, enrolment, bundle).Scan(&m.Generation, &m.Install, &m.Declaration, &m.Revision, &rights)
	if errors.Is(err, pgx.ErrNoRows) {
		return ManagedInstall{}, nil
	}
	if err != nil {
		return ManagedInstall{}, err
	}
	target, err := validationtarget.Read(ctx, mdmdb.New(tx), enrolment)
	if err != nil {
		return ManagedInstall{}, err
	}
	if !schema.AllowsAccessRight(rights, "AllowAppInstallation") || (target.OS != "iOS" && target.OS != "iPadOS" && target.OS != "macOS") || schema.ValidateKey(schema.FamilyDeclaration, "com.apple.configuration.app.managed", "LegacyAppConfigAssetReference", target) != nil || schema.Validate(schema.FamilyDeclaration, "com.apple.asset.data", target) != nil {
		return ManagedInstall{}, nil
	}
	return m, nil
}

func (d *DeclarativeDelivery) reconcile(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolment uuid.UUID, publication *customattribute.PublicationRead, server ServerSource) error {
	if d == nil || d.Envelope == nil || d.Publisher == nil {
		return nil
	}
	// The management app on an iPhone or iPad is published as one piece, below,
	// so the loop over library targets leaves it alone.
	serverValues, serverApp, err := d.serverApp(ctx, tx, server, enrolment)
	if err != nil {
		return err
	}
	// Refresh references first so the Library publisher reads the new head,
	// including when the dictionary has not changed. No dictionary is needed
	// for a credential-only assignment.
	if err := d.Publisher.ReconcileManagedAppReferencesTx(ctx, tx, scope, enrolment); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT t.bundle_identifier,t.intent_id,t.authentication_generation,t.desired_revision FROM mdm_app_config_targets t
 JOIN mdm_enrolments e ON e.id=t.enrolment_id JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.authentication_generation=t.authentication_generation
 WHERE t.enrolment_id=$1 AND t.ddm_conflict ORDER BY t.bundle_identifier`, enrolment)
	if err != nil {
		return err
	}
	type candidate struct {
		Bundle             string
		Intent, Generation uuid.UUID
		Desired            pgtype.Int8
	}
	targets, err := pgx.CollectRows(rows, pgx.RowToStructByPos[candidate])
	if err != nil {
		return err
	}
	for _, t := range targets {
		if serverApp && strings.EqualFold(t.Bundle, serverValues.Bundle) {
			continue
		}
		m, err := managedInstall(ctx, tx, enrolment, t.Bundle)
		if err != nil {
			return err
		}
		if m.Install == uuid.Nil || m.Generation != t.Generation {
			continue
		}
		m.Intent = t.Intent
		current, err := readDesired(ctx, tx, enrolment, t.Bundle)
		if err != nil {
			return err
		}
		if current != t.Desired {
			continue
		}
		if !current.Valid {
			allowed, err := clearAllowed(ctx, tx, enrolment, t.Bundle, pgtype.UUID{Bytes: t.Generation, Valid: true})
			if err != nil {
				return err
			}
			if allowed {
				if err := d.Publisher.PublishAppConfigurationTx(ctx, tx, scope, m, nil); err != nil {
					return err
				}
			}
			continue
		}
		err = d.apply(ctx, tx, scope, m, t.Bundle, current.Int64, publication, nil)
		if err != nil && !errors.Is(err, configvariable.ErrUnresolved) && !errors.Is(err, ErrUndeliverable) {
			return err
		}
	}
	if !serverApp {
		return nil
	}
	err = d.reconcileServer(ctx, tx, scope, enrolment, publication, serverValues)
	if err != nil && !errors.Is(err, configvariable.ErrUnresolved) && !errors.Is(err, ErrUndeliverable) {
		return err
	}
	return nil
}

// serverApp reads the server-built values and whether this device is an iPhone
// or iPad they apply to.
func (d *DeclarativeDelivery) serverApp(ctx context.Context, tx pgx.Tx, server ServerSource, enrolment uuid.UUID) (ServerValues, bool, error) {
	if server == nil {
		return ServerValues{}, false, nil
	}
	values, err := server(ctx, tx)
	if err != nil || !values.Active() {
		return ServerValues{}, false, err
	}
	mobile, err := mobileTarget(ctx, tx, enrolment)
	return values, mobile, err
}

// reconcileServer publishes the management app's configuration on the
// declarative route: the admin's library configuration, when one currently
// covers the device, with the server's keys over it, or the server's keys alone.
// The asset's locator follows the content, so an unchanged configuration is not
// published again and a changed origin or organisation name is.
func (d *DeclarativeDelivery) reconcileServer(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolment uuid.UUID, publication *customattribute.PublicationRead, values ServerValues) error {
	m, err := managedInstall(ctx, tx, enrolment, values.Bundle)
	if err != nil || m.Install == uuid.Nil {
		return err
	}
	if values, err = values.ForDevice(ctx, tx, enrolment); err != nil {
		return err
	}
	var bundle string
	var intent uuid.UUID
	var desired pgtype.Int8
	err = tx.QueryRow(ctx, `SELECT t.bundle_identifier,t.intent_id,t.desired_revision FROM mdm_app_config_targets t
 WHERE t.enrolment_id=$1 AND t.authentication_generation=$2 AND lower(t.bundle_identifier)=lower($3) AND t.ddm_conflict`, enrolment, m.Generation, values.Bundle).Scan(&bundle, &intent, &desired)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if err == nil && desired.Valid {
		current, err := readDesired(ctx, tx, enrolment, bundle)
		if err != nil || current != desired {
			return err
		}
		m.Intent = intent
		return d.apply(ctx, tx, scope, m, bundle, desired.Int64, publication, &values)
	}
	if err == nil {
		// The device had an admin's configuration. Keep what is published until
		// clearing it is allowed.
		allowed, err := clearAllowed(ctx, tx, enrolment, bundle, pgtype.UUID{Bytes: m.Generation, Valid: true})
		if err != nil || !allowed {
			return err
		}
	}
	content, err := withServerKeys(nil, values)
	if err != nil {
		return err
	}
	m.Intent = uuid.NewSHA1(uuid.NameSpaceOID, []byte(m.Generation.String()+"|"+values.digest()))
	return d.Publisher.PublishAppConfigurationTx(ctx, tx, scope, m, content)
}

func (d *DeclarativeDelivery) apply(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, m ManagedInstall, bundle string, revision int64, publication *customattribute.PublicationRead, server *ServerValues) error {
	var sealed brewcrypto.SealedFileVaultSecret
	var channel, serial, udid string
	err := tx.QueryRow(ctx, `SELECT s.dek_generation,s.aad_version,s.nonce,s.ciphertext,s.tag,e.device_channel_id,d.serial_number,COALESCE(d.hardware_udid,'')
 FROM mdm_app_config_ddm_material($1,$2,$3,$4,$5,$6,$7) s JOIN mdm_enrolments e ON e.id=$2 JOIN mdm_devices d USING(device_channel_id)`, m.Intent, m.Enrolment, m.Generation, bundle, revision, m.Install, m.Revision).Scan(&sealed.DEKGeneration, &sealed.AADVersion, &sealed.Nonce, &sealed.Ciphertext, &sealed.Tag, &channel, &serial, &udid)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrUndeliverable
	}
	if err != nil {
		return err
	}
	raw, err := d.Envelope.OpenMDMAppConfigurationInTx(ctx, tx, bundle, revision, sealed)
	if err != nil {
		return err
	}
	defer clear(raw)
	if server != nil {
		merged, err := withServerKeys(raw, *server)
		if err != nil {
			return err
		}
		defer clear(merged)
		raw = merged
	}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		return err
	}
	target := configvariable.NewTarget(m.Enrolment, channel, serial, udid, d.Envelope, 2*time.Second)
	rendered, err := configvariable.ExpandAppDictionary(raw, limits.ResponseBytes, func(name string) (string, error) {
		if strings.HasPrefix(name, "custom_attribute:") {
			if err := publication.Observe(ctx, tx); err != nil {
				return "", err
			}
		}
		return target.Lookup(ctx, tx, name)
	})
	if err != nil {
		return err
	}
	defer clear(rendered)
	return d.Publisher.PublishAppConfigurationTx(ctx, tx, scope, m, rendered)
}
