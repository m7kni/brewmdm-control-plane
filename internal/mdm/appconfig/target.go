package appconfig

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// coverageSQL resolves the current roster, not the membership at assignment
// time. Only a unique verified link can confer scope through an agent endpoint.
const coverageSQL = `SELECT a.bundle_identifier FROM mdm_app_config_assignments a
LEFT JOIN device_groups g ON g.id=a.group_id
WHERE a.removed_at IS NULL AND (a.enrolment_id=$1
 OR EXISTS (SELECT 1 FROM device_group_enrolment_memberships m WHERE (m.group_id,m.revision,m.enrolment_id)=(g.id,g.current_revision,$1))
 OR EXISTS (SELECT 1 FROM device_group_memberships m
   JOIN managed_endpoints endpoint ON endpoint.id=m.endpoint_id AND endpoint.status='active'
   JOIN mdm_agent_device_correlations c ON c.agent_device_id=endpoint.id AND c.status='verified'
   JOIN mdm_enrolments e ON e.device_channel_id=c.device_channel_id AND e.id=$1
   WHERE (m.group_id,m.revision)=(g.id,g.current_revision) AND NOT EXISTS (
     SELECT 1 FROM mdm_agent_device_correlations other WHERE other.id<>c.id AND other.status IN ('verified','high')
       AND (other.agent_device_id=endpoint.id OR other.device_channel_id=e.device_channel_id))))`

// eligibleTarget admits a Device Enrolment to an admin's own app configurations.
func eligibleTarget(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (pgtype.UUID, bool, error) {
	return readTarget(ctx, tx, enrolment, false)
}

// serverTarget is eligibleTarget for the server's own configuration of the
// management app, which a User Enrolment takes too: Apple's schema allows it
// there for a managed app. Apple fixes such an enrolment's rights, so its
// profile states none and there is no mask to check.
func serverTarget(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (pgtype.UUID, bool, error) {
	return readTarget(ctx, tx, enrolment, true)
}

func readTarget(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, userEnrolment bool) (pgtype.UUID, bool, error) {
	var generation pgtype.UUID
	var rights int64
	var fixedRights bool
	err := tx.QueryRow(ctx, `SELECT d.authentication_generation,COALESCE(r.rights_mask,0),
 e.enrolment_type='user-enrollment-device' AND COALESCE(r.rights_kind='fixed-user-enrollment',false)
FROM mdm_enrolments e JOIN mdm_devices d USING (device_channel_id)
LEFT JOIN mdm_issued_access_rights r ON r.enrolment_id=e.id
WHERE e.id=$1 AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL
AND (e.enrolment_type='device' OR $2 AND e.enrolment_type='user-enrollment-device')
AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels retired WHERE retired.device_channel_id=e.device_channel_id)`, enrolment, userEnrolment).Scan(&generation, &rights, &fixedRights)
	if errors.Is(err, pgx.ErrNoRows) {
		return generation, false, nil
	}
	if err != nil || !generation.Valid || !fixedRights && (!schema.AllowsAccessRight(rights, "AllowSettings") || !schema.AllowsAccessRight(rights, "AllowAppInstallation")) {
		return generation, false, err
	}
	target, err := validationtarget.Read(ctx, mdmdb.New(tx), enrolment)
	if err != nil {
		return generation, false, err
	}
	if target.OS != "iOS" && target.OS != "iPadOS" && target.OS != "macOS" {
		return generation, false, nil
	}
	for _, path := range []string{"", "Settings.ApplicationConfiguration", "Settings.ApplicationConfiguration.Item", "Settings.ApplicationConfiguration.Identifier", "Settings.ApplicationConfiguration.Configuration"} {
		if schema.ValidateKey(schema.FamilyCommand, "Settings", path, target) != nil {
			return generation, false, nil
		}
	}
	return generation, true, nil
}

// declarativeConflict includes desired DDM management (before the device can
// report it), plus ownership already confirmed for this authentication.
func declarativeConflict(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, bundle string) (bool, error) {
	var conflict bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (
 SELECT 1 FROM mdm_declaration_assignments a JOIN mdm_declarations d ON d.id=a.declaration_id
 JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id
 WHERE a.enrolment_id=$1 AND d.declaration_type='com.apple.configuration.app.managed'
   AND (lower(r.payload->>'BundleID')=lower($2) OR lower(r.payload->>'AppComposedIdentifier')=lower($2)
     OR starts_with(lower(r.payload->>'AppComposedIdentifier'),lower($2)||' (') OR EXISTS (
       SELECT 1 FROM mdm_apps_books_asset_bundles b WHERE b.adam_id=r.payload->>'AppStoreID' AND lower(b.bundle_identifier)=lower($2)))
 UNION ALL
 SELECT 1 FROM mdm_app_management_ownership o JOIN mdm_enrolments e ON e.id=o.enrolment_id
 JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.authentication_generation=o.authentication_generation
 WHERE o.enrolment_id=$1 AND lower(o.bundle_identifier)=lower($2)
 UNION ALL
 SELECT 1 FROM mdm_declaration_status_facts f
 WHERE f.enrolment_id=$1 AND f.status_item='app.managed.list' AND lower(f.path)=lower('app.managed.list[' || $2 || ']')
   AND lower(f.value->>'identifier')=lower($2) AND COALESCE(f.value->>'declaration-identifier','')<>''
   AND f.value->>'state' IN ('managed','managed-but-uninstalled') AND `+statusfacts.CurrentGenerationFactPredicate("f")+`)`, enrolment, bundle).Scan(&conflict)
	return conflict, err
}

// A missing roster entry is not itself authority to clear a potentially
// covered device. Dynamic sources must have a current negative verdict.
func clearAllowed(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, bundle string, generation pgtype.UUID) (bool, error) {
	var allowed bool
	err := tx.QueryRow(ctx, `SELECT NOT app_config_still_covered($1,$2) AND NOT EXISTS (
 SELECT 1 FROM mdm_app_config_assignments a JOIN device_groups g ON g.id=a.group_id
 JOIN device_group_rules r ON r.group_id=g.id
 WHERE a.bundle_identifier=$2 AND a.removed_at IS NULL AND NOT EXISTS (
   SELECT 1 FROM device_group_enrolment_verdicts v WHERE (v.group_id,v.enrolment_id)=(g.id,$1)
     AND v.authentication_generation=$3 AND v.group_revision=g.current_revision
     AND v.rule_digest=sha256(convert_to(r.rule::text,'UTF8')) AND r.updated_at<=v.evaluated_at
     AND v.verdict='false' AND v.evaluated_at<=clock_timestamp() AND v.valid_until>clock_timestamp()))`, enrolment, bundle, generation).Scan(&allowed)
	return allowed, err
}
