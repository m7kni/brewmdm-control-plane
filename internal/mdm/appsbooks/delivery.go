package appsbooks

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

var (
	errAssetPlatformUnsupported = errors.New("apps and books asset does not support the enrolment platform")
	errPatcherTitleHeld         = errors.New("app auto-patch still holds this title on the enrolment")
	errOptionalNeedsNewerOS     = errors.New("an Optional app offer needs a newer iOS or iPadOS than the device reports")
)

const livePatcherTitleClaimsSQL = observation.LivePatcherTitleClaimsSQL

type DeliveryPlan struct {
	Route   Route
	Payload json.RawMessage
}

// Resolve the option across current assignments for the same app, including a
// verified bundle match in a different library. An off or default-off assignment
// takes precedence. DDM does not have this option: Apple removes its managed apps
// when the configuration is withdrawn, including on unenrolment.
const removeOnUnenrolSQL = `WITH matching_assets AS (
 SELECT $2::text AS adam_id
 UNION SELECT adam_id FROM mdm_apps_books_asset_bundles WHERE lower(bundle_identifier)=lower($3)
), covering_options AS (
 SELECT a.remove_on_unenroll FROM mdm_apps_books_enrolment_assignments a JOIN matching_assets USING (adam_id)
 WHERE a.enrolment_id=$1 AND a.removed_at IS NULL
 UNION ALL
 SELECT a.remove_on_unenroll FROM mdm_apps_books_group_assignments a JOIN matching_assets USING (adam_id)
 WHERE a.removed_at IS NULL AND EXISTS (
  WITH groups AS (SELECT id,current_revision FROM device_groups WHERE id=a.group_id)
  SELECT 1 FROM (` + assignmentMembersSQL + `) members WHERE members.enrolment_id=$1
 )
) SELECT COALESCE(bool_and(remove_on_unenroll),false) FROM covering_options`

// PlanManagedAppTx is the transaction-bound adapter for an authorized caller.
// It reads the actual target, current licence and sticky ownership under the
// caller's lifecycle scope; no caller-provided OS, capability or ownership flag
// can authorize a different route. The caller retains revision fencing, command
// publication and commit custody. A plan is desired state, never install proof.
func PlanManagedAppTx(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, unitID, enrolment uuid.UUID, a Assignment, bundle string) (DeliveryPlan, error) {
	return planManagedAppTx(ctx, tx, scope, unitID, enrolment, a, bundle, "Required")
}

func planManagedAppTx(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, unitID, enrolment uuid.UUID, a Assignment, bundle, install string) (DeliveryPlan, error) {
	if !a.valid() || bundle == "" || (install != "Required" && install != "Optional") {
		return DeliveryPlan{}, ErrInvalid
	}
	adamID, err := strconv.ParseInt(a.AdamID, 10, 64)
	if err != nil || adamID <= 0 || strconv.FormatInt(adamID, 10) != a.AdamID {
		return DeliveryPlan{}, ErrInvalid
	}
	if err = scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return DeliveryPlan{}, err
	}
	if _, err = lockUnit(ctx, tx, unitID); err != nil {
		return DeliveryPlan{}, err
	}
	var serial string
	var raw []byte
	var enabled bool
	var rights int64
	err = tx.QueryRow(ctx, `SELECT device.serial_number,`+statusfacts.CurrentCapabilitiesExpression("enrolment")+`,EXISTS(SELECT 1 FROM mdm_enrolment_declarative_state state WHERE state.enrolment_id=enrolment.id),issued.rights_mask
 FROM mdm_enrolments enrolment JOIN mdm_devices device USING(device_channel_id) JOIN mdm_issued_access_rights issued ON issued.enrolment_id=enrolment.id
 WHERE enrolment.id=$1 AND enrolment.enabled AND NOT enrolment.checked_out AND enrolment.user_channel_id IS NULL
  AND enrolment.enrolment_type='device' AND device.authentication_generation IS NOT NULL
  AND NOT EXISTS (SELECT 1 FROM mdm_devices other JOIN mdm_enrolments active USING(device_channel_id)
   WHERE other.device_channel_id<>device.device_channel_id AND other.serial_number=device.serial_number
    AND active.enabled AND NOT active.checked_out AND active.user_channel_id IS NULL AND active.enrolment_type='device')`, enrolment).Scan(&serial, &raw, &enabled, &rights)
	if err != nil {
		return DeliveryPlan{}, err
	}
	if serial != a.SerialNumber {
		return DeliveryPlan{}, ErrUnavailable
	}

	if err := requireHeldLicence(ctx, tx, unitID, a); err != nil {
		return DeliveryPlan{}, err
	}
	target, err := validationtarget.Read(ctx, mdmdb.New(tx), enrolment)
	if err != nil {
		return DeliveryPlan{}, err
	}
	// A licence can pre-date the assignment, or have been allocated outside
	// this plan. It does not override contrary platform evidence. A partial
	// catalogue may not list this asset; absence is not negative evidence.
	var incompatible bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_apps_books_catalogue_asset_observations o
 JOIN mdm_apps_books_catalogue_rows r ON r.snapshot_id=o.snapshot_id
 WHERE o.unit_id=$1 AND r.adam_id=$2 AND r.pricing_param=$3
  AND (r.product_type<>'App' OR r.device_assignable IS FALSE
   OR (cardinality(r.supported_platforms)>0 AND NOT ($4=ANY(r.supported_platforms)))))`, unitID, a.AdamID, a.PricingParam, target.OS).Scan(&incompatible); err != nil {
		return DeliveryPlan{}, err
	}
	if incompatible {
		return DeliveryPlan{}, errAssetPlatformUnsupported
	}
	// An Optional offer is shown only through the app.managed declaration, which
	// Apple introduced at a fixed iOS and iPadOS release. Below it the offer can
	// never appear, so hold it back with that reason. A Required assignment goes
	// by the ordinary route choice, and an unknown version is refused as for any
	// other version-gated declaration.
	if install == "Optional" && target.OS == "iOS" && schema.BelowOptionalAppsMinimum(target.OSVersion) {
		return DeliveryPlan{}, errOptionalNeedsNewerOS
	}
	if target.OS == "macOS" {
		// Check both delivery routes in the same lifecycle scope used to
		// publish them. The rollout writer must take that scope too.
		var held bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (`+livePatcherTitleClaimsSQL+`
 AND claim.enrolment_id=$1 AND lower(item.target_bundle_identifier)=lower($2))`, enrolment, bundle).Scan(&held); err != nil {
			return DeliveryPlan{}, err
		}
		if held {
			return DeliveryPlan{}, errPatcherTitleHeld
		}
	}
	right, err := schema.RequiredAccessRight(string(InstallApplication), target)
	if err != nil {
		return DeliveryPlan{}, err
	}
	if err = schema.CheckAccessRight(rights, right); err != nil {
		return DeliveryPlan{}, err
	}
	owned, err := LatchReportedOwnershipTx(ctx, tx, scope, enrolment, bundle)
	if err != nil {
		return DeliveryPlan{}, err
	}
	var caps struct {
		Supported struct {
			Declarations map[string][]string `json:"declarations"`
		} `json:"supported-payloads"`
	}
	if json.Unmarshal(raw, &caps) != nil {
		return DeliveryPlan{}, ErrUnavailable
	}
	route, err := SelectRoute(target, ManagedApp, enabled, slices.Contains(caps.Supported.Declarations["configurations"], string(AppDeclaration)), slices.Contains(caps.Supported.Declarations["activations"], "com.apple.activation.simple"), owned)
	if err != nil {
		return DeliveryPlan{}, err
	}

	// A saved native assignment is not transfer proof, but it is enough to make
	// an imperative fallback unsafe while status is missing or still catching up.
	if route == InstallApplication {
		if install == "Optional" {
			return DeliveryPlan{}, ErrUnavailable
		}
		var nativeDesired bool
		err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_declaration_assignments assigned JOIN mdm_declarations declaration ON declaration.id=assigned.declaration_id JOIN mdm_declaration_revisions revision ON revision.id=declaration.current_revision_id WHERE assigned.enrolment_id=$1 AND declaration.declaration_type='com.apple.configuration.app.managed' AND (revision.payload->>'AppStoreID'=$2 OR revision.payload->>'BundleID'=$3 OR revision.payload->>'AppComposedIdentifier'=$3))`, enrolment, a.AdamID, bundle).Scan(&nativeDesired)
		if err != nil {
			return DeliveryPlan{}, err
		}
		if nativeDesired {
			return DeliveryPlan{}, ErrUnavailable
		}
	}
	var payload []byte
	if route == AppDeclaration {
		assignment := "Device"
		payload, err = json.Marshal(schema.DeclarationComAppleConfigurationAppManaged{AppStoreID: &a.AdamID, InstallBehavior: &schema.DeclarationComAppleConfigurationAppManagedInstallBehavior{Install: &install, License: &schema.DeclarationComAppleConfigurationAppManagedInstallBehaviorLicense{Assignment: &assignment}}})
	} else {
		purchaseMethod := int64(1)
		body := schema.CommandInstallApplication{ITunesStoreID: &adamID, Options: &schema.CommandInstallApplicationOptions{PurchaseMethod: &purchaseMethod}}
		if schema.ValidateKey(schema.FamilyCommand, string(route), "InstallAsManaged", target) == nil {
			managed := true
			body.InstallAsManaged = &managed
		}
		var removeOnUnenrol bool
		if err := tx.QueryRow(ctx, removeOnUnenrolSQL, enrolment, a.AdamID, bundle).Scan(&removeOnUnenrol); err != nil {
			return DeliveryPlan{}, err
		}
		if removeOnUnenrol && schema.ValidateKey(schema.FamilyCommand, string(route), "ManagementFlags", target) == nil {
			// Apple InstallApplication ManagementFlags bit for MDM profile removal.
			const removeWithManagement = 1
			flags := int64(removeWithManagement)
			body.ManagementFlags = &flags
		}
		payload, err = json.Marshal(body)
	}
	if err != nil {
		return DeliveryPlan{}, err
	}
	return DeliveryPlan{route, payload}, nil
}

// requireHeldLicence refuses an install whose licence is not assigned, or is
// being withdrawn.
func requireHeldLicence(ctx context.Context, tx pgx.Tx, unitID uuid.UUID, a Assignment) error {
	var withdrawing bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_apps_books_job_assignments target JOIN mdm_apps_books_jobs job ON job.id=target.job_id WHERE target.unit_id=$1 AND target.adam_id=$2 AND target.pricing_param=$3 AND target.serial_number=$4 AND job.operation='DISASSOCIATE' AND job.state IN ('prepared','pending'))`, unitID, a.AdamID, a.PricingParam, a.SerialNumber).Scan(&withdrawing); err != nil {
		return err
	}
	if withdrawing {
		return ErrUnavailable
	}
	licence, err := ReadLicenceTx(ctx, tx, unitID, a)
	if err != nil {
		return err
	}
	if !licence.Assigned {
		return ErrUnavailable
	}
	return nil
}

// planUserLicensedAppTx plans the management app's install on an iPhone or iPad
// under User Enrolment. Apple installs an App Store app there only from a licence
// assigned to the person and only with PurchaseMethod 1, and always removes it
// with the enrolment, so the command needs no removal flag. The caller holds the
// target scope, as for planManagedAppTx.
func planUserLicensedAppTx(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, unitID, enrolment uuid.UUID, a Assignment, bundle string) (DeliveryPlan, error) {
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return DeliveryPlan{}, err
	}
	adamID, err := strconv.ParseInt(a.AdamID, 10, 64)
	if err != nil || adamID <= 0 || !a.valid() {
		return DeliveryPlan{}, ErrInvalid
	}
	holder, platform, blocker, err := userLicenceHolder(ctx, tx, unitID, a.AdamID, enrolment)
	if err != nil {
		return DeliveryPlan{}, err
	}
	if blocker != "" || holder != a.SerialNumber {
		return DeliveryPlan{}, ErrUnavailable
	}
	if err := requireHeldLicence(ctx, tx, unitID, a); err != nil {
		return DeliveryPlan{}, err
	}
	var incompatible, declared bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_apps_books_catalogue_asset_observations o
 JOIN mdm_apps_books_catalogue_rows r ON r.snapshot_id=o.snapshot_id
 WHERE o.unit_id=$1 AND r.adam_id=$2 AND r.pricing_param=$3
  AND (r.product_type<>'App' OR (cardinality(r.supported_platforms)>0 AND NOT ($4=ANY(r.supported_platforms)))))`, unitID, a.AdamID, a.PricingParam, platform).Scan(&incompatible); err != nil {
		return DeliveryPlan{}, err
	}
	if incompatible {
		return DeliveryPlan{}, errAssetPlatformUnsupported
	}
	if err := tx.QueryRow(ctx, appDeclaredSQL, enrolment, a.AdamID, bundle).Scan(&declared); err != nil {
		return DeliveryPlan{}, err
	}
	if declared {
		return DeliveryPlan{}, ErrUnavailable
	}
	purchaseMethod := int64(1)
	payload, err := json.Marshal(schema.CommandInstallApplication{ITunesStoreID: &adamID, Options: &schema.CommandInstallApplicationOptions{PurchaseMethod: &purchaseMethod}})
	return DeliveryPlan{InstallApplication, payload}, err
}
