package observation

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/applist"
	"github.com/micromdm/plist"
)

// CurrentStandingInventory joins the immutable receipt to the exact accepted
// native command and to the current device-channel authentication generation.
// The receipt is deliberately independent of mutable result projections.
const CurrentStandingInventory = `
 FROM mdm_catalogue_inventory_receipts proof
 JOIN mdm_enrolment_queue q ON q.id=proof.queue_id AND q.enrolment_id=proof.enrolment_id
  AND q.command_id=proof.command_id AND q.state='acknowledged'
 JOIN mdm_commands c ON c.id=q.command_id AND c.request_type='InstalledApplicationList'
 JOIN mdm_enrolments e ON e.id=q.enrolment_id AND e.device_channel_id=proof.device_channel_id
  AND e.user_channel_id IS NULL AND e.enabled AND NOT e.checked_out
 JOIN mdm_devices dev ON dev.device_channel_id=e.device_channel_id
  AND dev.authentication_generation=proof.authentication_generation`

// Why CheckStandingInventory refused a list. The words go to the log, so they
// never carry a value that the device sent.
const (
	refusedRequest    = "not-a-full-request"
	refusedUnreadable = "unreadable"
	refusedNotRow     = "row-not-a-dictionary"
	refusedIdentifier = "identifier-invalid"
	refusedNameless   = "nameless-row-without-identifier"
	refusedInstalling = "installing-row-without-identifier"
)

// installedRow reads one row of an InstalledApplicationList. Apple documents
// that Identifier may be missing on macOS, so a settled row that has a name but
// no Identifier key is a valid row for an app that no bundle identifier can
// name: its id is empty, with no refusal. Any other row without a usable
// identifier is refused, because it could be the app that a reader asks about.
func installedRow(row any) (app map[string]any, id, refusal string) {
	app, ok := row.(map[string]any)
	if !ok {
		return nil, "", refusedNotRow
	}
	value, present := app["Identifier"]
	if present {
		if id, _ = value.(string); id == "" {
			return app, "", refusedIdentifier
		}
		return app, id, ""
	}
	if name, _ := app["Name"].(string); name == "" {
		return app, "", refusedNameless
	}
	if !applist.Settled(app) {
		return app, "", refusedInstalling
	}
	return app, "", ""
}

// CheckStandingInventory accepts only an unfiltered native list. A malformed
// row is not evidence that the requested application is absent. An empty
// refusal means that the list is complete; rows counts what the device listed.
func CheckStandingInventory(request, result []byte) (refusal string, rows int) {
	var command struct{ Command map[string]any }
	if plist.Unmarshal(request, &command) != nil || command.Command["RequestType"] != "InstalledApplicationList" {
		return refusedRequest, 0
	}
	for key, value := range command.Command {
		if key != "RequestType" && (key != "ManagedAppsOnly" || value != false) {
			return refusedRequest, 0
		}
	}
	list, ok := installedRows(result)
	if !ok {
		return refusedUnreadable, 0
	}
	for _, row := range list {
		if _, _, refusal := installedRow(row); refusal != "" {
			return refusal, len(list)
		}
	}
	return "", len(list)
}

func installedRows(raw []byte) ([]any, bool) {
	var response map[string]any
	if plist.Unmarshal(raw, &response) != nil {
		return nil, false
	}
	list, ok := response["InstalledApplicationList"].([]any)
	return list, ok
}

// SettledInstalledBundles reports whether each bundle in a complete app list
// is installed and not still installing. A nil map means the list could not
// be read. Duplicate entries do not matter unless one is still installing.
func SettledInstalledBundles(raw []byte) map[string]bool {
	list, ok := installedRows(raw)
	if !ok {
		return nil
	}
	out := make(map[string]bool)
	for _, row := range list {
		app, id, refusal := installedRow(row)
		if refusal != "" {
			return nil
		}
		if id == "" {
			continue
		}
		prior, present := out[id]
		out[id] = applist.Settled(app) && (!present || prior)
	}
	return out
}

// standingInventoryCitation uses attempt and d (delivery), and binds the
// receipt window as $1 and $2.
const standingInventoryCitation = `EXISTS (
  SELECT 1 ` + CurrentStandingInventory + `
  WHERE proof.queue_id=attempt.inventory_queue_id AND proof.enrolment_id=d.enrolment_id
    AND attempt.enrolment_id=d.enrolment_id AND proof.authentication_generation=attempt.authentication_generation
    AND proof.raw_payload IS NOT NULL
    AND proof.received_at BETWEEN $1 AND LEAST(attempt.queued_at,$2))`

// StandingDeliveryInventoryAllows checks the receipt selected at queue time.
// A newer receipt cannot renew that authority. Ordinary enterprise installs
// without a standing inventory citation do not use this gate.
func StandingDeliveryInventoryAllows(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, commandUUID string, now time.Time) (bool, error) {
	allowed, err := standingDeliveryInventoryAllows(ctx, tx, `d.enrolment_id=$3 AND d.command_uuid=$4`, now, enrolment, commandUUID)
	if err != nil || !allowed {
		return allowed, err
	}
	return currentPolicyCommandAllows(ctx, tx, enrolment, commandUUID, now)
}

// StandingHostedInventoryAllows applies the same check to an issued hosted
// delivery before signing or serving its assets.
func StandingHostedInventoryAllows(ctx context.Context, tx pgx.Tx, delivery uuid.UUID, now time.Time) (bool, error) {
	return standingDeliveryInventoryAllows(ctx, tx, `d.id=$3`, now, delivery)
}

func standingDeliveryInventoryAllows(ctx context.Context, tx pgx.Tx, selector string, now time.Time, keys ...any) (bool, error) {
	limits, err := LimitsV1()
	if err != nil {
		return false, err
	}
	args := append([]any{now.Add(-limits.InventoryFreshness), now}, keys...)
	var allowed bool
	err = tx.QueryRow(ctx, `SELECT NOT EXISTS (
 SELECT 1 FROM mdm_enterprise_application_deliveries d
 JOIN mdm_package_catalogue_delivery_attempts attempt ON attempt.delivery_id=d.id AND attempt.inventory_queue_id IS NOT NULL
 WHERE `+selector+` AND NOT `+standingInventoryCitation+`)`, args...).Scan(&allowed)
	return allowed, err
}

// currentPolicyCommandAllows checks first-send authority for timed or
// update-only work. Staged bytes are immutable, but they need not be sent:
// a newer promotion can supersede them before the Mac has received anything.
// This does not recall a sent command or change its manifest authority.
func currentPolicyCommandAllows(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, commandUUID string, now time.Time) (bool, error) {
	var allowed bool
	err := tx.QueryRow(ctx, `SELECT NOT EXISTS (
 SELECT 1 FROM mdm_enterprise_application_deliveries d
 JOIN mdm_package_catalogue_delivery_attempts attempt ON attempt.delivery_id=d.id AND attempt.inventory_queue_id IS NOT NULL
 JOIN mdm_package_catalogue_items i ON i.id=attempt.item_id
 JOIN mdm_commands c ON c.command_uuid=d.command_uuid
 JOIN mdm_enrolment_queue q ON q.command_id=c.id AND q.enrolment_id=d.enrolment_id
 CROSS JOIN LATERAL (
  SELECT COALESCE(bool_or(a.mode='update-only' OR a.release_delay_days>0 OR a.deadline_days>0),false) AS uses_policy,
    count(DISTINCT (a.mode,a.release_delay_days,a.deadline_days))=1 AND bool_and(
     r.id=attempt.revision_id AND (a.mode='update-only')=attempt.update_only
     AND (a.release_delay_days=0 OR COALESCE((CASE WHEN a.version_policy='fixed' THEN r.approved_at ELSE (
       SELECT max(p.promoted_at) FROM mdm_package_catalogue_promotions p WHERE p.item_id=i.id AND p.revision_id=r.id
     ) END) + a.release_delay_days * interval '24 hours' <= $3,false))
    ) AS eligible
  FROM mdm_package_catalogue_assignments a
  JOIN mdm_package_catalogue_revisions r ON r.item_id=i.id AND r.id=COALESCE(a.revision_id,i.active_revision_id)
  WHERE `+attemptCoverage+` AND a.withdrawn_at IS NULL AND r.approved_at IS NOT NULL AND r.retired_at IS NULL
 ) policy
 WHERE d.enrolment_id=$1 AND d.command_uuid=$2 AND q.state='queued' AND q.sent_at IS NULL
 AND (policy.uses_policy OR attempt.update_only OR attempt.update_deadline_at IS NOT NULL)
 AND (NOT policy.eligible OR (attempt.update_deadline_at IS NOT NULL AND NOT EXISTS (
  SELECT 1 FROM mdm_package_catalogue_update_deadlines clock
  JOIN mdm_package_catalogue_assignments a ON a.id=clock.assignment_id
  WHERE clock.item_id=attempt.item_id AND clock.enrolment_id=d.enrolment_id
    AND clock.authentication_generation=attempt.authentication_generation AND clock.due_at=attempt.update_deadline_at
    AND `+attemptCoverage+` AND a.withdrawn_at IS NULL
 )))
 )`, enrolment, commandUUID, now).Scan(&allowed)
	if err != nil || !allowed {
		return false, err
	}
	return updateOnlyCommandAllows(ctx, tx, enrolment, commandUUID, now)
}

// updateOnlyCommandAllows does not turn a newer list into a replacement for
// the original citation. It can only stop a send when the current Mac no
// longer reports an older installed version. Asset downloads keep the issued
// delivery checks, not a new install decision in the middle of an install.
func updateOnlyCommandAllows(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, commandUUID string, now time.Time) (bool, error) {
	limits, err := LimitsV1()
	if err != nil {
		return false, err
	}
	var bundle, field, target string
	var raw []byte
	var observedAt *time.Time
	err = tx.QueryRow(ctx, `SELECT i.target_bundle_identifier,i.target_version_field,d.expected_version,
 latest.raw_payload,latest.received_at
 FROM mdm_enterprise_application_deliveries d
 JOIN mdm_package_catalogue_delivery_attempts a ON a.delivery_id=d.id AND a.update_only
 JOIN mdm_package_catalogue_items i ON i.id=a.item_id
 LEFT JOIN LATERAL (
  SELECT CASE WHEN octet_length(proof.raw_payload)<=$3 THEN proof.raw_payload END AS raw_payload, proof.received_at`+
		CurrentStandingInventory+` WHERE proof.enrolment_id=d.enrolment_id
  ORDER BY proof.received_at DESC,proof.queue_id DESC LIMIT 1
 ) latest ON true WHERE d.enrolment_id=$1 AND d.command_uuid=$2`,
		enrolment, commandUUID, limits.SweepInventoryBytes).Scan(&bundle, &field, &target, &raw, &observedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return true, nil
	}
	if err != nil || observedAt == nil || observedAt.Before(now.Add(-limits.InventoryFreshness)) || observedAt.After(now) || raw == nil {
		return false, err
	}
	known, err := MacReleasesTx(ctx, tx, bundle, target, enrolment, now)
	if err != nil {
		return false, err
	}
	state, version, ambiguous := ObserveAssignmentApplication(raw, bundle, field, limits.ObservedVersionBytes, known...)
	order := CompareListed(version, target, SharedBuilds(version, known), limits, CompareAssignmentVersions)
	return state == "reported" && !ambiguous && (order == -1 || order == MayBeOlder), nil
}
