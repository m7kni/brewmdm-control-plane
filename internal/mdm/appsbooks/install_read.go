package appsbooks

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// Install outcome states. Blocked includes a current hold on delivery. The
// install- group reads the queued InstallApplication command, where
// install-acknowledged means the device accepted the command, not that inventory
// shows the app. The declaration- group and installed read the device's
// app.managed.list status for the published declaration: installed is the
// device reporting the app managed, and install-failed is shared by both routes.
const (
	InstallAwaitingBundle      = "awaiting-bundle"
	InstallAwaitingLicence     = "awaiting-licence"
	InstallAwaitingDelivery    = "awaiting-delivery"
	InstallBlocked             = "blocked"
	InstallLicenceRejected     = "licence-rejected"
	InstallLicenceFailed       = "licence-failed"
	InstallQueued              = "install-queued"
	InstallAcknowledged        = "install-acknowledged"
	InstallFailed              = "install-failed"
	InstallParked              = "install-parked"
	InstallResultUnavailable   = "install-result-unavailable"
	InstallDeclarationAssigned = "declaration-assigned"
	InstallDeclarationReported = "declaration-reported"
	InstallManaged             = "installed"
	installProjectionSelector  = `i.enrolment_id,i.unit_id,i.adam_id,i.pricing_param,i.install_mode,b.bundle_identifier,
 CASE
  WHEN i.refusal IS NOT NULL THEN i.refusal
  WHEN i.declaration_id IS NOT NULL THEN 'declaration-assigned'
  WHEN i.queue_id IS NOT NULL THEN CASE q.state WHEN 'acknowledged' THEN 'install-acknowledged' WHEN 'failed' THEN 'install-failed' WHEN 'parked' THEN 'install-parked' ELSE 'install-queued' END
  WHEN i.queued_at IS NOT NULL AND (i.queued_authentication_generation IS NULL OR dev.authentication_generation IS NULL OR i.queued_authentication_generation=dev.authentication_generation) THEN 'install-result-unavailable'
  WHEN b.adam_id IS NULL THEN 'awaiting-bundle'
  WHEN l.assigned AND NOT l.uncertain THEN CASE WHEN i.waiting_reason IS NULL THEN 'awaiting-delivery' ELSE 'blocked' END
  ELSE 'awaiting-licence' END,
 CASE
  WHEN i.refusal IS NULL AND (i.declaration_id IS NOT NULL OR q.state='queued'
   OR (q.state='in_flight' AND q.sent_at IS NOT NULL AND EXISTS (
    SELECT 1 FROM mdm_commands c WHERE c.id=q.command_id AND c.expires_at>statement_timestamp())))
   AND EXISTS (` + livePatcherTitleClaimsSQL + `
    AND claim.enrolment_id=i.enrolment_id AND lower(item.target_bundle_identifier)=lower(b.bundle_identifier))
   THEN CASE WHEN i.declaration_id IS NULL AND q.state='in_flight'
    THEN 'The install command was already sent. Another send is paused while App Auto-Patch holds this title.'
    ELSE '` + patcherTitleHeld + `' END
  WHEN i.refusal IS NULL AND i.declaration_id IS NULL AND i.queue_id IS NULL
  AND (i.queued_at IS NULL OR (i.queued_authentication_generation IS NOT NULL AND dev.authentication_generation IS NOT NULL AND i.queued_authentication_generation<>dev.authentication_generation))
  AND b.adam_id IS NOT NULL AND l.assigned AND NOT l.uncertain THEN i.waiting_reason END,
 CASE WHEN i.refusal IS NULL AND i.declaration_id IS NOT NULL AND i.waiting_reason<>'` + patcherTitleHeld + `' THEN i.waiting_reason END,
 COALESCE(q.updated_at,i.queued_at,i.declared_at,i.created_at),d.identifier,r.status,r.raw_payload
FROM mdm_apps_books_installs i
JOIN mdm_enrolments e ON e.id=i.enrolment_id
JOIN mdm_devices dev ON dev.device_channel_id=e.device_channel_id
LEFT JOIN mdm_declarations d ON d.id=i.declaration_id
LEFT JOIN mdm_apps_books_asset_bundles b ON b.adam_id=i.adam_id
LEFT JOIN mdm_apps_books_assignments l ON l.unit_id=i.unit_id AND l.adam_id=i.adam_id AND l.pricing_param=i.pricing_param AND l.serial_number=` + installLicenceHolderSQL + `
LEFT JOIN mdm_enrolment_queue q ON q.id=i.queue_id AND q.enrolment_id=i.enrolment_id
LEFT JOIN mdm_command_results r ON r.queue_id=q.id AND r.command_id=q.command_id AND r.enrolment_id=q.enrolment_id
 AND i.refusal IS NULL AND i.declaration_id IS NULL AND q.state='failed' AND r.status IN ('Error','CommandFormatError')`
)

// AssignmentInstall is one device's install outcome for an assignment. Reason
// can explain a delivery blocker or a failed install command. For a declared
// app, it can carry a documented install error code, the reported app state,
// or the reported update state when the device says the app is managed.
type AssignmentInstall struct {
	InstallMode      string    `json:"installMode"`
	State            string    `json:"state"`
	Reason           *string   `json:"reason"`
	BundleIdentifier *string   `json:"bundleIdentifier"`
	At               time.Time `json:"at"`
	// ReportedVersion is the version the device last reported for a declared
	// app, absent when it reported none.
	ReportedVersion *string `json:"reportedVersion,omitempty"`
	// ModeChangeReason is why a declared app is still on InstallMode although
	// the assignment now asks for the other mode.
	ModeChangeReason *string `json:"modeChangeReason,omitempty"`
}

// DeviceInstall is the same outcome from the device's side, one per assigned app.
type DeviceInstall struct {
	UnitID           uuid.UUID `json:"unitId"`
	AdamID           string    `json:"adamId"`
	PricingParam     string    `json:"pricingParam"`
	BundleIdentifier *string   `json:"bundleIdentifier"`
	InstallMode      string    `json:"installMode"`
	State            string    `json:"state"`
	Reason           *string   `json:"reason"`
	At               time.Time `json:"at"`
	ReportedVersion  *string   `json:"reportedVersion,omitempty"`
	ModeChangeReason *string   `json:"modeChangeReason,omitempty"`
}

// DeviceInstallRead lists the app installs assignments have created for one
// enrolment. An enrolment no assignment reaches has an empty list.
type DeviceInstallRead struct {
	AsOf     time.Time       `json:"asOf"`
	Installs []DeviceInstall `json:"installs"`
	// The Mac status projection is omitted for other platforms. An empty
	// array means no eligible evidence for this exact Mac enrolment.
	Assignments *[]DeviceAssignmentStatus `json:"assignments,omitempty"`
	// ManagementApp is set only for an iPhone or iPad: whether its current
	// managed app report shows the management app named in Settings
	// (ManagementApp* states). An Optional offer shows on the device only
	// once that app is installed. It is advice and never blocks an assignment.
	ManagementApp *string `json:"managementApp,omitempty"`
}

// DeviceAssignmentStatus keeps assignment intent, serial-scoped Apple evidence,
// and an authenticated device observation independent.
type DeviceAssignmentStatus struct {
	UnitID           uuid.UUID             `json:"unitId"`
	AdamID           string                `json:"adamId"`
	PricingParam     string                `json:"pricingParam"`
	BundleIdentifier *string               `json:"bundleIdentifier"`
	InstallMode      *string               `json:"installMode"`
	Coverage         string                `json:"coverage"`
	Allocation       string                `json:"allocation"`
	AllocationAt     *time.Time            `json:"allocationAt"`
	Observation      *DeviceAppObservation `json:"observation"`
}

// DeviceAppObservation is positive evidence at the named source and time, not
// a delivery acknowledgement or a claim that an app is still installed today.
type DeviceAppObservation struct {
	Source string    `json:"source"`
	At     time.Time `json:"at"`
}

type installProjection struct {
	Enrolment   uuid.UUID
	Unit        uuid.UUID
	Adam        string
	Pricing     string
	Install     AssignmentInstall
	Declaration *string
}

func readInstallProjection(ctx context.Context, tx pgx.Tx, where string, limit int, args ...any) ([]installProjection, error) {
	rows, err := tx.Query(ctx, `SELECT `+installProjectionSelector+` WHERE i.retired_at IS NULL AND `+where+` ORDER BY i.unit_id,i.adam_id,i.pricing_param,i.enrolment_id LIMIT `+strconv.Itoa(limit), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []installProjection
	for rows.Next() {
		var row installProjection
		var failureStatus *string
		var failureResult []byte
		if err := rows.Scan(&row.Enrolment, &row.Unit, &row.Adam, &row.Pricing, &row.Install.InstallMode, &row.Install.BundleIdentifier, &row.Install.State, &row.Install.Reason, &row.Install.ModeChangeReason, &row.Install.At, &row.Declaration, &failureStatus, &failureResult); err != nil {
			return nil, err
		}
		// A hold can block delivery after publication or queueing. Keep the
		// declaration identifier so a device observation still takes precedence.
		// An in-flight command instead keeps its queue outcome: only another
		// send is paused, and the original can still get a device result.
		if row.Install.Reason != nil && *row.Install.Reason == patcherTitleHeld {
			row.Install.State = InstallBlocked
		}
		if row.Install.State == InstallFailed {
			reason := "The server recorded a failed command without a device error."
			if failureStatus != nil {
				failure := command.HistoryFailure(*failureStatus, failureResult)
				reason = failure.Reason
				if failure.Code != nil {
					reason = "Device error code " + *failure.Code + "."
				}
			}
			row.Install.Reason = &reason
		}
		row.Install.At = row.Install.At.UTC()
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	return out, readDeclaredOutcomes(ctx, tx, out)
}

// readDeclaredOutcomes replaces the delivery state with what the device last
// reported for the published declaration, read from the current-generation
// status projection in the caller's snapshot. A device whose projection is
// missing, stale or unreadable keeps the delivery state.
func readDeclaredOutcomes(ctx context.Context, tx pgx.Tx, rows []installProjection) error {
	var ids []uuid.UUID
	seen := map[uuid.UUID]bool{}
	for _, row := range rows {
		if row.Declaration != nil && !seen[row.Enrolment] {
			seen[row.Enrolment] = true
			ids = append(ids, row.Enrolment)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	facts, err := statusfacts.ReadEnrolments(ctx, tx, ids)
	if err != nil {
		return err
	}
	var failedRows []int
	var enrolments, reports []uuid.UUID
	var identifiers, declarations []string
	for index, row := range rows {
		if row.Declaration == nil {
			continue
		}
		if result, found := facts[row.Enrolment]; found && result.Err == nil {
			outcome, witness := declaredOutcome(result.DeviceFacts, *row.Declaration, row.Install)
			rows[index].Install = outcome
			if witness.ReportID != uuid.Nil && row.Install.BundleIdentifier != nil && witness.Identifier == *row.Install.BundleIdentifier {
				failedRows = append(failedRows, index)
				enrolments = append(enrolments, row.Enrolment)
				reports = append(reports, witness.ReportID)
				identifiers = append(identifiers, witness.Identifier)
				declarations = append(declarations, *row.Declaration)
			}
		}
	}
	if len(failedRows) == 0 {
		return nil
	}
	// The typed entry already proved its report belongs to the enrolment and
	// current generation. Read only the install code from that same app fact.
	results, err := tx.Query(ctx, `SELECT wanted.ordinality, matched.code
FROM unnest($1::uuid[], $2::uuid[], $3::text[], $4::text[]) WITH ORDINALITY
 AS wanted(enrolment, report, app_identifier, declaration, ordinality)
JOIN mdm_declaration_status_facts fact ON fact.enrolment_id=wanted.enrolment AND fact.report_id=wanted.report
 AND `+statusfacts.CurrentGenerationFactPredicate("fact")+`
 AND fact.path='app.managed.list[' || wanted.app_identifier || ']' AND fact.status_item='app.managed.list'
 AND fact.value->>'identifier'=wanted.app_identifier AND fact.value->>'declaration-identifier'=wanted.declaration
 AND fact.value->>'state'='failed'
CROSS JOIN LATERAL (
 SELECT reason.value->>'code' AS code
 FROM jsonb_array_elements(CASE WHEN jsonb_typeof(fact.value->'reasons')='array'
  THEN fact.value->'reasons' ELSE '[]'::jsonb END) WITH ORDINALITY AS reason(value, ordinality)
 WHERE reason.value->>'code'=ANY($5::text[])
 ORDER BY reason.ordinality LIMIT 1
) matched`, enrolments, reports, identifiers, declarations, declaredInstallReasonCodes[:])
	if err != nil {
		return err
	}
	defer results.Close()
	for results.Next() {
		var ordinal int
		var code string
		if err := results.Scan(&ordinal, &code); err != nil {
			return err
		}
		rows[failedRows[ordinal-1]].Install.Reason = &code
	}
	return results.Err()
}

// Install reasons from the same Apple app.managed.list revision as the typed
// status registry. Update reasons describe updates and cannot explain a failed install.
var declaredInstallReasonCodes = [...]string{
	"Error.AppStoreDisabled", "Error.DownloadFailed", "Error.DuplicateConfiguredApp",
	"Error.InstallFailed", "Error.InvalidAppID", "Error.InvalidCodeSignature",
	"Error.IsSystemApp", "Error.LicenseNotFound", "Error.NotAnApp", "Error.NotSupported",
	"Error.UnmanagedAppAlreadyInstalled", "Error.UserRejected",
}

type declaredInstallFailureWitness struct {
	Identifier string
	ReportID   uuid.UUID
}

// declaredOutcome reads the app.managed.list entry the device attributes to the
// declaration. managed is installed, even if an update is in progress or has
// failed; failed is install-failed. Other states are declaration-reported with
// that state as the reason. No entry, or a list the device has not reported,
// leaves the outcome unchanged.
func declaredOutcome(facts statusfacts.DeviceFacts, declaration string, assigned AssignmentInstall) (AssignmentInstall, declaredInstallFailureWitness) {
	for _, item := range facts.Items {
		if item.StatusItem != "app.managed.list" || (item.State != "reported" && item.State != "partial") {
			continue
		}
		var apps []struct {
			Identifier  string    `json:"identifier"`
			ReportID    uuid.UUID `json:"reportId"`
			Declaration string    `json:"declaration-identifier"`
			State       string    `json:"state"`
			UpdateState *string   `json:"update-state"`
			Version     string    `json:"version"`
			Short       string    `json:"short-version"`
			ObservedAt  time.Time `json:"observedAt"`
		}
		if json.Unmarshal(item.Value, &apps) != nil {
			return assigned, declaredInstallFailureWitness{}
		}
		for _, app := range apps {
			if app.Declaration != declaration || app.State == "" {
				continue
			}
			outcome := assigned
			outcome.Reason = nil
			if !app.ObservedAt.IsZero() {
				outcome.At = app.ObservedAt.UTC()
			}
			if version := cmp.Or(app.Short, app.Version); version != "" {
				outcome.ReportedVersion = &version
			}
			switch app.State {
			case "managed":
				outcome.State, outcome.Reason = InstallManaged, app.UpdateState
			case "failed":
				outcome.State = InstallFailed
				return outcome, declaredInstallFailureWitness{Identifier: app.Identifier, ReportID: app.ReportID}
			default:
				state := app.State
				outcome.State, outcome.Reason = InstallDeclarationReported, &state
			}
			return outcome, declaredInstallFailureWitness{}
		}
	}
	return assigned, declaredInstallFailureWitness{}
}

// readAssignmentInstalls attaches each listed device's install outcome for the
// exact asset. A device no install row reaches (no verified identity, not yet
// reconciled) has none.
func (s *CatalogueService) readAssignmentInstalls(ctx context.Context, tx pgx.Tx, unit uuid.UUID, asset Asset, out *AssignmentDeviceRead) error {
	if len(out.Devices) == 0 {
		return nil
	}
	ids := make([]uuid.UUID, 0, len(out.Devices))
	for _, device := range out.Devices {
		ids = append(ids, device.EnrolmentID)
	}
	rows, err := readInstallProjection(ctx, tx, `i.unit_id=$1 AND i.adam_id=$2 AND i.pricing_param=$3 AND i.enrolment_id=ANY($4::uuid[])`, len(ids), unit, asset.AdamID, asset.PricingParam, ids)
	if err != nil {
		return err
	}
	byEnrolment := make(map[uuid.UUID]AssignmentInstall, len(rows))
	for _, row := range rows {
		byEnrolment[row.Enrolment] = row.Install
	}
	for index := range out.Devices {
		if install, found := byEnrolment[out.Devices[index].EnrolmentID]; found {
			out.Devices[index].Install = &install
		}
	}
	return nil
}

// enrolmentSourcesCTE has the source paths of coveredInstallsCTE, anchored to
// enrolment $1 rather than a library.
const enrolmentSourcesCTE = `sources AS (
 SELECT unit_id,adam_id,pricing_param,install_mode,NULL::uuid AS group_assignment_id,assigned_at
 FROM mdm_apps_books_enrolment_assignments WHERE enrolment_id=$1 AND removed_at IS NULL
 UNION ALL
 SELECT a.unit_id,a.adam_id,a.pricing_param,` + requestedModeSQL + `$1` + requestedModeEndSQL + `,a.id,a.assigned_at
 FROM device_group_enrolment_memberships m JOIN device_groups g ON g.id=m.group_id AND g.current_revision=m.revision
 JOIN mdm_apps_books_group_assignments a ON a.group_id=g.id AND a.removed_at IS NULL
 WHERE m.enrolment_id=$1
 UNION ALL
 SELECT a.unit_id,a.adam_id,a.pricing_param,` + requestedModeSQL + `$1` + requestedModeEndSQL + `,a.id,a.assigned_at
 FROM mdm_enrolments e JOIN mdm_agent_device_correlations c ON e.device_channel_id=c.device_channel_id AND c.status='verified'
 JOIN managed_endpoints endpoint ON endpoint.id=c.agent_device_id AND endpoint.status='active'
 JOIN device_group_memberships m ON m.endpoint_id=endpoint.id
 JOIN device_groups g ON g.id=m.group_id AND g.current_revision=m.revision
 JOIN mdm_apps_books_group_assignments a ON a.group_id=g.id AND a.removed_at IS NULL
 WHERE e.id=$1 AND NOT EXISTS (SELECT 1 FROM mdm_agent_device_correlations other
  WHERE other.agent_device_id=endpoint.id AND other.id<>c.id AND other.status IN ('verified','high'))
)`

// History is admitted only by the enrolment, never by serial. Only then can its
// verified current serial select Apple ledger evidence.
const macAssignmentStatusSQL = `WITH ` + enrolmentSourcesCTE + `, covered AS (
 SELECT unit_id,adam_id,pricing_param,CASE WHEN bool_or(install_mode='required') THEN 'Required' ELSE 'Optional' END AS install_mode
 FROM sources GROUP BY unit_id,adam_id,pricing_param
), keys AS (
 SELECT unit_id,adam_id,pricing_param FROM covered
 UNION SELECT unit_id,adam_id,pricing_param FROM mdm_apps_books_installs WHERE enrolment_id=$1 AND serial_number=$2
 UNION SELECT unit_id,adam_id,pricing_param FROM mdm_apps_books_licence_targets WHERE enrolment_id=$1 AND serial_number=$2
 UNION SELECT unit_id,adam_id,pricing_param FROM mdm_apps_books_enrolment_assignments WHERE enrolment_id=$1 AND removed_at IS NOT NULL
)
SELECT k.unit_id,k.adam_id,k.pricing_param,b.bundle_identifier,
 COALESCE(c.install_mode,i.install_mode,direct.install_mode),
 CASE WHEN c.unit_id IS NOT NULL THEN 'covered' ELSE 'withdrawn' END,
 CASE WHEN l.uncertain THEN 'uncertain' WHEN l.assigned THEN 'assigned' WHEN l.confirmed_at IS NOT NULL THEN 'released' ELSE 'unknown' END,
 CASE WHEN NOT l.uncertain THEN l.confirmed_at END,
 d.identifier,i.declared_at,CASE WHEN q.state='acknowledged' THEN q.updated_at END
FROM keys k LEFT JOIN covered c USING(unit_id,adam_id,pricing_param)
LEFT JOIN mdm_apps_books_asset_bundles b USING(adam_id)
LEFT JOIN LATERAL (
 SELECT i.id,i.install_mode,i.declaration_id,i.declared_at,i.queued_authentication_generation,i.queue_id
 FROM mdm_apps_books_installs i
 WHERE (i.unit_id,i.adam_id,i.pricing_param,i.enrolment_id,i.serial_number)=(k.unit_id,k.adam_id,k.pricing_param,$1,$2)
 ORDER BY (i.retired_at IS NULL) DESC,i.created_at DESC,i.id DESC LIMIT 1
) i ON true
LEFT JOIN LATERAL (
 SELECT CASE WHEN a.install_mode='required' THEN 'Required' ELSE 'Optional' END AS install_mode
 FROM mdm_apps_books_enrolment_assignments a
 WHERE (a.unit_id,a.adam_id,a.pricing_param,a.enrolment_id)=(k.unit_id,k.adam_id,k.pricing_param,$1)
 ORDER BY a.assigned_at DESC,a.id DESC LIMIT 1
) direct ON true
LEFT JOIN mdm_apps_books_licence_targets t ON (t.unit_id,t.adam_id,t.pricing_param,t.enrolment_id,t.serial_number)=(k.unit_id,k.adam_id,k.pricing_param,$1,$2)
LEFT JOIN mdm_apps_books_assignments l ON (l.unit_id,l.adam_id,l.pricing_param,l.serial_number)=(k.unit_id,k.adam_id,k.pricing_param,$2)
 AND (i.id IS NOT NULL OR t.enrolment_id IS NOT NULL)
LEFT JOIN mdm_enrolments e ON e.id=$1
LEFT JOIN mdm_devices dev ON dev.device_channel_id=e.device_channel_id
LEFT JOIN mdm_declarations d ON d.id=i.declaration_id
LEFT JOIN mdm_enrolment_queue q ON q.id=i.queue_id AND q.enrolment_id=e.id AND i.queued_authentication_generation=dev.authentication_generation
ORDER BY k.unit_id,k.adam_id,k.pricing_param LIMIT $3`

type macAssignmentEvidence struct {
	declaration       *string
	declaredAt, ackAt *time.Time
}

// readMacAssignmentStatus reports authored coverage, not present ability to
// deliver. licenceSerial only reads persisted target facts; the delivery
// planner can write and must not be used here.
func (s *CatalogueService) readMacAssignmentStatus(ctx context.Context, tx pgx.Tx, id uuid.UUID, out *DeviceInstallRead) (bool, error) {
	var mac, device bool
	err := tx.QueryRow(ctx, `SELECT COALESCE(d.platform='macos' OR d.operating_system='macOS',false),
 (e.enrolment_type='device' OR e.enrolment_type='user-enrollment-device' AND d.platform='ios') AND e.user_channel_id IS NULL AND e.enabled AND NOT e.checked_out
 FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=$1`, id).Scan(&mac, &device)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !mac {
		return device, nil
	}
	assignments := []DeviceAssignmentStatus{}
	out.Assignments = &assignments
	if !device {
		return false, nil
	}
	serial, platform, blocker, err := licenceSerial(ctx, tx, id)
	if err != nil || blocker != "" || platform != "macOS" {
		return false, err
	}
	rows, err := tx.Query(ctx, macAssignmentStatusSQL, id, serial, s.assign.CountedAssets+1)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	var evidence []macAssignmentEvidence
	var inventory, declarations bool
	for rows.Next() {
		var row DeviceAssignmentStatus
		var proof macAssignmentEvidence
		if err := rows.Scan(&row.UnitID, &row.AdamID, &row.PricingParam, &row.BundleIdentifier, &row.InstallMode, &row.Coverage,
			&row.Allocation, &row.AllocationAt, &proof.declaration, &proof.declaredAt, &proof.ackAt); err != nil {
			return false, err
		}
		if len(assignments) == s.assign.CountedAssets {
			return false, ErrAssignmentUnavailable
		}
		assignments = append(assignments, row)
		evidence = append(evidence, proof)
		inventory = inventory || proof.ackAt != nil && row.BundleIdentifier != nil
		declarations = declarations || proof.declaration != nil && row.BundleIdentifier != nil
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	rows.Close()
	var bundles map[string]bool
	var inventoryAt time.Time
	if inventory {
		bundles, inventoryAt, err = readMacInventoryObservation(ctx, tx, id, out.AsOf)
		if err != nil {
			return false, err
		}
	}
	var facts statusfacts.DeviceFacts
	if declarations {
		values, err := statusfacts.ReadEnrolments(ctx, tx, []uuid.UUID{id})
		if err != nil {
			return false, err
		}
		if value, ok := values[id]; ok && value.Err == nil {
			facts = value.DeviceFacts
		}
	}
	for index, proof := range evidence {
		row := &assignments[index]
		if row.BundleIdentifier == nil {
			continue
		}
		bundle := *row.BundleIdentifier
		if proof.declaration != nil && proof.declaredAt != nil {
			if at := managedAppObservation(facts, *proof.declaration, bundle); !at.IsZero() && !at.Before(*proof.declaredAt) && !at.After(out.AsOf) {
				row.Observation = &DeviceAppObservation{Source: "declaration", At: at}
			}
		} else if proof.ackAt != nil && bundles[bundle] && !inventoryAt.Before(*proof.ackAt) {
			row.Observation = &DeviceAppObservation{Source: "inventory", At: inventoryAt}
		}
	}
	return true, nil
}

func readMacInventoryObservation(ctx context.Context, tx pgx.Tx, id uuid.UUID, now time.Time) (map[string]bool, time.Time, error) {
	limits, err := observation.LimitsV1()
	if err != nil {
		return nil, time.Time{}, err
	}
	var raw []byte
	var at time.Time
	err = tx.QueryRow(ctx, `SELECT CASE WHEN octet_length(proof.raw_payload)<=$2 THEN proof.raw_payload END,proof.received_at`+
		observation.CurrentStandingInventory+` WHERE proof.enrolment_id=$1 ORDER BY proof.received_at DESC,proof.queue_id DESC LIMIT 1`,
		id, limits.SweepInventoryBytes).Scan(&raw, &at)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, time.Time{}, nil
	}
	if err != nil {
		return nil, time.Time{}, err
	}
	if at.After(now) || at.Before(now.Add(-limits.InventoryFreshness)) {
		return nil, time.Time{}, nil
	}
	return observation.SettledInstalledBundles(raw), at.UTC(), nil
}

func managedAppObservation(facts statusfacts.DeviceFacts, declaration, bundle string) time.Time {
	for _, item := range facts.Items {
		// A partial list can prove a matching entry, not a missing one.
		if item.StatusItem != "app.managed.list" || (item.State != "reported" && item.State != "partial") {
			continue
		}
		var apps []struct {
			Bundle      string    `json:"identifier"`
			Declaration string    `json:"declaration-identifier"`
			State       string    `json:"state"`
			At          time.Time `json:"observedAt"`
		}
		if json.Unmarshal(item.Value, &apps) != nil {
			break
		}
		for _, app := range apps {
			if app.Bundle == bundle && app.Declaration == declaration && app.State == "managed" {
				return app.At.UTC()
			}
		}
	}
	return time.Time{}
}

// readHandheldManagementApp sets the management app state for an iPhone or
// iPad. Any other platform keeps its read unchanged.
func readHandheldManagementApp(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, out *DeviceInstallRead) error {
	var handheld bool
	err := tx.QueryRow(ctx, `SELECT COALESCE(d.platform='ios' OR d.operating_system IN ('iOS','iPadOS'),false)
 FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=$1`, enrolment).Scan(&handheld)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if !handheld {
		return nil
	}
	state, err := readHandheldManagementState(ctx, tx, enrolment)
	if err != nil {
		return err
	}
	out.ManagementApp = &state
	return nil
}

// ReadDeviceInstalls reauthorizes FleetRead in one read-only snapshot.
func (s *CatalogueService) ReadDeviceInstalls(ctx context.Context, session auth.Session, enrolment uuid.UUID) (DeviceInstallRead, error) {
	if s == nil || ctx == nil || enrolment == uuid.Nil {
		return DeviceInstallRead{}, ErrInvalid
	}
	out := DeviceInstallRead{Installs: []DeviceInstall{}}
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		out.AsOf = now.UTC()
		if err := auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.FleetRead); errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrAssignmentForbidden
		} else if err != nil {
			return err
		}
		showLegacy, err := s.readMacAssignmentStatus(ctx, tx, enrolment, &out)
		if err != nil || !showLegacy {
			return err
		}
		where := `i.enrolment_id=$1`
		if out.Assignments != nil {
			where += ` AND i.serial_number=dev.serial_number AND (i.queue_id IS NULL OR i.queued_authentication_generation=dev.authentication_generation)`
		}
		rows, err := readInstallProjection(ctx, tx, where, s.assign.CountedAssets+1, enrolment)
		if err != nil {
			return err
		}
		if len(rows) > s.assign.CountedAssets {
			return ErrAssignmentUnavailable
		}
		for _, row := range rows {
			out.Installs = append(out.Installs, DeviceInstall{UnitID: row.Unit, AdamID: row.Adam, PricingParam: row.Pricing,
				InstallMode: row.Install.InstallMode, BundleIdentifier: row.Install.BundleIdentifier, State: row.Install.State, Reason: row.Install.Reason, At: row.Install.At, ReportedVersion: row.Install.ReportedVersion, ModeChangeReason: row.Install.ModeChangeReason})
		}
		if out.Assignments != nil {
			return nil
		}
		return readHandheldManagementApp(ctx, tx, enrolment, &out)
	})
	if errors.Is(err, ErrAssignmentForbidden) {
		return DeviceInstallRead{}, err
	}
	if err != nil {
		return DeviceInstallRead{}, ErrAssignmentUnavailable
	}
	return out, nil
}
