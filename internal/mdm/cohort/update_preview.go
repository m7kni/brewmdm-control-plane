package cohort

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/softwareupdate"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

const bootstrapRequiredFactPath = "SecurityInfo/SecurityInfo/BootstrapTokenRequiredForSoftwareUpdate"

func readIOSUpdateTarget(ctx context.Context, tx pgx.Tx, id uuid.UUID) (generation, refusal string, err error) {
	generation, refusal, err = mdm.ReadIOSCohortUpdateTargetTx(ctx, tx, id)
	if err == nil && refusal == "" {
		refusal, err = declarative.IOSUpdateCapabilityRefusalTx(ctx, tx, id)
	}
	return generation, refusal, err
}

// readIOSUpdateTargets is readIOSUpdateTarget for many enrolments.
func readIOSUpdateTargets(ctx context.Context, tx pgx.Tx, ids []uuid.UUID) (map[uuid.UUID]iosTarget, error) {
	targets, err := mdm.ReadIOSCohortUpdateTargetsTx(ctx, tx, ids)
	if err != nil {
		return nil, err
	}
	result := make(map[uuid.UUID]iosTarget, len(targets))
	eligible := []uuid.UUID{}
	for id, target := range targets {
		result[id] = iosTarget{generation: target.Generation, refusal: target.Refusal}
		if target.Refusal == "" {
			eligible = append(eligible, id)
		}
	}
	refusals, err := declarative.IOSUpdateCapabilityRefusalsTx(ctx, tx, eligible)
	if err != nil {
		return nil, err
	}
	for id, refusal := range refusals {
		target := result[id]
		target.refusal = refusal
		result[id] = target
	}
	return result, nil
}

// UpdatePreview explains the effective update policy of enrolled Macs, iPhones and iPads from
// already-published cohort grants, the stored catalogue snapshot, reported
// status facts and bootstrap-token state. It reads one repeatable-read snapshot,
// writes nothing and sends nothing; a device lacking evidence reads unknown.
func (s *Service) UpdatePreview(ctx context.Context, session auth.Session) (softwareupdate.Preview, error) {
	ctx, cancel := s.operationContext(ctx)
	defer cancel()
	var result softwareupdate.Preview
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := s.readAuthority(ctx, tx, session); err != nil {
			return err
		}
		input := softwareupdate.PreviewInput{Complete: true, BootstrapFactsMaxAge: secondsBound(s.limits.FactsMaxAgeSeconds)}
		var err error
		if input.Now, err = store.DatabaseNow(ctx, tx); err != nil {
			return err
		}
		if input.Policies, err = s.updatePolicies(ctx, tx, &input.Complete); err != nil {
			return err
		}
		if input.Catalogue, input.CatalogueFetchedAt, input.CatalogueLastError, input.CatalogueCurrent, err = readCurrentCatalogue(ctx, tx); err != nil {
			return err
		}
		var effectiveOnly []softwareupdate.PolicyInput
		devicesComplete := true
		if input.Devices, effectiveOnly, err = s.updateDevices(ctx, tx, input.Now, input.Policies, &devicesComplete); err != nil {
			return err
		}
		input.MacLatestDeviceListPartial = !devicesComplete
		input.Complete = input.Complete && devicesComplete
		input.Policies = append(input.Policies, effectiveOnly...)
		if input.Latest, err = latestInputs(ctx, tx); err != nil {
			return err
		}
		result = softwareupdate.BuildPreview(input)
		encoded, err := json.Marshal(result)
		if err != nil || uint64(len(encoded)) > s.limits.ResponseBytes {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return softwareupdate.Preview{}, err
	}
	return result, nil
}

// latestInputs are the stored enforce-latest intents with their accepted target
// and stored hardware group resolutions. BuildPreview resolves each against the
// same catalogue, clock and devices as the rest of the preview, so each group
// shows what a re-resolution would store. Without an intent the preview's latest
// list is empty.
func latestInputs(ctx context.Context, tx pgx.Tx) ([]softwareupdate.RoleLatestInput, error) {
	stored, err := softwareupdate.LoadLatest(ctx, tx, false)
	if err != nil {
		return nil, err
	}
	inputs := make([]softwareupdate.RoleLatestInput, 0, len(stored))
	for _, item := range stored {
		groups, err := softwareupdate.LoadLatestGroups(ctx, tx, item.Role)
		if err != nil {
			return nil, err
		}
		inputs = append(inputs, softwareupdate.RoleLatestInput{Role: item.Role, Intent: item.Intent, IntentSetAt: item.IntentSetAt, Prior: item.Prior, StoredGroups: groups})
	}
	return inputs, nil
}

// latestEnrolmentPredicate selects the enrolments the update preview and the
// enforce-latest owner routes count. Ineligible mobile devices stay visible.
const latestEnrolmentPredicate = `d.platform IN ('macos','ios') AND e.enrolment_type IN ('device','user-enrollment-device') AND e.enabled AND NOT e.checked_out`

// LatestDevicesComplete reports whether every managed target fits the target
// bound, in one bounded query that reads no device. It is the completeness half
// of LatestDevices, for a caller that does not need the devices themselves.
func (s *Service) LatestDevicesComplete(ctx context.Context, tx pgx.Tx) (bool, error) {
	var found uint64
	err := tx.QueryRow(ctx, `SELECT count(*) FROM (SELECT 1 FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE `+latestEnrolmentPredicate+` LIMIT $1) bounded`, signedBound(s.limits.Targets+1)).Scan(&found)
	return found <= s.limits.Targets, err
}

// LatestDevices reads each cohort's devices (hardware identifier and reported OS
// version) for the enforce-latest owner routes. The boolean is false when the
// list was cut at the target bound. It is the softwareupdate.LatestDeviceSource
// of the composed runtime.
func (s *Service) LatestDevices(ctx context.Context, tx pgx.Tx) (map[string][]softwareupdate.LatestDevice, bool, error) {
	return s.latestDevices(ctx, tx, func(string) bool { return true })
}

// LatestRoleDevices reads one cohort's devices alone: every enrolment's role is
// looked up, but the status facts only for the cohort's own members. It is the
// softwareupdate.LatestRoleDeviceSource of the composed runtime.
func (s *Service) LatestRoleDevices(ctx context.Context, tx pgx.Tx, role string) ([]softwareupdate.LatestDevice, bool, error) {
	byRole, complete, err := s.latestDevices(ctx, tx, func(candidate string) bool { return candidate == role })
	if err != nil {
		return nil, false, err
	}
	return byRole[role], complete, nil
}

// latestDevices is the enforce-latest device reader. Unlike the update preview
// it needs only each device's cohort and reported facts, so it reads no
// effective policy revision and holds no policy bytes: its cost is the one
// bounded ID query plus role, iOS eligibility, status and receipt windows and any active group verdicts.
// It reads facts only for the wanted scopes. Content the facts reader refuses leaves that device's
// facts unknown (the resolver then holds it); a database or context failure
// aborts the transaction instead of being read as "no evidence".
func (s *Service) latestDevices(ctx context.Context, tx pgx.Tx, wanted func(role string) bool) (map[string][]softwareupdate.LatestDevice, bool, error) {
	rows, err := tx.Query(ctx, `WITH scope AS MATERIALIZED (SELECT `+latestActiveGroupIDs+` AS ids,clock_timestamp() AS now)
 SELECT e.id, d.platform, scope.ids, scope.now, CASE WHEN d.platform='macos' AND cardinality(scope.ids)>0 THEN `+latestCorrelatedAgent+` END
 FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) CROSS JOIN scope WHERE `+latestEnrolmentPredicate+` ORDER BY e.id LIMIT $1`, signedBound(s.limits.Targets+1))
	if err != nil {
		return nil, false, err
	}
	type target struct {
		id       uuid.UUID
		platform string
		agent    *uuid.UUID
	}
	var targets []target
	var selector latestScopeSelector
	var now time.Time
	for rows.Next() {
		var item target
		if err = rows.Scan(&item.id, &item.platform, &selector.ids, &now, &item.agent); err != nil {
			rows.Close()
			return nil, false, err
		}
		targets = append(targets, item)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, false, err
	}
	complete := true
	if uint64(len(targets)) > s.limits.Targets {
		targets, complete = targets[:s.limits.Targets], false
	}
	devices := make([]softwareupdate.DeviceInput, 0, len(targets))
	wantMac := wanted("laptop") || wanted("server") || slices.ContainsFunc(selector.ids, wanted)
	wantIOS := wanted(softwareupdate.LatestIOSRole)
	var macs, mobiles []uuid.UUID
	for _, item := range targets {
		if wantMac && item.platform == "macos" {
			macs = append(macs, item.id)
		} else if wantIOS && item.platform == "ios" {
			mobiles = append(mobiles, item.id)
		}
	}
	roles := newTargetWindow(s.readAhead, macs, readProfileRoles)
	ios := newTargetWindow(s.readAhead, mobiles, readIOSUpdateTargets)
	var selected []uuid.UUID
	var until time.Time
	for _, item := range targets {
		device := softwareupdate.DeviceInput{ID: item.id.String()}
		if item.platform == "ios" {
			if !wantIOS {
				continue
			}
			mobile, err := ios.get(ctx, tx, item.id)
			if err != nil {
				return nil, false, err
			}
			device.Role = softwareupdate.LatestIOSRole
			device.UpdateRefusal = mobile.refusal
		} else {
			if !wantMac {
				continue
			}
			lineage, err := roles.get(ctx, tx, item.id)
			if err != nil {
				return nil, false, err
			}
			if !lineage.role.Current {
				continue
			}
			device.Role = lineage.role.Role
			device.LatestGroup, err = selector.winner(ctx, tx, s, item.id, item.agent, now, &until)
			if err != nil {
				return nil, false, err
			}
			key := device.Role
			if device.LatestGroup != "" {
				key = device.LatestGroup
			}
			if !wanted(key) {
				continue
			}
		}
		devices = append(devices, device)
		selected = append(selected, item.id)
	}
	// Read only after the role and winning group have selected this
	// enrolment. A refused window narrows to isolate unreadable evidence.
	window := newTargetWindow(s.readAhead, selected, softwareupdate.ReadLatestDeviceFactsTx)
	for i, id := range selected {
		facts, err := window.get(ctx, tx, id)
		var database *pgconn.PgError
		if errors.As(err, &database) {
			return nil, false, err
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, false, ctxErr
		}
		if err == nil {
			devices[i].Facts = facts
		}
	}
	return softwareupdate.LatestDevicesByRole(devices), complete, nil
}

func (s *Service) updatePolicies(ctx context.Context, tx pgx.Tx, complete *bool) ([]softwareupdate.PolicyInput, error) {
	rows, err := tx.Query(ctx, `SELECT r.id::text,r.body FROM mdm_cohort_desired_heads head JOIN mdm_cohort_desired_revisions r ON r.id=head.revision_id WHERE r.kind=$2 AND NOT EXISTS(SELECT 1 FROM mdm_configuration_withdrawal_receipts withdrawal WHERE withdrawal.publication_id=head.publication_id) ORDER BY head.workload_id LIMIT $1`, signedBound(s.limits.Workloads)+1, string(UpdateWorkload))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	policies := []softwareupdate.PolicyInput{}
	var sourceBytes uint64
	for rows.Next() {
		var revisionID string
		var raw []byte
		if err = rows.Scan(&revisionID, &raw); err != nil {
			return nil, err
		}
		sourceBytes += uint64(len(raw))
		if sourceBytes > s.limits.ResponseBytes {
			return nil, ErrUnavailable
		}
		policy, err := policyInput(revisionID, raw, true)
		if err != nil {
			return nil, err
		}
		policies = append(policies, policy)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if uint64(len(policies)) > s.limits.Workloads {
		policies = policies[:s.limits.Workloads]
		*complete = false
	}
	return policies, nil
}

// policyInput decodes one stored revision body into the preview's policy input.
func policyInput(revisionID string, raw []byte, head bool) (softwareupdate.PolicyInput, error) {
	var body Body
	if json.Unmarshal(raw, &body) != nil {
		return softwareupdate.PolicyInput{}, ErrUnavailable
	}
	return softwareupdate.PolicyInput{RevisionID: revisionID, Head: head, WorkloadID: body.Proposal.ID, Revision: body.Proposal.Revision, DeclarationID: body.DeclarationID, Identifier: body.DeclarationIdentifier, DeclarationType: body.DeclarationType, Roles: body.Proposal.Roles, IncludeGroups: body.Proposal.IncludeGroups, ExcludeGroups: body.Proposal.ExcludeGroups, Exceptions: body.Proposal.Exceptions, Payload: body.DeclarationPayload}, nil
}

// readCurrentCatalogue returns the snapshot the daily poller last accepted and
// the latest poll's completion and error state. An absent or unparseable
// snapshot is "unavailable", never an error for the read.
func readCurrentCatalogue(ctx context.Context, tx pgx.Tx) (*softwareupdate.Catalogue, *time.Time, *string, *bool, error) {
	var body []byte
	var fetched time.Time
	var lastError *string
	var current bool
	err := tx.QueryRow(ctx, `SELECT snapshot.body,snapshot.fetched_at,state.last_error_code,
 COALESCE(state.last_success_at>=state.last_attempt_at AND snapshot.fetched_at<=statement_timestamp(),false)
 FROM mdm_software_update_catalogue_state state JOIN mdm_software_update_catalogue_snapshots snapshot ON snapshot.id=state.current_snapshot_id WHERE state.singleton`).Scan(&body, &fetched, &lastError, &current)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, nil, nil, nil
	}
	if err != nil {
		return nil, nil, nil, nil, err
	}
	catalogue, parseErr := softwareupdate.ParseLatestCatalogue(body)
	if parseErr != nil {
		return nil, nil, nil, nil, nil
	}
	return &catalogue, &fetched, lastError, &current, nil
}

// updateDevices keyset-pages the repeatable-read snapshot up to the protocol
// target bound, not the one-page bound. It also returns effective revisions
// missing from the initial head list (including truncated heads). Raw policy
// bytes and the final encoded preview are both bounded by ResponseBytes;
// exceeding the budget refuses the read instead of misrepresenting evidence.
func (s *Service) updateDevices(ctx context.Context, tx pgx.Tx, now time.Time, heads []softwareupdate.PolicyInput, complete *bool) ([]softwareupdate.DeviceInput, []softwareupdate.PolicyInput, error) {
	type row struct {
		id       uuid.UUID
		agent    *uuid.UUID
		name     string
		platform string
		required []byte
		observed *time.Time
		escrowed bool
	}
	var found []row
	var selector latestScopeSelector
	if err := tx.QueryRow(ctx, `SELECT `+latestActiveGroupIDs).Scan(&selector.ids); err != nil {
		return nil, nil, err
	}
	rows, err := tx.Query(ctx, `SELECT e.id,COALESCE(d.serial_number,e.id::text),d.platform,fact.value,fact.observed_at,EXISTS(SELECT 1 FROM mdm_device_escrow escrow WHERE escrow.device_channel_id=e.device_channel_id AND escrow.token_kind='bootstrap'), CASE WHEN d.platform='macos' AND $4 THEN `+latestCorrelatedAgent+` END
FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id)
LEFT JOIN mdm_inventory_facts fact ON fact.enrolment_id=e.id AND fact.path=$2
WHERE `+latestEnrolmentPredicate+`
AND e.id>$3
ORDER BY e.id LIMIT $1`, signedBound(s.limits.Targets+1), bootstrapRequiredFactPath, uuid.Nil, len(selector.ids) > 0)
	if err != nil {
		return nil, nil, err
	}

	for rows.Next() {
		var item row
		if err = rows.Scan(&item.id, &item.name, &item.platform, &item.required, &item.observed, &item.escrowed, &item.agent); err != nil {
			rows.Close()
			return nil, nil, err
		}
		found = append(found, item)

	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, nil, err
	}
	if uint64(len(found)) > s.limits.Targets {
		found = found[:s.limits.Targets]
		*complete = false
	}
	known := map[softwareupdate.PolicyRef]bool{}
	for _, head := range heads {
		known[softwareupdate.PolicyRef{WorkloadID: head.WorkloadID, RevisionID: head.RevisionID}] = true
	}
	effectiveOnly := []softwareupdate.PolicyInput{}
	var sourceBytes uint64
	for _, head := range heads {
		sourceBytes += uint64(len(head.Payload))
	}
	if len(found) == 0 {
		return []softwareupdate.DeviceInput{}, effectiveOnly, nil
	}
	ids := make([]uuid.UUID, 0, len(found))
	var macs, phones []uuid.UUID
	byDevice := make(map[uuid.UUID][]softwareupdate.PolicyRef, len(found))
	for _, item := range found {
		ids = append(ids, item.id)
		byDevice[item.id] = []softwareupdate.PolicyRef{}
		if item.platform == "ios" {
			phones = append(phones, item.id)
		} else {
			macs = append(macs, item.id)
		}
	}
	roles, err := readProfileRoles(ctx, tx, macs)
	if err != nil {
		return nil, nil, err
	}
	mobile, err := readIOSUpdateTargets(ctx, tx, phones)
	if err != nil {
		return nil, nil, err
	}
	facts, err := softwareupdate.ReadDeviceUpdateFactsManyTx(ctx, tx, ids)
	if err != nil {
		return nil, nil, err
	}
	// The revision in effect on this device, not the workload's desired head:
	// an audited override can leave the device on the prior revision.
	effective, err := tx.Query(ctx, `SELECT head.enrolment_id,head.workload_id::text,r.id::text,r.body,EXISTS(SELECT 1 FROM mdm_cohort_desired_heads desired WHERE desired.workload_id=head.workload_id AND desired.revision_id=r.id) FROM mdm_cohort_target_heads head JOIN mdm_cohort_desired_revisions r ON r.id=head.effective_revision_id WHERE head.enrolment_id=ANY($1::uuid[]) AND head.desired_present AND r.kind=$2 ORDER BY head.enrolment_id,head.workload_id`, ids, string(UpdateWorkload))
	if err != nil {
		return nil, nil, err
	}
	for effective.Next() {
		var enrolment uuid.UUID
		var workload, revisionID string
		var raw []byte
		var isHead bool
		if err = effective.Scan(&enrolment, &workload, &revisionID, &raw, &isHead); err != nil {
			effective.Close()
			return nil, nil, err
		}
		ref := softwareupdate.PolicyRef{WorkloadID: workload, RevisionID: revisionID}
		byDevice[enrolment] = append(byDevice[enrolment], ref)
		if known[ref] {
			continue
		}
		sourceBytes += uint64(len(raw))
		if sourceBytes > s.limits.ResponseBytes {
			effective.Close()
			return nil, nil, ErrUnavailable
		}
		policy, err := policyInput(revisionID, raw, isHead)
		if err != nil {
			effective.Close()
			return nil, nil, err
		}
		known[ref] = true
		effectiveOnly = append(effectiveOnly, policy)
	}
	err = effective.Err()
	effective.Close()
	if err != nil {
		return nil, nil, err
	}
	devices := make([]softwareupdate.DeviceInput, 0, len(found))
	var until time.Time
	for _, item := range found {
		device := softwareupdate.DeviceInput{ID: item.id.String(), Name: item.name, BootstrapFactObservedAt: item.observed, BootstrapEscrowed: item.escrowed, Effective: byDevice[item.id], Facts: facts[item.id]}
		// Only a JSON boolean is evidence; null, strings and numbers stay unknown.
		var required *bool
		if item.required != nil && json.Unmarshal(item.required, &required) == nil && required != nil {
			device.BootstrapTokenRequired = required
		}
		if item.platform == "ios" {
			device.Role = softwareupdate.LatestIOSRole
			target, ok := mobile[item.id]
			if !ok {
				return nil, nil, ErrUnavailable
			}
			refusal := target.refusal
			device.UpdateRefusal = refusal
			device.NeedsDeclarativeEnablement = refusal == mdm.IOSCohortUpdateDDMNotEnabled
		} else {
			role := roles[item.id].role
			if role.Current {
				device.Role = role.Role
				device.LatestGroup, err = selector.winner(ctx, tx, s, item.id, item.agent, now, &until)
				if err != nil {
					return nil, nil, err
				}
			}
		}
		devices = append(devices, device)
	}
	return devices, effectiveOnly, nil
}
