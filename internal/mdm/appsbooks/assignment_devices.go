package appsbooks

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// AssignmentDeviceRead shows current group coverage and recorded licence evidence
// for one exact library, app and price. It is not a delivery or inventory read.
type AssignmentDeviceRead struct {
	AsOf      time.Time          `json:"asOf"`
	Devices   []AssignmentDevice `json:"devices"`
	NextAfter *uuid.UUID         `json:"nextAfter"`
	// OptionalWithoutManagementApp is set for a read that is not limited to one
	// enrolment. It is advice only; it never changes what is published.
	OptionalWithoutManagementApp *ManagementAppGap `json:"optionalWithoutManagementApp,omitempty"`
	// OptionalHeldBack counts the devices across the whole assignment, not just
	// this page, that an Optional offer is held back from because their iOS or
	// iPadOS is older than Apple's floor. Absent when none, and for a read
	// restricted to one enrolment.
	OptionalHeldBack *OptionalHeldBack `json:"optionalHeldBack,omitempty"`
	// InstalledApps counts the devices that a changed automatic update choice
	// would send a revised app to. It covers the whole assignment, not just this
	// page, or the one enrolment a restricted read names.
	InstalledApps InstalledApps `json:"installedApps"`
}

// InstalledApps counts devices already sent this app that can carry the
// automatic update choice. AlwaysOn is the part whose app already has it on.
type InstalledApps struct {
	Devices  uint64 `json:"devices"`
	AlwaysOn uint64 `json:"alwaysOn"`
	// Groups splits the count by assigned group, for a read that is not limited
	// to one enrolment. A device in two groups counts in both. A device with a
	// direct assignment counts in neither, because that assignment decides.
	Groups []InstalledGroupApps `json:"groups,omitempty"`
}

// InstalledGroupApps is InstalledApps for one assigned group.
type InstalledGroupApps struct {
	GroupID  uuid.UUID `json:"groupId"`
	Devices  uint64    `json:"devices"`
	AlwaysOn uint64    `json:"alwaysOn"`
}

// installedAppsSQL returns the total with a null group, then each group. The
// choice belongs to the app on a device, whichever library licensed it.
const installedAppsSQL = `WITH apps AS (
 SELECT e.id AS enrolment_id,bool_and(COALESCE(r.payload#>>'{UpdateBehavior,AutomaticAppUpdates}'='AlwaysOn',false)) AS always_on
 FROM mdm_apps_books_installs i JOIN mdm_declarations cfg ON cfg.id=i.declaration_id JOIN mdm_declaration_revisions r ON r.id=cfg.current_revision_id
 JOIN mdm_enrolments e ON e.id=i.enrolment_id AND e.enabled AND NOT e.checked_out JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
 WHERE i.adam_id=$2 AND i.retired_at IS NULL AND ($4::uuid IS NULL OR e.id=$4) AND ` + appconfig.AutomaticUpdatesTarget + `
 GROUP BY e.id
)
SELECT NULL::uuid,count(*),count(*) FILTER (WHERE always_on) FROM apps
UNION ALL
SELECT a.group_id,count(apps.enrolment_id),count(apps.enrolment_id) FILTER (WHERE apps.always_on)
FROM mdm_apps_books_group_assignments a CROSS JOIN LATERAL (WITH groups AS (SELECT id,current_revision FROM device_groups WHERE id=a.group_id) ` + assignmentMembersSQL + `) m
LEFT JOIN apps ON apps.enrolment_id=m.enrolment_id AND NOT EXISTS (SELECT FROM mdm_apps_books_enrolment_assignments direct
 WHERE direct.adam_id=$2 AND direct.enrolment_id=apps.enrolment_id AND direct.removed_at IS NULL)
WHERE $4::uuid IS NULL AND (a.unit_id,a.adam_id,a.pricing_param)=($1,$2,$3) AND a.removed_at IS NULL
GROUP BY a.group_id ORDER BY 1 NULLS FIRST`

func readInstalledApps(ctx context.Context, tx pgx.Tx, unit uuid.UUID, asset Asset, enrolment *uuid.UUID, out *InstalledApps) error {
	rows, err := tx.Query(ctx, installedAppsSQL, unit, asset.AdamID, asset.PricingParam, enrolment)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var group *uuid.UUID
		var devices, alwaysOn uint64
		if err := rows.Scan(&group, &devices, &alwaysOn); err != nil {
			return err
		}
		if group == nil {
			out.Devices, out.AlwaysOn = devices, alwaysOn
		} else {
			out.Groups = append(out.Groups, InstalledGroupApps{GroupID: *group, Devices: devices, AlwaysOn: alwaysOn})
		}
	}
	return rows.Err()
}

// ManagementAppGap counts the iPhones and iPads this asset offers as Optional
// whose current managed app report does not show the management app: the offer
// is published but cannot be seen until that app arrives. EnrolmentIDs lists
// them in ID order, at most one page; Count is the total.
type ManagementAppGap struct {
	Count        uint64      `json:"count"`
	EnrolmentIDs []uuid.UUID `json:"enrolmentIds"`
}

// OptionalHeldBack names the count and the release the held devices need.
type OptionalHeldBack struct {
	Count          uint64 `json:"count"`
	MinimumVersion string `json:"minimumVersion"`
}

// optionalHeldBackSQL counts the current installs waiting on the OS floor. $4 is
// the waiting reason, which carries the floor, so nothing here repeats it.
const optionalHeldBackSQL = `SELECT count(*) FROM mdm_apps_books_installs i
WHERE i.unit_id=$1 AND i.adam_id=$2 AND i.pricing_param=$3 AND i.waiting_reason=$4
 AND i.retired_at IS NULL AND i.refusal IS NULL AND i.declaration_id IS NULL AND i.queue_id IS NULL`

// AssignmentDevice exposes an enrolment ID, not the ledger's device serial.
type AssignmentDevice struct {
	EnrolmentID       uuid.UUID          `json:"enrolmentId"`
	Licence           string             `json:"licence"`
	LicenceAt         *time.Time         `json:"licenceAt"`
	Request           *AssignmentRequest `json:"request"`
	LicenceAutomation string             `json:"licenceAutomation,omitempty"`
	RemoveOnUnassign  *bool              `json:"removeOnUnassign,omitempty"` // Present only for a direct assignment.
	RemoveOnUnenrol   *bool              `json:"removeOnUnenrol,omitempty"`  // Present only for a direct assignment.
	AutomaticUpdates  *string            `json:"automaticUpdates,omitempty"` // Present only for a direct assignment.
	// Install is the device's install outcome for this asset, nil until the
	// install producer has reached the device.
	Install *AssignmentInstall `json:"install"`
}

// AssignmentRequest is the newest job's result for the exact asset and device.
// A prepared job can have reached Apple; it cannot be called unsent or retried.
type AssignmentRequest struct {
	Operation Operation `json:"operation"`
	State     string    `json:"state"`
	At        time.Time `json:"at"`
}

// Match the current direct and unique verified endpoint membership paths also
// used for managed-app removal. UNION deduplicates overlaps before pagination.
// The Apple ledger is keyed by licence holder (a serial or, on a User Enrolment
// with the management app, $7, the registered user), not by enrolment or Apple
// event ID. Never
// attribute it to either current device when two active channels share a serial.
const assignmentMembersSQL = appconfig.AssignmentMembersSQL

// assignmentCoverageCTE names the enrolments an asset's assignments reach. It
// binds $1 to the unit, $2 to the app and $3 to the pricing parameter.
const assignmentCoverageCTE = `groups AS (
 SELECT g.id,g.current_revision FROM mdm_apps_books_group_assignments a JOIN device_groups g ON g.id=a.group_id
 WHERE a.unit_id=$1 AND a.adam_id=$2 AND a.pricing_param=$3 AND a.removed_at IS NULL
), members AS (` + assignmentMembersSQL + `
 UNION SELECT enrolment_id FROM mdm_apps_books_enrolment_assignments WHERE (unit_id,adam_id,pricing_param)=($1,$2,$3) AND removed_at IS NULL
 UNION SELECT enrolment_id FROM mdm_apps_books_licence_targets WHERE (unit_id,adam_id,pricing_param)=($1,$2,$3)
)`

const assignmentDevicesSQL = `WITH ` + assignmentCoverageCTE + `, page AS (
 SELECT e.id,d.device_channel_id,e.enrolment_type,d.authentication_generation,
  CASE WHEN e.enrolment_type='device' THEN d.serial_number ELSE u.id::text END AS holder,
  ` + userEnrolledMobileSQL + ` AND EXISTS (SELECT 1 FROM mdm_apps_books_asset_bundles b WHERE b.adam_id=$2 AND lower(b.bundle_identifier)=lower($7)) AS user_licensed
 FROM members m JOIN mdm_enrolments e ON e.id=m.enrolment_id JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
 LEFT JOIN mdm_apps_books_users u ON u.unit_id=$1 AND e.enrolment_type='user-enrollment-device' AND u.account=` + managedAccountSQL + `
 WHERE e.id>$4 AND ($6::uuid IS NULL OR e.id=$6) AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL ORDER BY e.id LIMIT $5
), identities AS (
 SELECT p.*, CASE
  WHEN p.enrolment_type<>'device' AND p.user_licensed IS NOT TRUE THEN 'not-device-enrolment'
  WHEN p.authentication_generation IS NULL OR NULLIF(p.holder,'') IS NULL THEN 'identity-unavailable'
  WHEN p.enrolment_type='device' AND EXISTS (SELECT 1 FROM mdm_devices d JOIN mdm_enrolments e USING(device_channel_id)
   WHERE d.serial_number=p.holder AND d.device_channel_id<>p.device_channel_id
    AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL AND e.enrolment_type='device') THEN 'identity-ambiguous'
 END AS refusal FROM page p
)
SELECT p.id, CASE WHEN p.refusal IS NOT NULL THEN p.refusal WHEN l.uncertain THEN 'uncertain'
 WHEN l.assigned THEN 'assigned' WHEN l.confirmed_at IS NOT NULL THEN 'released' ELSE 'unrecorded' END,
 CASE WHEN NOT l.uncertain THEN l.confirmed_at END, j.operation, j.state, j.at,
 COALESCE(worker.outcome,CASE WHEN plan.enabled THEN 'queued' ELSE '' END), direct.remove_on_unassign, direct.remove_on_unenroll, direct.automatic_updates
FROM identities p
LEFT JOIN mdm_apps_books_enrolment_assignments direct ON (direct.unit_id,direct.adam_id,direct.pricing_param,direct.enrolment_id)=($1,$2,$3,p.id) AND direct.removed_at IS NULL
LEFT JOIN mdm_apps_books_licence_plans plan ON (plan.unit_id,plan.adam_id,plan.pricing_param)=($1,$2,$3)
LEFT JOIN mdm_apps_books_licence_targets worker ON (worker.unit_id,worker.adam_id,worker.pricing_param,worker.enrolment_id)=($1,$2,$3,p.id)
 AND (worker.serial_number='' OR (p.refusal IS NULL AND p.holder=worker.serial_number))
LEFT JOIN mdm_apps_books_assignments l ON p.refusal IS NULL AND l.unit_id=$1 AND l.adam_id=$2 AND l.pricing_param=$3 AND l.serial_number=p.holder
LEFT JOIN LATERAL (
 SELECT job.operation,CASE
  WHEN target.state='succeeded' THEN 'confirmed'
  WHEN target.state='failed' THEN 'failed'
  WHEN job.state IN ('failed','complete') THEN 'unconfirmed'
  ELSE job.state END AS state,
  CASE WHEN target.state='succeeded' AND l.confirmed_by_job_id=job.id THEN l.confirmed_at
   ELSE COALESCE(job.completed_at,job.accepted_at,job.created_at) END AS at
 FROM mdm_apps_books_job_assignments target JOIN mdm_apps_books_jobs job ON job.id=target.job_id AND job.unit_id=target.unit_id
 WHERE p.refusal IS NULL AND target.unit_id=$1 AND target.adam_id=$2 AND target.pricing_param=$3 AND target.serial_number=p.holder
 ORDER BY job.created_at DESC,job.id DESC LIMIT 1
) j ON true ORDER BY p.id`

// optionalManagementTargetsSQL lists the iPhones and iPads that currently carry
// this asset as an Optional install, the only offers a management app shows.
// reported is a narrow test on the stored status document that needs no decode:
// a device whose projection is missing, from an earlier authentication
// generation or without a managed app list cannot show the management app, so
// only the others need their projection read.
const optionalManagementTargetsSQL = `WITH ` + assignmentCoverageCTE + `
SELECT e.id, EXISTS (SELECT 1 FROM mdm_enrolment_device_facts p WHERE p.enrolment_id=e.id
  AND p.authentication_generation=d.authentication_generation
  AND jsonb_path_exists(p.device_facts,'$.items[*] ? (@.statusItem == "app.managed.list" && (@.state == "reported" || @.state == "partial"))'))
FROM members m JOIN mdm_enrolments e ON e.id=m.enrolment_id JOIN mdm_devices d USING(device_channel_id)
JOIN mdm_apps_books_installs i ON (i.unit_id,i.adam_id,i.pricing_param,i.enrolment_id)=($1,$2,$3,e.id) AND i.retired_at IS NULL AND i.install_mode='Optional'
WHERE e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL AND (d.platform='ios' OR d.operating_system IN ('iOS','iPadOS')) ORDER BY e.id`

// ReadAssignmentDevices reauthorizes FleetRead in the same snapshot used for
// group membership and Apple evidence. A cursor is the last enrolment ID read.
func (s *CatalogueService) ReadAssignmentDevices(ctx context.Context, session auth.Session, unit uuid.UUID, asset Asset, after uuid.UUID) (AssignmentDeviceRead, error) {
	return s.ReadAssignmentDevicePage(ctx, session, unit, asset, after, nil)
}

// ReadAssignmentDevicePage optionally restricts licence and direct assignment
// evidence to one exact enrolment instead of paging through coverage.
func (s *CatalogueService) ReadAssignmentDevicePage(ctx context.Context, session auth.Session, unit uuid.UUID, asset Asset, after uuid.UUID, enrolment *uuid.UUID) (AssignmentDeviceRead, error) {
	if s == nil || ctx == nil || unit == uuid.Nil || asset.AdamID == "" || asset.PricingParam == "" || len(asset.AdamID) > s.assign.AdamIDBytes || len(asset.PricingParam) > s.assign.PricingParamBytes || enrolment != nil && (after != uuid.Nil || *enrolment == uuid.Nil) {
		return AssignmentDeviceRead{}, ErrInvalid
	}
	out := AssignmentDeviceRead{Devices: []AssignmentDevice{}}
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
		if err := s.readAssignmentDevicePage(ctx, tx, unit, asset, after, enrolment, &out); err != nil || enrolment != nil {
			return err
		}
		return s.readOptionalManagementGap(ctx, tx, unit, asset, &out)
	})
	return out, err
}

func (s *CatalogueService) readAssignmentDevicePage(ctx context.Context, tx pgx.Tx, unit uuid.UUID, asset Asset, after uuid.UUID, enrolment *uuid.UUID, out *AssignmentDeviceRead) error {
	bundle, err := managementAppBundleID(ctx, tx)
	if err != nil {
		return err
	}
	rows, err := tx.Query(ctx, assignmentDevicesSQL, unit, asset.AdamID, asset.PricingParam, after, s.maxLibraries+1, enrolment, bundle)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var device AssignmentDevice
		var operation *Operation
		var state *string
		var at *time.Time
		if err := rows.Scan(&device.EnrolmentID, &device.Licence, &device.LicenceAt, &operation, &state, &at, &device.LicenceAutomation, &device.RemoveOnUnassign, &device.RemoveOnUnenrol, &device.AutomaticUpdates); err != nil {
			return err
		}
		if operation != nil && state != nil && at != nil {
			device.Request = &AssignmentRequest{Operation: *operation, State: *state, At: at.UTC()}
		}
		if len(out.Devices) == s.maxLibraries {
			last := out.Devices[len(out.Devices)-1].EnrolmentID
			out.NextAfter = &last
			break
		}
		out.Devices = append(out.Devices, device)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if err := readInstalledApps(ctx, tx, unit, asset, enrolment, &out.InstalledApps); err != nil {
		return err
	}
	if err := s.readAssignmentInstalls(ctx, tx, unit, asset, out); err != nil || enrolment != nil {
		return err
	}
	var held uint64
	if err := tx.QueryRow(ctx, optionalHeldBackSQL, unit, asset.AdamID, asset.PricingParam, optionalNeedsOSReason()).Scan(&held); err != nil {
		return err
	}
	if held > 0 {
		out.OptionalHeldBack = &OptionalHeldBack{Count: held, MinimumVersion: schema.OptionalAppsMinimumVersion()}
	}
	return nil
}

// readOptionalManagementGap counts, in the same snapshot, the targeted iPhones
// and iPads that offer this asset as Optional and have no current report of the
// management app named in Settings. Only devices with a current managed app
// list have their status projection decoded, one page of devices at a time, so
// the read never holds the fleet's projections together.
func (s *CatalogueService) readOptionalManagementGap(ctx context.Context, tx pgx.Tx, unit uuid.UUID, asset Asset, out *AssignmentDeviceRead) error {
	bundle, err := managementAppBundleID(ctx, tx)
	if err != nil {
		return err
	}
	rows, err := tx.Query(ctx, optionalManagementTargetsSQL, unit, asset.AdamID, asset.PricingParam)
	if err != nil {
		return err
	}
	type target struct {
		id       uuid.UUID
		reported bool
	}
	targets, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (target, error) {
		var t target
		err := row.Scan(&t.id, &t.reported)
		return t, err
	})
	if err != nil {
		return err
	}
	installed := map[uuid.UUID]bool{}
	if bundle != "" {
		batch := make([]uuid.UUID, 0, s.maxLibraries)
		flush := func() error {
			if len(batch) == 0 {
				return nil
			}
			facts, err := statusfacts.ReadEnrolments(ctx, tx, batch)
			if err != nil {
				return err
			}
			for _, id := range batch {
				installed[id] = observedManagementApp(bundle, facts[id]) == ManagementAppInstalled
			}
			batch = batch[:0]
			return nil
		}
		for _, t := range targets {
			if !t.reported {
				continue
			}
			if batch = append(batch, t.id); len(batch) == s.maxLibraries {
				if err := flush(); err != nil {
					return err
				}
			}
		}
		if err := flush(); err != nil {
			return err
		}
	}
	gap := &ManagementAppGap{EnrolmentIDs: []uuid.UUID{}}
	for _, t := range targets {
		if installed[t.id] {
			continue
		}
		gap.Count++
		if len(gap.EnrolmentIDs) < s.maxLibraries {
			gap.EnrolmentIDs = append(gap.EnrolmentIDs, t.id)
		}
	}
	out.OptionalWithoutManagementApp = gap
	return nil
}
