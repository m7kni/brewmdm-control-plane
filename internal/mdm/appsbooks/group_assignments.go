package appsbooks

import (
	"context"
	"errors"
	"slices"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// assignmentCapLockKey is the advisory lock key every assignment edit takes
// before it checks the installation-wide row cap.
const assignmentCapLockKey int64 = 0x4252_4d41_5353_4e31

var (
	ErrAssignmentForbidden   = errors.New("apps group assignment forbidden")
	ErrAssignmentNotFound    = errors.New("apps group assignment target not found")
	ErrAssignmentUnavailable = errors.New("apps group assignment unavailable")
	// ErrAssignmentCapReached means an edit would push the active asset-to-group
	// rows past the installation-wide cap.
	ErrAssignmentCapReached = errors.New("apps group assignment cap reached")
)

// AssignedGroup is one group an asset is assigned to. A group link is intent,
// not a receipt from the separate licence reconciliation.
type AssignedGroup struct {
	*GroupSelection
	InstallMode      string    `json:"installMode"`
	GroupID          string    `json:"groupId"`
	AssignedAt       time.Time `json:"assignedAt"`
	RemoveOnUnassign bool      `json:"removeOnUnassign"`
	RemoveOnUnenrol  bool      `json:"removeOnUnenrol"`
	AutomaticUpdates string    `json:"automaticUpdates"`
	// Ownership is set while a fleet configuration apply owns the assignment.
	// OwnedAssignmentID is what an Owner names to suspend that.
	Ownership         *codeownership.Metadata `json:"ownership,omitempty"`
	OwnedAssignmentID string                  `json:"ownedAssignmentId,omitempty"`
}

// AssetCounts are licence assignments per device serial, taken from the
// Apps and Books ledger. Deployed is a licence Apple confirmed as assigned;
// nothing here observes an installation, so it never reads as installed.
// Pending is a prepared or accepted request or an uncertain outcome that still
// needs reconciling. Failed is a serial whose newest request failed.
type AssetCounts struct {
	Deployed uint64 `json:"deployed"`
	Pending  uint64 `json:"pending"`
	Failed   uint64 `json:"failed"`
}

// AssetAssignment is one asset's assigned groups and ledger counts.
type AssetAssignment struct {
	UnitID                 string          `json:"unitId"`
	AdamID                 string          `json:"adamId"`
	PricingParam           string          `json:"pricingParam"`
	Groups                 []AssignedGroup `json:"groups"`
	Counts                 AssetCounts     `json:"counts"`
	AllocateDeviceLicences bool            `json:"allocateDeviceLicences,omitempty"`
}

// AssignmentRead lists every asset that has an assigned group or any ledger
// row. An asset absent from the list has neither.
type AssignmentRead struct {
	AsOf  time.Time         `json:"asOf"`
	Items []AssetAssignment `json:"items"`
}

// The per-serial state joins the confirmed ledger row with the newest request
// (ASSOCIATE or DISASSOCIATE) for that serial. A confirmed, certain assignment
// is deployed; an uncertain one or a live request is pending; otherwise a
// failed newest request is failed. A serial the ledger shows as unassigned and
// whose newest request succeeded, a confirmed disassociation included, has no
// state and is not counted: it supersedes an older failed association.
const assetCountsSQL = `WITH latest AS (
 SELECT DISTINCT ON (ja.unit_id,ja.adam_id,ja.pricing_param,ja.serial_number)
  ja.unit_id,ja.adam_id,ja.pricing_param,ja.serial_number,ja.state AS target_state,j.state AS job_state
 FROM mdm_apps_books_job_assignments ja
 JOIN mdm_apps_books_jobs j ON j.id=ja.job_id AND j.unit_id=ja.unit_id
 WHERE j.operation IN ('ASSOCIATE','DISASSOCIATE') AND j.state<>'abandoned'
 ORDER BY ja.unit_id,ja.adam_id,ja.pricing_param,ja.serial_number,j.created_at DESC,j.id DESC
), serials AS (
 SELECT unit_id,adam_id,pricing_param,serial_number,
  CASE
   WHEN a.assigned AND NOT a.uncertain THEN 'deployed'
   WHEN a.uncertain THEN 'pending'
   WHEN l.job_state IN ('prepared','pending') THEN 'pending'
   WHEN l.job_state='failed' OR l.target_state='failed' THEN 'failed'
  END AS state
 FROM mdm_apps_books_assignments a
 FULL JOIN latest l USING (unit_id,adam_id,pricing_param,serial_number)
)
SELECT unit_id::text,adam_id,pricing_param,
 count(*) FILTER (WHERE state='deployed'),count(*) FILTER (WHERE state='pending'),count(*) FILTER (WHERE state='failed')
FROM serials WHERE state IS NOT NULL
GROUP BY unit_id,adam_id,pricing_param
ORDER BY unit_id,adam_id,pricing_param
LIMIT $1`

// ReadAssignments projects assigned groups and ledger counts in one read-only
// repeatable-read snapshot after reauthorizing FleetRead in that snapshot.
func (s *CatalogueService) ReadAssignments(ctx context.Context, session auth.Session) (AssignmentRead, error) {
	return s.ReadAssignmentView(ctx, session, false)
}

// ReadAssignmentView optionally projects scoped Library selection metadata.
func (s *CatalogueService) ReadAssignmentView(ctx context.Context, session auth.Session, includeConfiguration bool) (AssignmentRead, error) {
	if s == nil || ctx == nil {
		return AssignmentRead{}, ErrAssignmentForbidden
	}
	var out AssignmentRead
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&out.AsOf) != nil {
			return ErrAssignmentUnavailable
		}
		if err := auth.RequireActorCapabilityRead(ctx, tx, session, out.AsOf, authz.FleetRead); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrAssignmentForbidden
			}
			return ErrAssignmentUnavailable
		}
		var qualifiedConfig []uuid.UUID
		var configUser uuid.UUID
		if includeConfiguration {
			if err := auth.RequireActorSecondaryRead(ctx, tx, session, out.AsOf, authz.FleetRead, authz.OperationsCreate, false); err != nil {
				return deviceAssignmentAuthorityError(err)
			}
			actor, err := auth.ResolveActorForSession(ctx, tx, session, out.AsOf, authz.FleetRead, auth.LockNone)
			if err != nil {
				return deviceAssignmentAuthorityError(err)
			}
			qualifiedConfig, err = auth.QualifyForList(ctx, tx, actor, auth.CapabilityOperation("mdm.appsbooks.group-configuration.read", authz.FleetRead, authz.OperationsCreate))
			if err != nil {
				return deviceAssignmentAuthorityError(err)
			}
			configUser = actor.Principal.UserID
		}
		items := map[[3]string]*AssetAssignment{}
		item := func(unit, adam, pricing string) *AssetAssignment {
			key := [3]string{unit, adam, pricing}
			if found, ok := items[key]; ok {
				return found
			}
			made := &AssetAssignment{UnitID: unit, AdamID: adam, PricingParam: pricing, Groups: []AssignedGroup{}}
			items[key] = made
			return made
		}
		groups, err := tx.Query(ctx, `SELECT a.unit_id::text,a.adam_id,a.pricing_param,a.group_id::text,a.install_mode,a.assigned_at,a.remove_on_unassign,a.remove_on_unenroll,a.automatic_updates,COALESCE(p.enabled,false), `+groupSelectionSQL()+`
FROM mdm_apps_books_group_assignments a LEFT JOIN mdm_apps_books_licence_plans p USING(unit_id,adam_id,pricing_param)
WHERE a.removed_at IS NULL ORDER BY a.unit_id,a.adam_id,a.pricing_param,a.group_id LIMIT $1`, s.assign.AssignmentRows+1, includeConfiguration, configUser, qualifiedConfig)
		if err != nil {
			return ErrAssignmentUnavailable
		}
		count := 0
		for groups.Next() {
			var unit, adam, pricing string
			var group AssignedGroup
			var allocate bool
			if groups.Scan(&unit, &adam, &pricing, &group.GroupID, &group.InstallMode, &group.AssignedAt, &group.RemoveOnUnassign, &group.RemoveOnUnenrol, &group.AutomaticUpdates, &allocate, &group.GroupSelection) != nil {
				groups.Close()
				return ErrAssignmentUnavailable
			}
			count++
			if count > s.assign.AssignmentRows {
				groups.Close()
				return ErrAssignmentUnavailable
			}
			group.AssignedAt = group.AssignedAt.UTC()
			made := item(unit, adam, pricing)
			made.Groups = append(made.Groups, group)
			made.AllocateDeviceLicences = allocate
		}
		groups.Close()
		if groups.Err() != nil {
			return ErrAssignmentUnavailable
		}
		if err := attachGroupOwnership(ctx, tx, items); err != nil {
			return ErrAssignmentUnavailable
		}
		counts, err := tx.Query(ctx, assetCountsSQL, s.assign.CountedAssets+1)
		if err != nil {
			return ErrAssignmentUnavailable
		}
		count = 0
		for counts.Next() {
			var unit, adam, pricing string
			var deployed, pending, failed int64
			if counts.Scan(&unit, &adam, &pricing, &deployed, &pending, &failed) != nil {
				counts.Close()
				return ErrAssignmentUnavailable
			}
			count++
			if count > s.assign.CountedAssets {
				counts.Close()
				return ErrAssignmentUnavailable
			}
			made := item(unit, adam, pricing)
			made.Counts = AssetCounts{Deployed: uint64(deployed), Pending: uint64(pending), Failed: uint64(failed)} // #nosec G115 -- count(*) is never negative.
		}
		counts.Close()
		if counts.Err() != nil {
			return ErrAssignmentUnavailable
		}
		out.Items = make([]AssetAssignment, 0, len(items))
		for _, made := range items {
			out.Items = append(out.Items, *made)
		}
		sort.Slice(out.Items, func(i, j int) bool {
			left, right := out.Items[i], out.Items[j]
			if left.UnitID != right.UnitID {
				return left.UnitID < right.UnitID
			}
			if left.AdamID != right.AdamID {
				return left.AdamID < right.AdamID
			}
			return left.PricingParam < right.PricingParam
		})
		return nil
	})
	if errors.Is(err, ErrAssignmentForbidden) {
		return AssignmentRead{}, err
	}
	if err != nil {
		return AssignmentRead{}, ErrAssignmentUnavailable
	}
	out.AsOf = out.AsOf.UTC()
	return out, nil
}

// ReplaceAssignment sets the exact groups one asset is assigned to. It needs a
// fresh session holding operations.create, the authority that already governs
// app workloads and Apps and Books location setup. An empty set withdraws the
// asset from every group; adding a group needs the asset in the library's
// recorded catalogue page. Groups that stay keep their original assignment time.
// An existing licence plan stays in effect until changed or all groups withdraw.
func (s *CatalogueService) ReplaceAssignment(ctx context.Context, session auth.Session, unitID, adamID, pricingParam string, groupIDs []string) error {
	return s.ReplaceInstallAssignment(ctx, session, unitID, adamID, pricingParam, groupIDs, nil, "", nil, nil, nil)
}

// ReplaceLicenceAssignment applies the existing group edit authority to both
// targeting and the explicit instruction to manage device-based licences.
func (s *CatalogueService) ReplaceLicenceAssignment(ctx context.Context, session auth.Session, unitID, adamID, pricingParam string, groupIDs []string, allocate bool) error {
	return s.ReplaceInstallAssignment(ctx, session, unitID, adamID, pricingParam, groupIDs, &allocate, "", nil, nil, nil)
}

// ReplaceInstallAssignment applies the mode to all selected groups. An omitted
// mode preserves retained groups and defaults new assignments to required.
// Each non-nil removal list sets the exact opted-in subset. Nil preserves saved choices.
// A withdrawn static assignment uses its previously saved choice, not the new subset.
// updates sets the automatic update choice of the groups it names; the others
// keep theirs, and a new group starts always on.
func (s *CatalogueService) ReplaceInstallAssignment(ctx context.Context, session auth.Session, unitID, adamID, pricingParam string, groupIDs []string, allocate *bool, mode string, unassignGroups, unenrolGroups []string, updates map[string]string, selections ...GroupConfiguration) error {
	if mode != "" && mode != "optional" && mode != "required" {
		return ErrInvalid
	}
	if s == nil || ctx == nil {
		return ErrInvalid
	}
	unit, err := canonicalid.Read(unitID)
	if err != nil || adamID == "" || pricingParam == "" || len(adamID) > s.assign.AdamIDBytes || len(pricingParam) > s.assign.PricingParamBytes || len(groupIDs) > s.assign.GroupsPerAsset {
		return ErrInvalid
	}
	wanted := make([]uuid.UUID, 0, len(groupIDs))
	seen := map[uuid.UUID]bool{}
	for _, value := range groupIDs {
		id, err := canonicalid.Read(value)
		if err != nil || seen[id] {
			return ErrInvalid
		}
		seen[id] = true
		wanted = append(wanted, id)
	}
	edits, err := indexGroupConfigurations(selections, seen)
	if err != nil {
		return err
	}
	unassign, err := groupRemovalSubset(unassignGroups, seen)
	if err != nil {
		return err
	}
	unenrol, err := groupRemovalSubset(unenrolGroups, seen)
	if err != nil {
		return err
	}
	automatic, err := groupAutomaticUpdates(updates, seen)
	if err != nil {
		return err
	}
	user, err := canonicalid.Read(session.UserID)
	if err != nil {
		return ErrAssignmentForbidden
	}
	// An admitted agent grant has no browser session: its issuing Owner is the
	// actor and the grant is rechecked in the transaction below.
	var sid uuid.UUID
	if session.AgentGrant == nil {
		if sid, err = canonicalid.Read(session.ID); err != nil {
			return ErrAssignmentForbidden
		}
	}
	asset := Asset{AdamID: adamID, PricingParam: pricingParam}
	return store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrAssignmentUnavailable
		}
		if err := auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.OperationsCreate); err != nil {
			return deviceAssignmentAuthorityError(err)
		}
		discovered, err := s.groupWithdrawalTargets(ctx, tx, unit, asset, wanted)
		if err != nil {
			return err
		}
		// Keep the same lock order as a static roster edit: device lifecycle
		// scope before the group writer. Re-read the candidates before writing.
		scope, err := lockAutomaticRemovalTargets(ctx, tx, discovered)
		if err != nil {
			return ErrAssignmentUnavailable
		}
		if err := secrettarget.LockGroupWriter(ctx, tx); err != nil {
			return ErrAssignmentUnavailable
		}
		now, err = store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrAssignmentUnavailable
		}
		if session.AgentGrant != nil {
			if err := auth.RequireAgentGrant(ctx, tx, session, authz.OperationsCreate, true); err != nil {
				if errors.Is(err, auth.ErrSessionUnavailable) {
					return ErrAssignmentForbidden
				}
				return ErrAssignmentUnavailable
			}
		} else if err := auth.RequireRoutineSessionCapability(ctx, tx, user, sid, now, authz.OperationsCreate); err != nil {
			return ErrAssignmentForbidden
		}
		if _, err := lockUnit(ctx, tx, unit); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrAssignmentNotFound
			}
			return ErrAssignmentUnavailable
		}
		if len(wanted) > 0 {
			var present bool
			if tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_apps_books_catalogue_asset_observations o
 JOIN mdm_apps_books_catalogue_rows r ON r.snapshot_id=o.snapshot_id
 WHERE o.unit_id=$1 AND r.adam_id=$2 AND r.pricing_param=$3)`, unit, adamID, pricingParam).Scan(&present) != nil {
				return ErrAssignmentUnavailable
			}
			if !present {
				return ErrAssignmentNotFound
			}
			var known int
			if tx.QueryRow(ctx, `SELECT count(*) FROM device_groups WHERE id = ANY($1::uuid[])`, wanted).Scan(&known) != nil {
				return ErrAssignmentUnavailable
			}
			if known != len(wanted) {
				return ErrAssignmentNotFound
			}
		}
		// One installation-wide cap: serialise the check with the write so two
		// edits on different libraries cannot both pass it.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, assignmentCapLockKey); err != nil {
			return ErrAssignmentUnavailable
		}
		var others int
		if tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_apps_books_group_assignments
 WHERE removed_at IS NULL AND NOT (unit_id=$1 AND adam_id=$2 AND pricing_param=$3)) +
 (SELECT count(*) FROM mdm_apps_books_enrolment_assignments WHERE removed_at IS NULL)`, unit, adamID, pricingParam).Scan(&others) != nil {
			return ErrAssignmentUnavailable
		}
		if others+len(wanted) > s.assign.AssignmentRows {
			return ErrAssignmentCapReached
		}
		withdrawn, err := s.groupWithdrawalTargets(ctx, tx, unit, asset, wanted)
		if err != nil {
			return err
		}
		if err := replaceGroupIntent(ctx, tx, session, user, sid, unit, asset, now, wanted, mode, unassign, unenrol, automatic, edits); err != nil {
			return err
		}
		if err := queueAutomaticAppRemovals(ctx, tx, scope, session, authz.OperationsCreate, withdrawn); errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrAssignmentForbidden
		} else if err != nil {
			return err
		}
		if allocate != nil || len(wanted) == 0 {
			enabled := allocate != nil && *allocate && len(wanted) != 0
			changed, err := writeLicencePlan(ctx, tx, unit, asset, enabled)
			if errors.Is(err, ErrDeviceLicenceAsset) {
				return err
			}
			if err != nil {
				return ErrAssignmentUnavailable
			}
			if changed && auditLicencePlan(ctx, tx, appsAuditActor{user: user, session: sid, grant: session.AgentGrant}, unit, asset, enabled, now) != nil {
				return ErrAssignmentUnavailable
			}
		}
		// The edit is attributed to the unit it changed; each added row also
		// names the issuing Owner in assigned_by_user_id.
		if err := auth.RecordAgentResource(ctx, tx, unit.String()); err != nil {
			return ErrAssignmentUnavailable
		}
		return nil
	})
}

func groupRemovalSubset(values []string, wanted map[uuid.UUID]bool) (map[uuid.UUID]bool, error) {
	if values == nil {
		return nil, nil
	}
	subset := make(map[uuid.UUID]bool, len(values))
	for _, value := range values {
		id, err := canonicalid.Read(value)
		if err != nil || !wanted[id] || subset[id] {
			return nil, ErrInvalid
		}
		subset[id] = true
	}
	return subset, nil
}

// Automatic update choices, as saved on an assignment.
const (
	AutomaticUpdatesAlwaysOn      = "always-on"
	AutomaticUpdatesAlwaysOff     = "always-off"
	AutomaticUpdatesStoreSettings = "store-settings"
)

// AutomaticUpdateChoices lists every choice an assignment can carry.
func AutomaticUpdateChoices() []string {
	return []string{AutomaticUpdatesAlwaysOn, AutomaticUpdatesAlwaysOff, AutomaticUpdatesStoreSettings}
}

func groupAutomaticUpdates(values map[string]string, wanted map[uuid.UUID]bool) (map[uuid.UUID]string, error) {
	out := make(map[uuid.UUID]string, len(values))
	for value, choice := range values {
		id, err := canonicalid.Read(value)
		if err != nil || !wanted[id] || !slices.Contains(AutomaticUpdateChoices(), choice) {
			return nil, ErrInvalid
		}
		out[id] = choice
	}
	return out, nil
}

type groupIntent struct {
	ID       uuid.UUID
	Refs     string
	Group    uuid.UUID
	Mode     string
	Unassign bool
	Unenrol  bool
	Updates  string
}

func replaceGroupIntent(ctx context.Context, tx pgx.Tx, session auth.Session, user, sid, unit uuid.UUID, asset Asset, now time.Time, wanted []uuid.UUID, mode string, unassign, unenrol map[uuid.UUID]bool, updates map[uuid.UUID]string, edits map[uuid.UUID]GroupConfiguration) error {
	if err := checkAssignmentScope(ctx, tx, user, unit, asset, wanted); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT id,credential_refs::text,group_id,install_mode,remove_on_unassign,remove_on_unenroll,automatic_updates FROM mdm_apps_books_group_assignments
 WHERE (unit_id,adam_id,pricing_param)=($1,$2,$3) AND removed_at IS NULL ORDER BY id FOR UPDATE`, unit, asset.AdamID, asset.PricingParam)
	if err != nil {
		return ErrAssignmentUnavailable
	}
	current, err := pgx.CollectRows(rows, pgx.RowToStructByPos[groupIntent])
	if err != nil {
		return ErrAssignmentUnavailable
	}
	byGroup := make(map[uuid.UUID]groupIntent, len(current))
	for _, row := range current {
		byGroup[row.Group] = row
		if !slices.Contains(wanted, row.Group) {
			if err := refuseCodeOwned(ctx, tx, row.ID); err != nil {
				return err
			}
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE mdm_apps_books_group_assignments SET removed_at=$4
 WHERE (unit_id,adam_id,pricing_param)=($1,$2,$3) AND removed_at IS NULL AND NOT (group_id=ANY($5::uuid[]))`, unit, asset.AdamID, asset.PricingParam, now, wanted); err != nil {
		return ErrAssignmentUnavailable
	}
	who := appsAuditActor{user: user, session: sid, grant: session.AgentGrant}
	for _, row := range current {
		if slices.Contains(wanted, row.Group) {
			continue
		}
		if err := auditGroupAssignment(ctx, tx, who, unit, asset, now, row, groupIntent{}); err != nil {
			return ErrAssignmentUnavailable
		}
	}
	for _, group := range wanted {
		old := byGroup[group]
		next := old
		next.Group = group
		if next.Refs == "" {
			next.Refs = "{}"
		}
		if edit, ok := edits[group]; ok {
			if err := applyGroupConfiguration(ctx, tx, session, asset, edit, &next); err != nil {
				return err
			}
		}
		if mode != "" {
			next.Mode = mode
		} else if next.Mode == "" {
			next.Mode = "required"
		}
		if unassign != nil {
			next.Unassign = unassign[group]
		}
		if unenrol != nil {
			next.Unenrol = unenrol[group]
		}
		if choice, ok := updates[group]; ok {
			next.Updates = choice
		} else if next.Updates == "" {
			next.Updates = AutomaticUpdatesAlwaysOn
		}
		if next == old {
			continue
		}
		// Git does not hold app configuration, credentials or the automatic update
		// choice, so the console may still change those on an owned assignment.
		if old.Group != uuid.Nil && (next.Mode != old.Mode || next.Unassign != old.Unassign || next.Unenrol != old.Unenrol) {
			if err := refuseCodeOwned(ctx, tx, old.ID); err != nil {
				return err
			}
		}
		if next.Unassign && !old.Unassign || next.Unenrol && !old.Unenrol {
			at, err := store.DatabaseNow(ctx, tx)
			if err != nil {
				return ErrAssignmentUnavailable
			}
			if err := requireDeviceAssignmentAuthority(ctx, tx, session, user, sid, at, true); err != nil {
				return err
			}
		}
		if _, err := writeGroupIntent(ctx, tx, who, unit, asset, now, old, next); err != nil {
			return ErrAssignmentUnavailable
		}
	}
	return checkCredentialOverlaps(ctx, tx, asset, edits)
}

// writeGroupIntent replaces a group's active row, because a row never changes,
// and audits the change.
func writeGroupIntent(ctx context.Context, tx pgx.Tx, who appsAuditActor, unit uuid.UUID, asset Asset, now time.Time, old, next groupIntent) (uuid.UUID, error) {
	if old.Group != uuid.Nil {
		if _, err := tx.Exec(ctx, `UPDATE mdm_apps_books_group_assignments SET removed_at=$5
 WHERE (unit_id,adam_id,pricing_param,group_id)=($1,$2,$3,$4) AND removed_at IS NULL`, unit, asset.AdamID, asset.PricingParam, next.Group, now); err != nil {
			return uuid.Nil, err
		}
	}
	id := uuid.New()
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at,install_mode,remove_on_unassign,remove_on_unenroll,credential_refs,automatic_updates)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb,$12)`, id, unit, asset.AdamID, asset.PricingParam, next.Group, who.user, now, next.Mode, next.Unassign, next.Unenrol, next.Refs, next.Updates); err != nil {
		return uuid.Nil, err
	}
	// Changing only the options of an optional assignment must not withdraw
	// an app that a local user already asked for under it.
	if old.Mode == "optional" && next.Mode == "optional" {
		if _, err := tx.Exec(ctx, `UPDATE mdm_licensed_self_service_requests SET group_assignment_id=$2
 WHERE group_assignment_id=$1 AND closed_at IS NULL`, old.ID, id); err != nil {
			return uuid.Nil, err
		}
	}
	next.ID = id
	if err := auditGroupAssignment(ctx, tx, who, unit, asset, now, old, next); err != nil {
		return uuid.Nil, err
	}
	return id, nil
}

func auditLicencePlan(ctx context.Context, tx pgx.Tx, who appsAuditActor, unit uuid.UUID, asset Asset, enabled bool, now time.Time) error {
	return recordAppsAudit(ctx, tx, "mdm.apps-books.device-licences-set", who, unit, asset, now, map[string]any{"enabled": enabled})
}
