package appsbooks

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var (
	ErrRemovalNoTargets = errors.New("no active device enrolments in this selection support managed app removal")
	ErrRemovalTooLarge  = errors.New("this group exceeds the target limit for one managed app removal request; select a smaller group")
	ErrRemovalChanged   = errors.New("the app or target selection changed; review the devices again before requesting uninstall")
	removalBundle       = regexp.MustCompile(`^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$`)
)

// RemovalRequest selects an exact app and one active device enrolment or group.
type RemovalRequest struct {
	BundleIdentifier string    `json:"bundleIdentifier"`
	TargetKind       string    `json:"targetKind"`
	TargetID         uuid.UUID `json:"targetId"`
}

// RemovalPreview names the current device enrolments under review. The
// confirmation binds the app and selection, but grants no authority to act.
type RemovalPreview struct {
	Confirmation string      `json:"confirmation"`
	EnrolmentIDs []uuid.UUID `json:"enrolmentIds"`
}

type removalTarget struct {
	ID         uuid.UUID
	Generation uuid.UUID
}

func removalPreview(input RemovalRequest, targets []removalTarget) RemovalPreview {
	var snapshot strings.Builder
	snapshot.WriteString(input.BundleIdentifier + "\n" + input.TargetKind + "\n" + input.TargetID.String())
	out := RemovalPreview{EnrolmentIDs: make([]uuid.UUID, 0, len(targets))}
	for _, target := range targets {
		out.EnrolmentIDs = append(out.EnrolmentIDs, target.ID)
		snapshot.WriteString("\n" + target.ID.String() + " " + target.Generation.String())
	}
	digest := sha256.Sum256([]byte(snapshot.String()))
	out.Confirmation = hex.EncodeToString(digest[:])
	return out
}

func (s *CatalogueService) validRemoval(input RemovalRequest) bool {
	return s != nil && input.TargetID != uuid.Nil && len(input.BundleIdentifier) <= s.assign.RequestBytes && removalBundle.MatchString(input.BundleIdentifier) && (input.TargetKind == "enrolment" || input.TargetKind == "group")
}

// PreviewRemoval resolves the devices for review without queuing any command.
func (s *CatalogueService) PreviewRemoval(ctx context.Context, session auth.Session, input RemovalRequest) (RemovalPreview, error) {
	if !s.validRemoval(input) {
		return RemovalPreview{}, ErrInvalid
	}
	actor, _, err := auth.OperationIdentity(session)
	if err != nil {
		return RemovalPreview{}, ErrAssignmentForbidden
	}
	var out RemovalPreview
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if err := auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.DeviceDestructive); errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrAssignmentForbidden
		} else if err != nil {
			return err
		}
		targets, err := s.appRemovalTargets(ctx, tx, actor, input, false)
		if err != nil {
			return err
		}
		out = removalPreview(input, targets)
		return nil
	})
	return out, err
}

// RemovalReceipt identifies queued checks, not confirmed removals.
type RemovalReceipt struct {
	RequestID    uuid.UUID `json:"requestId"`
	ChecksQueued int       `json:"checksQueued"`
	Skipped      int       `json:"skipped"`
}

// RemovalOutcome pairs the selected enrolment with its latest command state.
type RemovalOutcome struct {
	EnrolmentID uuid.UUID `json:"enrolmentId"`
	State       string    `json:"state"`
	Blocker     *string   `json:"blocker"`
}

// RequestRemoval admits and audits a destructive operation. A current app
// assignment blocks the whole request; it is never silently withdrawn.
func (s *CatalogueService) RequestRemoval(ctx context.Context, session auth.Session, input RemovalRequest, confirmation string) (RemovalReceipt, error) {
	if !s.validRemoval(input) || confirmation == "" {
		return RemovalReceipt{}, ErrInvalid
	}
	actor, sid, err := auth.OperationIdentity(session)
	if err != nil {
		return RemovalReceipt{}, ErrAssignmentForbidden
	}
	out := RemovalReceipt{RequestID: uuid.New()}
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if err := auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.DeviceDestructive); errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrAssignmentForbidden
		} else if err != nil {
			return err
		}
		targets, err := s.appRemovalTargets(ctx, tx, actor, input, false)
		if err != nil {
			return err
		}
		discovered := removalPreview(input, targets)
		if discovered.Confirmation != confirmation {
			return ErrRemovalChanged
		}
		scope, err := mdm.LockTargetMutationSet(ctx, tx, discovered.EnrolmentIDs)
		if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, mdm.ErrEnrolmentRetired) {
			return ErrAssignmentNotFound
		}
		if err != nil {
			return err
		}
		now, err = store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if err := requireRemovalAuthority(ctx, tx, session, actor, sid, now); errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrAssignmentForbidden
		} else if err != nil {
			return err
		}
		// Re-resolve after taking the lifecycle locks. A new group revision or
		// authentication generation must not broaden a reviewed selection.
		targets, err = s.appRemovalTargets(ctx, tx, actor, input, true)
		if err != nil {
			return err
		}
		if removalPreview(input, targets).Confirmation != confirmation {
			return ErrRemovalChanged
		}
		exits := make([]command.ManagedAppExit, len(discovered.EnrolmentIDs))
		for i, enrolment := range discovered.EnrolmentIDs {
			exits[i] = command.ManagedAppExit{Enrolment: enrolment, Bundle: input.BundleIdentifier}
		}
		checks, err := command.QueueRequestedManagedAppRemovals(ctx, tx, scope, actor, out.RequestID, exits, now)
		if err != nil {
			return err
		}
		out.ChecksQueued, err = auditQueuedAppRemovals(ctx, tx, actor, exits, checks, now)
		if err != nil {
			return err
		}
		out.Skipped = len(exits) - out.ChecksQueued
		if out.ChecksQueued == 0 {
			return ErrRemovalNoTargets
		}
		return auth.RecordAgentResource(ctx, tx, out.RequestID.String())
	})
	if err != nil {
		return RemovalReceipt{}, err
	}
	return out, nil
}

func requireRemovalAuthority(ctx context.Context, tx pgx.Tx, session auth.Session, actor, sid uuid.UUID, now time.Time) error {
	if session.AgentGrant != nil {
		return auth.RequireAgentGrant(ctx, tx, session, authz.DeviceDestructive, true)
	}
	return auth.RequireFreshSessionCapability(ctx, tx, actor, sid, now, authz.DeviceDestructive)
}

func queueAuditedAppRemoval(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, actor, request, enrolment uuid.UUID, bundle string, now time.Time, source ...*command.DynamicAppExit) error {
	check, err := command.QueueManagedAppRemoval(ctx, tx, scope, actor, request, enrolment, bundle, now, source...)
	if err != nil {
		return err
	}
	entry, err := audit.NewMDMRemoteOperationRequested(actor, enrolment, check, "RemoveApplication", now)
	if err != nil {
		return err
	}
	return audit.NewPostgresAppender().Append(ctx, tx, entry)
}

func (s *CatalogueService) appRemovalTargets(ctx context.Context, tx pgx.Tx, actor uuid.UUID, input RemovalRequest, lockGroup bool) ([]removalTarget, error) {
	// The HTTP check is only an early refusal. A scope can change before
	// this read, so check the named selector before revealing any targets.
	if err := requireRemovalTargetScope(ctx, tx, actor, input, nil); err != nil {
		return nil, err
	}
	members := `SELECT $1::uuid AS enrolment_id`
	args := []any{input.TargetID, s.assign.RemovalTargets + 1}
	if input.TargetKind == "group" {
		var revision int64
		query := `SELECT current_revision FROM device_groups WHERE id=$1`
		if lockGroup {
			query += ` FOR SHARE`
		}
		err := tx.QueryRow(ctx, query, input.TargetID).Scan(&revision)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrAssignmentNotFound
		}
		if err != nil {
			return nil, err
		}
		args = append(args, revision)
		members = `SELECT m.enrolment_id FROM device_group_enrolment_memberships m
 WHERE m.group_id=$1 AND m.revision=$3
 UNION
 SELECT e.id FROM device_group_memberships m JOIN managed_endpoints endpoint ON endpoint.id=m.endpoint_id AND endpoint.status='active'
 JOIN mdm_agent_device_correlations c ON c.agent_device_id=endpoint.id AND c.status='verified'
 JOIN mdm_enrolments e ON e.device_channel_id=c.device_channel_id
 WHERE m.group_id=$1 AND m.revision=$3 AND NOT EXISTS (
 SELECT 1 FROM mdm_agent_device_correlations other WHERE other.agent_device_id=endpoint.id AND other.id<>c.id AND other.status IN ('verified','high'))`
	}
	rows, err := tx.Query(ctx, `WITH members AS (`+members+`)
 SELECT e.id,d.authentication_generation FROM members m JOIN mdm_enrolments e ON e.id=m.enrolment_id
 JOIN mdm_devices d USING(device_channel_id)
 WHERE e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL AND d.authentication_generation IS NOT NULL
 ORDER BY e.id LIMIT $2`, args...)
	if err != nil {
		return nil, err
	}
	targets, err := pgx.CollectRows(rows, pgx.RowToStructByPos[removalTarget])
	if err != nil {
		return nil, err
	}
	if len(targets) > s.assign.RemovalTargets {
		return nil, ErrRemovalTooLarge
	}
	if len(targets) == 0 {
		return nil, ErrRemovalNoTargets
	}
	ids := make([]uuid.UUID, len(targets))
	for i, target := range targets {
		ids[i] = target.ID
	}
	// Check every effective enrolment, not just the group name. On confirm
	// this runs again under the existing actor, group and enrolment locks.
	if err := requireRemovalTargetScope(ctx, tx, actor, input, ids); err != nil {
		return nil, err
	}
	return targets, nil
}

// With no target selector, only an unscoped actor is admitted. A group edit can
// trigger per-device removals across the fleet.
func requireRemovalTargetScope(ctx context.Context, tx pgx.Tx, actor uuid.UUID, input RemovalRequest, ids []uuid.UUID) error {
	principal, err := auth.ResolveActiveUserPrincipal(ctx, tx, actor, auth.LockNone)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrAssignmentForbidden
	}
	if err != nil {
		return err
	}
	resolved := auth.Actor{Principal: principal}
	op := auth.Operation{
		Key: "mdm.appsbooks.removal",
		AnyOf: []auth.Requirement{
			{All: []authz.Capability{authz.DeviceDestructive}},
			{All: []authz.Capability{authz.OperationsCreate}},
			{All: []authz.Capability{authz.DeviceGroupsManage}},
		},
	}
	qualified, err := auth.QualifyForList(ctx, tx, resolved, op)
	if err != nil {
		return ErrAssignmentForbidden
	}
	var admitted bool
	err = tx.QueryRow(ctx, `SELECT NOT public.access_restricted($1::uuid, $2::uuid[], false, NULL::uuid[]) OR (
		(CASE $3::text WHEN 'group' THEN public.access_group($1::uuid, $2::uuid[], false, NULL::uuid[], $4::uuid, NULL::bigint)
			WHEN 'enrolment' THEN public.access_enrolment($1::uuid, $2::uuid[], false, NULL::uuid[], $4::uuid)
			ELSE false END)
		AND NOT EXISTS (SELECT 1 FROM unnest($5::uuid[]) AS target(id)
			WHERE public.access_enrolment($1::uuid, $2::uuid[], false, NULL::uuid[], target.id) IS NOT TRUE))`,
		actor, qualified, input.TargetKind, input.TargetID, ids).Scan(&admitted)
	if err != nil {
		return err
	}
	if !admitted {
		return ErrAssignmentForbidden
	}
	return nil
}

// auditQueuedAppRemovals records each queued check against its device and
// returns how many there were.
func auditQueuedAppRemovals(ctx context.Context, tx pgx.Tx, actor uuid.UUID, exits []command.ManagedAppExit, checks []uuid.UUID, now time.Time) (int, error) {
	entries := make([]audit.Entry, 0, len(checks))
	for i, check := range checks {
		if check == uuid.Nil {
			continue
		}
		entry, err := audit.NewMDMRemoteOperationRequested(actor, exits[i].Enrolment, check, "RemoveApplication", now)
		if err != nil {
			return 0, err
		}
		entries = append(entries, entry)
	}
	return len(entries), audit.NewPostgresAppender().AppendSet(ctx, tx, entries)
}

// ReadRemoval reports the stored check and command outcomes. Acknowledged
// means the device accepted RemoveApplication, not a new inventory observation.
func (s *CatalogueService) ReadRemoval(ctx context.Context, session auth.Session, id uuid.UUID) ([]RemovalOutcome, error) {
	if s == nil || id == uuid.Nil {
		return nil, ErrInvalid
	}
	if _, err := canonicalid.Read(session.UserID); err != nil {
		return nil, ErrAssignmentForbidden
	}
	var outcomes []RemovalOutcome
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		resolvedActor, err := auth.ResolveActorForSession(ctx, tx, session, now, authz.FleetRead, auth.LockNone)
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrAssignmentForbidden
		}
		if err != nil {
			return err
		}
		qualified, err := auth.QualifyForList(ctx, tx, resolvedActor, auth.CapabilityOperation("mdm.appsbooks.removal.read", authz.FleetRead))
		if err != nil {
			return ErrAssignmentForbidden
		}
		// A stored receipt identifies the request, not authority to see its devices.
		rows, err := tx.Query(ctx, `WITH access_scope AS MATERIALIZED (
 SELECT fleet, group_id FROM public.access_rows($3::uuid, $4::uuid[], false, NULL::uuid[])
)
SELECT check_q.enrolment_id, CASE
 WHEN coalesce(removal.closed_reason,check_q.closed_reason)='requester-ended' THEN 'requester-ended'
 WHEN a.refusal IS NOT NULL THEN a.refusal
 WHEN removal.state IN ('in_flight','queued') THEN 'removal-pending'
 WHEN removal.state IS NOT NULL THEN removal.state
 WHEN check_q.state IN ('in_flight','queued') THEN 'checking'
 ELSE 'check-incomplete' END AS state,a.blocker
 FROM mdm_managed_app_removal_checks a JOIN mdm_enrolment_queue check_q ON check_q.id=a.queue_id
 JOIN mdm_enrolments check_e ON check_e.id=check_q.enrolment_id
 LEFT JOIN mdm_enrolment_queue removal ON removal.id=a.removal_queue_id
 WHERE a.request_id=$1
   AND (EXISTS (SELECT 1 FROM access_scope WHERE fleet)
     OR EXISTS (SELECT 1 FROM access_scope sc JOIN device_groups dg ON dg.id=sc.group_id JOIN device_group_enrolment_memberships dm ON dm.group_id=dg.id AND dm.revision=dg.current_revision WHERE dm.enrolment_id=check_q.enrolment_id)
     OR EXISTS (SELECT 1 FROM mdm_agent_device_correlations corr JOIN access_scope sc ON NOT sc.fleet JOIN device_groups dg ON dg.id=sc.group_id JOIN device_group_memberships dm ON dm.group_id=dg.id AND dm.revision=dg.current_revision WHERE corr.device_channel_id=check_e.device_channel_id AND corr.status='verified' AND dm.endpoint_id=corr.agent_device_id))
 ORDER BY check_q.enrolment_id LIMIT $2`, id, s.assign.RemovalTargets+1, resolvedActor.Principal.UserID, qualified)
		if err != nil {
			return err
		}
		outcomes, err = pgx.CollectRows(rows, pgx.RowToStructByPos[RemovalOutcome])
		return err
	})
	if err != nil {
		return nil, err
	}
	if len(outcomes) == 0 {
		return nil, ErrAssignmentNotFound
	}
	if len(outcomes) > s.assign.RemovalTargets {
		return nil, ErrAssignmentUnavailable
	}
	return outcomes, nil
}
