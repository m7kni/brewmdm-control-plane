// Package vettedcommand persists named projections over the existing read-only
// command runner. It never constructs an executable command itself.
package vettedcommand

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/targetplatform"
)

var (
	ErrInvalid     = errors.New("vetted command input is invalid")
	ErrForbidden   = errors.New("vetted command authority is unavailable")
	ErrUnavailable = errors.New("vetted command store is unavailable")
	ErrNotFound    = errors.New("vetted command is unavailable")
)

type Runner interface {
	CreateSavedCommandInTx(context.Context, pgx.Tx, auth.Session, command.ReadOnlySubcommand, *protocol.HomebrewPackageReferenceV1, []string) (command.CommandInvocation, error)
}

// ScheduledRunner prepares an invocation without writing it. Its returned
// function persists the invocation in the same schedule transaction.
type ScheduledRunner interface {
	PrepareScheduledReadOnlyCommandInTx(context.Context, pgx.Tx, time.Time, string, command.ReadOnlySubcommand, *protocol.HomebrewPackageReferenceV1, []string) (func() (command.CommandInvocation, error), error)
}

type Service struct {
	pool   *pgxpool.Pool
	runner Runner
}

func NewService(pool *pgxpool.Pool, runner Runner) *Service {
	return &Service{pool: pool, runner: runner}
}

type SaveInput struct {
	Name, Description string
	Subcommand        command.ReadOnlySubcommand
	Target            *protocol.HomebrewPackageReferenceV1
	TargetEndpointIDs []string
}

// GroupTarget is one group a saved check is assigned to, frozen at the group
// revision that was current when the assignment was saved. A run reaches the
// devices that revision held, so a later membership change never moves it.
type GroupTarget struct {
	GroupID  string `json:"groupId"`
	Revision uint64 `json:"revision"`
}

// Check is the wire shape the console reads: every key is explicit so a Go
// field rename can never change what the console sees.
type Check struct {
	ID          string                               `json:"id"`
	Name        string                               `json:"name"`
	Description string                               `json:"description"`
	Subcommand  command.ReadOnlySubcommand           `json:"subcommand"`
	Target      *protocol.HomebrewPackageReferenceV1 `json:"target"`
	CreatedAt   time.Time                            `json:"createdAt"`
	Runs        []Run                                `json:"runs"`
	ScheduleIDs []string                             `json:"scheduleIds"`
	Groups      []GroupTarget                        `json:"groups"`
	// SkippedTargets is the group members a run of this check leaves out.
	SkippedTargets []targetplatform.Skipped `json:"skippedTargets,omitempty"`
}

// AssociateSchedule records use of an existing schedule authority as the
// review cadence for this check. It intentionally does not materialize a new
// command: schedule execution remains outside this package.
func (s *Service) AssociateSchedule(ctx context.Context, session auth.Session, checkID, scheduleID string) error {
	if s == nil || s.pool == nil || ctx == nil {
		return ErrInvalid
	}
	user, sid, err := managerIDs(session)
	if err != nil {
		return ErrForbidden
	}
	check, err := canonicalid.Read(checkID)
	if err != nil {
		return ErrNotFound
	}
	schedule, err := canonicalid.Read(scheduleID)
	if err != nil {
		return ErrInvalid
	}
	return store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := requireManage(ctx, tx, session, user, sid, now); err != nil {
			return err
		}
		var checkExists, scheduleExists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM vetted_commands WHERE id=$1 AND archived_at IS NULL), EXISTS(SELECT 1 FROM operation_schedules WHERE id=$2)`, check, schedule).Scan(&checkExists, &scheduleExists); err != nil {
			return ErrUnavailable
		}
		if !checkExists || !scheduleExists {
			return ErrNotFound
		}
		tag, err := tx.Exec(ctx, `INSERT INTO vetted_command_schedule_associations(vetted_command_id,schedule_id,created_at) VALUES($1,$2,$3) ON CONFLICT DO NOTHING`, check, schedule, now)
		if err != nil {
			return ErrUnavailable
		}
		if session.AgentGrant != nil {
			if tag.RowsAffected() == 1 {
				if err := auth.RecordAgentResource(ctx, tx, check.String()); err != nil {
					return ErrUnavailable
				}
			}
			return requireManage(ctx, tx, session, user, sid, now)
		}
		return nil
	})
}

// SweepResults is independently executable by a maintenance owner. Its cutoff
// comes only from the saved-check policy seeded at migration time.
func (s *Service) SweepResults(ctx context.Context, batchSize uint64) (uint64, error) {
	if s == nil || s.pool == nil || ctx == nil || batchSize == 0 || batchSize > math.MaxInt64 {
		return 0, ErrInvalid
	}
	var affected int64
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var days int64
		var now time.Time
		var err error
		if err = tx.QueryRow(ctx, `SELECT retention_days FROM vetted_command_result_retention WHERE id`).Scan(&days); err != nil || days < 0 {
			return ErrUnavailable
		}
		if now, err = store.DatabaseNow(ctx, tx); err != nil {
			return ErrUnavailable
		}
		// Delivery distinguishes saved checks from ordinary commands by the
		// receipt. Never sweep through a check still awaiting delivery.
		if err = tx.QueryRow(ctx, `SELECT sweep_vetted_command_runs(least($1::timestamptz,(
			SELECT min(r.created_at) FROM vetted_command_runs r WHERE EXISTS (
				SELECT FROM command_targets t WHERE t.invocation_id=r.command_invocation_id AND t.state IN ('queued','offered')
			))),$2)`, now.AddDate(0, 0, -int(days)), int64(batchSize)).Scan(&affected); err != nil || affected < 0 { // #nosec G115 -- batchSize is bounded above.
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	if affected < 0 {
		return 0, ErrUnavailable
	}
	return uint64(affected), nil // #nosec G115 -- the negative case is rejected above.
}

type Run struct {
	ID                  string    `json:"id"`
	CheckID             string    `json:"checkId"`
	CommandInvocationID string    `json:"commandInvocationId"`
	ActorUserID         string    `json:"actorUserId"`
	Trigger             Trigger   `json:"trigger"`
	ScheduleID          *string   `json:"scheduleId"`
	CreatedAt           time.Time `json:"createdAt"`
	Results             []Result  `json:"results"`
	// LeftOut names the Macs a new run passed over.
	LeftOut []policy.LeftOutMac `json:"leftOut,omitempty"`
}
type Trigger string

const (
	OnDemand  Trigger = "on_demand"
	Scheduled Trigger = "scheduled"
)

type Outcome string

const (
	Passed      Outcome = "passed"
	Failed      Outcome = "failed"
	Unreachable Outcome = "unreachable"
	Pending     Outcome = "pending"
)

type Change string

const (
	NoPreviousResult Change = "no_previous_result"
	Unchanged        Change = "unchanged"
	Improved         Change = "improved"
	Regressed        Change = "regressed"
	Changed          Change = "changed"
)

type Result struct {
	EndpointID string  `json:"endpointId"`
	Outcome    Outcome `json:"outcome"`
	ExitStatus *uint64 `json:"exitStatus"`
	Change     Change  `json:"change"`
}

// savedCheckGroups is the most groups one saved check can carry, from the
// library assignment limits manifest.
var savedCheckGroups = func() int {
	limits, err := adminapi.LibraryAssignmentLimitsV1()
	if err != nil {
		panic(err)
	}
	return limits.SavedCheckGroups
}()

// SetGroups replaces the groups a saved check is assigned to. Each kept or new
// group is frozen at the revision that is current now, so editing the
// assignment is also how a check takes up a group's newer membership. It needs
// the authority that already governs saving a check (vetted-commands.manage)
// on a fresh session. An empty set withdraws every group; the explicit
// default devices stay.
func (s *Service) SetGroups(ctx context.Context, session auth.Session, checkID string, groupIDs []string) ([]GroupTarget, error) {
	if s == nil || s.pool == nil || ctx == nil || len(groupIDs) > savedCheckGroups {
		return nil, ErrInvalid
	}
	user, sid, err := managerIDs(session)
	if err != nil {
		return nil, ErrForbidden
	}
	check, err := canonicalid.Read(checkID)
	if err != nil {
		return nil, ErrNotFound
	}
	wanted := make([]uuid.UUID, 0, len(groupIDs))
	seen := map[uuid.UUID]bool{}
	for _, value := range groupIDs {
		id, err := canonicalid.Read(value)
		if err != nil || seen[id] {
			return nil, ErrInvalid
		}
		seen[id] = true
		wanted = append(wanted, id)
	}
	targets := []GroupTarget{}
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := requireManage(ctx, tx, session, user, sid, now); err != nil {
			return err
		}
		var locked uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT id FROM vetted_commands WHERE id=$1 AND archived_at IS NULL FOR UPDATE`, check).Scan(&locked); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `UPDATE vetted_command_group_targets SET removed_at=$2 WHERE vetted_command_id=$1 AND removed_at IS NULL`, check, now); err != nil {
			return ErrUnavailable
		}
		for _, group := range wanted {
			var revision int64
			if err := tx.QueryRow(ctx, `SELECT current_revision FROM device_groups WHERE id=$1`, group).Scan(&revision); err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return ErrNotFound
				}
				return ErrUnavailable
			}
			if revision <= 0 {
				return ErrNotFound
			}
			if _, err := tx.Exec(ctx, `INSERT INTO vetted_command_group_targets(id,vetted_command_id,group_id,group_revision,assigned_by_user_id,assigned_at) VALUES($1,$2,$3,$4,$5,$6)`, uuid.New(), check, group, revision, user, now); err != nil {
				return ErrUnavailable
			}
			targets = append(targets, GroupTarget{GroupID: group.String(), Revision: uint64(revision)}) // #nosec G115 -- revision is positive.
		}
		if err := auth.RecordAgentResource(ctx, tx, check.String()); err != nil {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(targets, func(i, j int) bool { return targets[i].GroupID < targets[j].GroupID })
	return targets, nil
}

func (s *Service) Save(ctx context.Context, session auth.Session, input SaveInput) (Check, error) {
	if s == nil || s.pool == nil || ctx == nil || !validSave(input) {
		return Check{}, ErrInvalid
	}
	user, sid, err := managerIDs(session)
	if err != nil {
		return Check{}, ErrForbidden
	}
	var target any
	if input.Target != nil {
		target, err = json.Marshal(input.Target)
		if err != nil {
			return Check{}, ErrInvalid
		}
	}
	check := Check{ID: uuid.NewString(), Name: strings.TrimSpace(input.Name), Description: input.Description, Subcommand: input.Subcommand, Target: input.Target, Runs: []Run{}, ScheduleIDs: []string{}, Groups: []GroupTarget{}}
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := requireManage(ctx, tx, session, user, sid, now); err != nil {
			return err
		}
		targets := make([]uuid.UUID, 0, len(input.TargetEndpointIDs))
		for _, value := range input.TargetEndpointIDs {
			id, err := canonicalid.Read(value)
			if err != nil {
				return ErrInvalid
			}
			targets = append(targets, id)
		}
		if err := targetplatform.RequireNoLinux(ctx, tx, targets); errors.Is(err, targetplatform.ErrLinux) {
			return fmt.Errorf("%w: %w", ErrInvalid, err)
		} else if err != nil {
			return ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `INSERT INTO vetted_commands(id,name,description,subcommand,target,created_by_user_id,created_at) VALUES($1,$2,$3,$4,$5,$6,$7)`, check.ID, check.Name, check.Description, check.Subcommand, target, user, now); err != nil {
			return ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `INSERT INTO vetted_command_default_targets(vetted_command_id,endpoint_id) SELECT $1,unnest($2::uuid[])`, check.ID, targets); err != nil {
			return ErrUnavailable
		}
		if err := auth.RecordAgentResource(ctx, tx, check.ID); err != nil {
			return ErrUnavailable
		}
		check.CreatedAt = now.UTC()
		return nil
	})
	return check, err
}

// Start locks the definition until both the command and its saved-check
// receipt commit. Delivery must never see this as an ordinary command.
func (s *Service) Start(ctx context.Context, session auth.Session, checkID string) (Run, error) {
	if s == nil || s.pool == nil || s.runner == nil || ctx == nil {
		return Run{}, ErrInvalid
	}
	user, _, err := auth.OperationIdentity(session)
	if err != nil {
		return Run{}, ErrForbidden
	}
	parsed, err := canonicalid.Read(checkID)
	if err != nil {
		return Run{}, ErrNotFound
	}
	// Direct callers need the same complete assignment as the HTTP route.
	if _, _, ok := auth.OperationFromContext(ctx); !ok {
		ctx = auth.WithOperation(ctx, command.SavedCheckOperation())
	}
	var input SaveInput
	var run Run
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := secrettarget.LockGroupDelivery(ctx, tx); err != nil {
			return ErrUnavailable
		}
		actor, err := auth.ResolveActorForSession(ctx, tx, session, now, authz.VettedCommandsRun, auth.LockUpdate)
		if err != nil {
			return runAuthorityError(err)
		}
		qualified, err := auth.QualifyForList(ctx, tx, actor, command.SavedCheckOperation())
		if err != nil {
			return runAuthorityError(err)
		}
		var target []byte
		if err := tx.QueryRow(ctx, `SELECT name,description,subcommand,target FROM vetted_commands WHERE id=$1 AND archived_at IS NULL FOR SHARE`, parsed).Scan(&input.Name, &input.Description, &input.Subcommand, &target); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return ErrUnavailable
		}
		if string(target) != "null" && len(target) != 0 && json.Unmarshal(target, &input.Target) != nil {
			return ErrUnavailable
		}
		input.TargetEndpointIDs, err = runTargets(ctx, tx, parsed.String(), user, qualified)
		if errors.Is(err, ErrForbidden) {
			return err
		}
		if errors.Is(err, targetplatform.ErrLinux) {
			return fmt.Errorf("%w: %w", ErrInvalid, err)
		}
		if err != nil || !validSave(input) {
			return ErrUnavailable
		}
		invocation, err := s.runner.CreateSavedCommandInTx(ctx, tx, session, input.Subcommand, input.Target, input.TargetEndpointIDs)
		if err != nil {
			return err
		}
		run = Run{ID: uuid.NewString(), CheckID: parsed.String(), CommandInvocationID: invocation.ID, ActorUserID: user.String(), Trigger: OnDemand, LeftOut: invocation.LeftOut}
		if _, err = tx.Exec(ctx, `INSERT INTO vetted_command_runs(id,vetted_command_id,command_invocation_id,actor_user_id,trigger,created_at) VALUES($1,$2,$3,$4,$5,$6)`, run.ID, parsed, invocation.ID, user, run.Trigger, now); err != nil {
			return ErrUnavailable
		}
		run.CreatedAt = now.UTC()
		return auth.RecordAgentResource(ctx, tx, run.ID)
	})
	if err != nil {
		return Run{}, err
	}
	return run, nil
}

func runAuthorityError(err error) error {
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	}
	return ErrUnavailable
}

// runTargets checks the pinned group itself and all its original members
// before excluding inactive and unsupported devices. Both callers hold the
// membership lease and a share lock on the check against SetGroups.
func runTargets(ctx context.Context, tx pgx.Tx, check string, user uuid.UUID, qualified []uuid.UUID) ([]string, error) {
	var allowed bool
	var endpoints []string
	err := tx.QueryRow(ctx, `WITH defaults AS (
		SELECT endpoint_id FROM vetted_command_default_targets WHERE vetted_command_id=$1
	), pinned AS (
		SELECT group_id,group_revision FROM vetted_command_group_targets WHERE vetted_command_id=$1 AND removed_at IS NULL
	)
	SELECT NOT EXISTS (SELECT FROM defaults WHERE NOT public.access_endpoint($2,$3,false,NULL::uuid[],endpoint_id))
		AND NOT EXISTS (SELECT FROM pinned WHERE NOT public.access_group($2,$3,false,NULL::uuid[],group_id,group_revision)),
		ARRAY(SELECT endpoint_id::text FROM defaults UNION SELECT m.endpoint_id::text FROM pinned g
		JOIN device_group_memberships m ON m.group_id=g.group_id AND m.revision=g.group_revision
		JOIN managed_endpoints e ON e.id=m.endpoint_id AND e.status='active' ORDER BY 1)`, check, user, qualified).Scan(&allowed, &endpoints)
	if err != nil {
		return nil, ErrUnavailable
	}
	if !allowed {
		return nil, ErrForbidden
	}
	return targetplatform.DropLinux(ctx, tx, endpoints)
}

// MaterializeScheduleInTx prepares and persists the associated checks in tx.
// Call PrepareScheduleInTx instead if the checks are part of a larger write.
func (s *Service) MaterializeScheduleInTx(ctx context.Context, tx pgx.Tx, now time.Time, scheduleID, actorUserID string) ([]Run, error) {
	persist, err := s.PrepareScheduleInTx(ctx, tx, now, scheduleID, actorUserID)
	if err != nil {
		return nil, err
	}
	return persist()
}

// PrepareScheduleInTx settles all runnable saved checks without writing any
// invocation or receipt. Its returned function persists them in the same tx.
func (s *Service) PrepareScheduleInTx(ctx context.Context, tx pgx.Tx, now time.Time, scheduleID, actorUserID string) (func() ([]Run, error), error) {
	if s == nil || s.pool == nil || ctx == nil || tx == nil || now.IsZero() {
		return nil, ErrInvalid
	}
	schedule, err := canonicalid.Read(scheduleID)
	if err != nil {
		return nil, ErrInvalid
	}
	actor, err := canonicalid.Read(actorUserID)
	if err != nil {
		return nil, ErrInvalid
	}
	// Check the whole operation before looking up checks, even when none are runnable.
	// Each associated check narrows and verifies its own default and pinned targets below.
	ctx = auth.WithOperation(ctx, command.SavedCheckOperation())
	if err := auth.RequireActiveUserCapability(devicescope.WithNarrowed(ctx), tx, actor, authz.VettedCommandsRun); err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return nil, ErrForbidden
		}
		return nil, ErrUnavailable
	}
	// Bind the caller to the stored creator and keep the schedule's original
	// credential use for the command delivery check.
	var use, token uuid.NullUUID
	err = tx.QueryRow(ctx, `SELECT admitted.id,admitted.actor_token_id FROM operation_schedules s
		LEFT JOIN LATERAL (SELECT e.id,e.actor_token_id FROM api_agent_resource_effects r
		JOIN api_token_audit_events e ON e.id=r.use_event_id
		WHERE r.resource_id=s.id AND e.operation='use' AND e.request_operation='POST /api/v1/operation-schedules'
		ORDER BY e.occurred_at DESC,e.id DESC LIMIT 1) admitted ON true
		WHERE s.id=$1 AND s.creator_user_id=$2`, schedule, actor).Scan(&use, &token)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrForbidden
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	if err := secrettarget.LockGroupDelivery(ctx, tx); err != nil {
		return nil, ErrUnavailable
	}
	rows, err := tx.Query(ctx, `SELECT command.id::text,command.subcommand,command.target FROM vetted_command_schedule_associations association JOIN vetted_commands command ON command.id=association.vetted_command_id AND command.archived_at IS NULL WHERE association.schedule_id=$1 ORDER BY command.id FOR SHARE OF command`, schedule)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	type materialization struct {
		id         string
		subcommand command.ReadOnlySubcommand
		target     *protocol.HomebrewPackageReferenceV1
		endpoints  []string
		persist    func() (command.CommandInvocation, error)
	}
	byCheck := []materialization{}
	for rows.Next() {
		var item materialization
		var targetRaw []byte
		if err := rows.Scan(&item.id, &item.subcommand, &targetRaw); err != nil {
			return nil, ErrUnavailable
		}
		if string(targetRaw) != "null" && len(targetRaw) != 0 && json.Unmarshal(targetRaw, &item.target) != nil {
			return nil, ErrUnavailable
		}
		byCheck = append(byCheck, item)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	// An ordinary operation schedule has no saved checks to authorise.
	if len(byCheck) == 0 {
		return func() ([]Run, error) { return []Run{}, nil }, nil
	}
	if use.Valid {
		issuer := auth.Session{UserID: actorUserID, AgentGrant: &auth.AgentGrant{TokenID: token.UUID, UseID: use.UUID, Capability: authz.VettedCommandsRun}}
		if err := auth.RequireAgentGrant(ctx, tx, issuer, authz.VettedCommandsRun, true, authz.CommandsRun, authz.CommandsRead); err != nil {
			return nil, runAuthorityError(err)
		}
	}
	principal, err := auth.ResolveActiveUserPrincipal(ctx, tx, actor, auth.LockShare)
	if err != nil {
		return nil, runAuthorityError(err)
	}
	qualified, err := auth.QualifyForList(ctx, tx, auth.Actor{Principal: principal, TokenUse: use}, command.SavedCheckOperation())
	if err != nil {
		return nil, runAuthorityError(err)
	}
	runnable := byCheck[:0]
	for _, item := range byCheck {
		kept, err := runTargets(ctx, tx, item.id, actor, qualified)
		if errors.Is(err, ErrForbidden) {
			return nil, err
		}
		if errors.Is(err, targetplatform.ErrLinux) {
			continue
		}
		if err != nil {
			return nil, ErrUnavailable
		}
		if len(kept) == 0 {
			continue
		}
		item.endpoints = kept
		runnable = append(runnable, item)
	}
	byCheck = runnable
	if len(byCheck) == 0 {
		return func() ([]Run, error) { return []Run{}, nil }, nil
	}
	runner, ok := s.runner.(ScheduledRunner)
	if !ok {
		return nil, ErrUnavailable
	}
	var waiting, refused, forbidden bool
	for i := range byCheck {
		item := &byCheck[i]
		persist, err := runner.PrepareScheduledReadOnlyCommandInTx(ctx, tx, now, actorUserID, item.subcommand, item.target, item.endpoints)
		switch {
		case err == nil:
			item.persist = persist
		case errors.Is(err, command.ErrForbidden):
			forbidden = true
		case errors.Is(err, command.ErrConflict), errors.Is(err, command.ErrInvalid), errors.Is(err, command.ErrNotFound):
			refused = true
		case errors.Is(err, policy.ErrPolicyNotFound):
			waiting = true
		default:
			return nil, err // Storage failure: no settlement can be committed.
		}
	}
	// A definite refusal wins over a policy gap, in either check order.
	switch {
	case forbidden:
		return nil, ErrForbidden
	case refused:
		return nil, command.ErrConflict
	case waiting:
		return nil, policy.ErrPolicyNotFound
	}
	return func() ([]Run, error) {
		runs := make([]Run, 0, len(byCheck))
		for _, item := range byCheck {
			invocation, err := item.persist()
			if err != nil {
				return nil, err
			}
			if use.Valid {
				tag, err := tx.Exec(ctx, `UPDATE command_invocations SET agent_use_id=$1 WHERE id=$2 AND actor_user_id=$3`, use.UUID, invocation.ID, actor)
				if err != nil || tag.RowsAffected() != 1 {
					return nil, ErrUnavailable
				}
			}
			run := Run{ID: uuid.NewString(), CheckID: item.id, CommandInvocationID: invocation.ID, ActorUserID: actorUserID, Trigger: Scheduled, ScheduleID: &scheduleID, CreatedAt: now.UTC()}
			if _, err := tx.Exec(ctx, `INSERT INTO vetted_command_runs(id,vetted_command_id,command_invocation_id,actor_user_id,trigger,schedule_id,created_at) VALUES($1,$2,$3,$4,$5,$6,$7)`, run.ID, item.id, invocation.ID, actor, run.Trigger, schedule, now); err != nil {
				return nil, ErrUnavailable
			}
			runs = append(runs, run)
		}
		return runs, nil
	}, nil
}

func (s *Service) List(ctx context.Context, session auth.Session) ([]Check, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return nil, ErrInvalid
	}
	checks := []Check{}
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		actor, err := auth.ResolveActorForSession(ctx, tx, session, now, authz.CommandsRead, auth.LockNone)
		if err != nil {
			return runAuthorityError(err)
		}
		qualified, err := auth.QualifyForList(ctx, tx, actor, auth.OperationFor("vetted-commands.list", authz.CommandsRead))
		if err != nil {
			return runAuthorityError(err)
		}
		restricted, err := auth.AccessRestricted(ctx, tx, actor, qualified)
		if err != nil {
			return ErrUnavailable
		}
		visibleGroup := targetplatform.VisibleGroup(actor.Principal.UserID, qualified)
		rows, err := tx.Query(ctx, `SELECT id::text,name,description,subcommand,target,created_at FROM vetted_commands WHERE archived_at IS NULL ORDER BY name`)
		if err != nil {
			return ErrUnavailable
		}
		defer rows.Close()
		for rows.Next() {
			var item Check
			var target []byte
			if err := rows.Scan(&item.ID, &item.Name, &item.Description, &item.Subcommand, &target, &item.CreatedAt); err != nil {
				return ErrUnavailable
			}
			if string(target) != "null" && len(target) != 0 && json.Unmarshal(target, &item.Target) != nil {
				return ErrUnavailable
			}
			item.CreatedAt = item.CreatedAt.UTC()
			checks = append(checks, item)
		}
		if rows.Err() != nil {
			return ErrUnavailable
		}
		rows.Close()
		for index := range checks {
			checks[index].Runs, err = loadRuns(ctx, tx, checks[index].ID, actor.Principal.UserID, qualified)
			if err != nil {
				return err
			}
			checks[index].ScheduleIDs = []string{}
			checks[index].Groups = []GroupTarget{}
			groupRows, err := tx.Query(ctx, `SELECT group_id::text,group_revision FROM vetted_command_group_targets WHERE vetted_command_id=$1 AND removed_at IS NULL ORDER BY group_id`, checks[index].ID)
			if err != nil {
				return ErrUnavailable
			}
			for groupRows.Next() {
				var target GroupTarget
				var revision int64
				if groupRows.Scan(&target.GroupID, &revision) != nil || revision <= 0 {
					groupRows.Close()
					return ErrUnavailable
				}
				target.Revision = uint64(revision) // #nosec G115 -- the schema and the check above keep the revision positive.
				checks[index].Groups = append(checks[index].Groups, target)
			}
			groupRows.Close()
			if groupRows.Err() != nil {
				return ErrUnavailable
			}
			seen := map[string]bool{}
			groups := checks[index].Groups
			checks[index].Groups = groups[:0]
			for _, target := range groups {
				skipped, visible, err := visibleGroup(ctx, tx, target.GroupID, target.Revision)
				if err != nil {
					return ErrUnavailable
				}
				if !visible {
					continue
				}
				checks[index].Groups = append(checks[index].Groups, target)
				for _, device := range skipped {
					if !seen[device.EndpointID] {
						seen[device.EndpointID] = true
						checks[index].SkippedTargets = append(checks[index].SkippedTargets, device)
					}
				}
			}
			if restricted {
				for i := range checks[index].Runs {
					checks[index].Runs[i].ScheduleID = nil
				}
				continue
			}
			scheduleRows, err := tx.Query(ctx, `SELECT schedule_id::text FROM vetted_command_schedule_associations WHERE vetted_command_id=$1 ORDER BY schedule_id`, checks[index].ID)
			if err != nil {
				return ErrUnavailable
			}
			for scheduleRows.Next() {
				var id string
				if scheduleRows.Scan(&id) != nil {
					scheduleRows.Close()
					return ErrUnavailable
				}
				checks[index].ScheduleIDs = append(checks[index].ScheduleIDs, id)
			}
			scheduleRows.Close()
			if scheduleRows.Err() != nil {
				return ErrUnavailable
			}
		}
		return nil
	})
	return checks, err
}

func loadRuns(ctx context.Context, tx pgx.Tx, checkID string, user uuid.UUID, qualified []uuid.UUID) ([]Run, error) {
	rows, err := tx.Query(ctx, `SELECT id::text,vetted_command_id::text,command_invocation_id::text,actor_user_id::text,trigger,schedule_id::text,created_at FROM vetted_command_runs r WHERE vetted_command_id=$1 AND EXISTS (SELECT FROM command_targets t WHERE t.invocation_id=r.command_invocation_id AND public.access_endpoint($2,$3,false,NULL::uuid[],t.endpoint_id)) ORDER BY created_at DESC,id DESC LIMIT 2`, checkID, user, qualified)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	runs := []Run{}
	for rows.Next() {
		var run Run
		if err := rows.Scan(&run.ID, &run.CheckID, &run.CommandInvocationID, &run.ActorUserID, &run.Trigger, &run.ScheduleID, &run.CreatedAt); err != nil {
			return nil, ErrUnavailable
		}
		run.CreatedAt = run.CreatedAt.UTC()
		runs = append(runs, run)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	rows.Close()
	for index := range runs {
		results, err := loadResults(ctx, tx, runs[index].CommandInvocationID, user, qualified)
		if err != nil {
			return nil, err
		}
		runs[index].Results = results
	}
	if len(runs) == 2 {
		previous := indexResults(runs[1].Results)
		for i := range runs[0].Results {
			change, err := Compare(previous[runs[0].Results[i].EndpointID], runs[0].Results[i])
			if err != nil {
				return nil, err
			}
			runs[0].Results[i].Change = change
		}
	}
	for i := range runs {
		if i == 1 || len(runs) == 1 {
			for j := range runs[i].Results {
				runs[i].Results[j].Change = NoPreviousResult
			}
		}
	}
	return runs, nil
}
func loadResults(ctx context.Context, tx pgx.Tx, invocation string, user uuid.UUID, qualified []uuid.UUID) ([]Result, error) {
	rows, err := tx.Query(ctx, `SELECT target.endpoint_id::text,target.state,snapshot.outcome,snapshot.exit_status FROM command_targets target LEFT JOIN vetted_command_runs run ON run.command_invocation_id=target.invocation_id LEFT JOIN vetted_command_results snapshot ON snapshot.run_id=run.id AND snapshot.endpoint_id=target.endpoint_id WHERE target.invocation_id=$1 AND public.access_endpoint($2,$3,false,NULL::uuid[],target.endpoint_id) ORDER BY target.endpoint_id`, invocation, user, qualified)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	values := []Result{}
	for rows.Next() {
		var result Result
		var state string
		var status *int64
		var outcome *string
		if err := rows.Scan(&result.EndpointID, &state, &outcome, &status); err != nil {
			return nil, ErrUnavailable
		}
		if outcome != nil {
			result.Outcome = Outcome(*outcome)
			if status != nil {
				if *status < 0 {
					return nil, ErrUnavailable
				}
				value := uint64(*status) // #nosec G115 -- the negative case is rejected above.
				result.ExitStatus = &value
			}
		} else if status != nil {
			if *status < 0 {
				return nil, ErrUnavailable
			}
			value := uint64(*status) // #nosec G115 -- the negative case is rejected above.
			result.ExitStatus = &value
			if value == 0 {
				result.Outcome = Passed
			} else {
				result.Outcome = Failed
			}
		} else if state == "queued" || state == "offered" {
			result.Outcome = Pending
		} else {
			result.Outcome = Unreachable
		}
		values = append(values, result)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return values, nil
}
func indexResults(values []Result) map[string]*Result {
	found := make(map[string]*Result, len(values))
	for i := range values {
		found[values[i].EndpointID] = &values[i]
	}
	return found
}
func Compare(previous *Result, current Result) (Change, error) {
	if current.EndpointID == "" || !validResult(current) || (previous != nil && (previous.EndpointID != current.EndpointID || !validResult(*previous))) {
		return "", ErrInvalid
	}
	if previous == nil {
		return NoPreviousResult, nil
	}
	if previous.Outcome == current.Outcome {
		return Unchanged, nil
	}
	if previous.Outcome == Failed && current.Outcome == Passed {
		return Improved, nil
	}
	if previous.Outcome == Passed && current.Outcome == Failed {
		return Regressed, nil
	}
	return Changed, nil
}
func validResult(value Result) bool {
	switch value.Outcome {
	case Passed, Failed:
		return value.ExitStatus != nil
	case Unreachable, Pending:
		return value.ExitStatus == nil
	}
	return false
}

func validSave(input SaveInput) bool {
	if !input.Subcommand.Valid() || !utf8.ValidString(input.Name) || !utf8.ValidString(input.Description) || len(strings.TrimSpace(input.Name)) == 0 || len(input.Name) > 160 || len(input.Description) > 2000 || len(input.TargetEndpointIDs) == 0 {
		return false
	}
	needs := input.Subcommand == command.CommandInfo || input.Subcommand == command.CommandDeps || input.Subcommand == command.CommandUses
	if needs != (input.Target != nil) {
		return false
	}
	seen := map[string]struct{}{}
	for _, value := range input.TargetEndpointIDs {
		if _, err := canonicalid.Read(value); err != nil {
			return false
		}
		if _, ok := seen[value]; ok {
			return false
		}
		seen[value] = struct{}{}
	}
	return true
}

func managerIDs(session auth.Session) (uuid.UUID, uuid.UUID, error) {
	if session.ReadGrant != nil {
		return uuid.Nil, uuid.Nil, ErrForbidden
	}
	return auth.OperationIdentity(session)
}

// requireManage checks vetted-commands.manage in the write transaction: the
// active Owner or Admin session, or the exact admitted use and its issuer.
func requireManage(ctx context.Context, tx pgx.Tx, session auth.Session, user, sid uuid.UUID, now time.Time) error {
	if session.AgentGrant != nil {
		if err := auth.RequireAgentGrant(ctx, tx, session, authz.VettedCommandsManage, true); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return ErrUnavailable
		}
		return nil
	}
	if err := auth.RequireFleetAdministrativeCapability(ctx, tx, user, sid, now, false, authz.VettedCommandsManage); err != nil {
		return ErrForbidden
	}
	return nil
}
