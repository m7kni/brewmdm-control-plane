package command

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	policyservice "github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/targetplatform"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type CommandInvocation struct {
	ID                string                               `json:"id"`
	Subcommand        ReadOnlySubcommand                   `json:"subcommand"`
	TargetEndpointIDs []string                             `json:"targetEndpointIds"`
	Target            *protocol.HomebrewPackageReferenceV1 `json:"target,omitempty"`
	Results           []CommandResultProjection            `json:"results"`
	// Failures names the Macs where the command ended without a result.
	Failures []CommandFailureProjection `json:"failures,omitempty"`
	// LeftOut names requested Macs that got no command. Only creation returns it.
	LeftOut []policyservice.LeftOutMac `json:"leftOut,omitempty"`
	// SkippedTargets is the group members this command left out. It is in the
	// answer to the request only: a command keeps no group to read it from.
	SkippedTargets []targetplatform.Skipped `json:"skippedTargets,omitempty"`
}
type CommandResultProjection struct {
	EndpointID           string                             `json:"endpointId"`
	ExitStatus           uint64                             `json:"exitStatus"`
	TargetState          string                             `json:"targetState"`
	OutputManifestDigest string                             `json:"outputManifestDigest"`
	Truncated            bool                               `json:"truncated"`
	CompletedAt          time.Time                          `json:"completedAt"`
	OutputSummary        *protocol.OperationOutputSummaryV1 `json:"outputSummary,omitempty"`
	Output               string                             `json:"output,omitempty"`
}

// CommandFailureProjection is a target that failed without running to a
// result. Reason is the agent's refusal, or attempts-exhausted when the server
// ended the command.
type CommandFailureProjection struct {
	EndpointID string `json:"endpointId"`
	Reason     string `json:"reason"`
}

func commandNeedsTarget(v ReadOnlySubcommand) bool {
	return v == CommandInfo || v == CommandDeps || v == CommandUses
}

// ListCommands returns one page of the actor's invocations, newest first. An
// empty before starts at the newest; otherwise the page holds what is older
// than that invocation.
func (s *Store) ListCommands(ctx context.Context, session auth.Session, before string, pageItems uint64) (any, error) {
	if s == nil || s.pool == nil || pageItems == 0 || pageItems >= math.MaxInt32 {
		return nil, ErrInvalid
	}
	user, err := canonicalUUID(session.UserID)
	if err != nil {
		return nil, ErrForbidden
	}
	cursorID := uuid.Nil
	if before != "" {
		if cursorID, err = canonicalUUID(before); err != nil {
			return nil, ErrInvalid
		}
	}
	if session.ReadGrant == nil && session.AgentGrant == nil {
		session = auth.ReadActor(ctx, session.UserID, session.ID)
	}
	var values []CommandInvocation
	var nextCursor string
	// Erasure can remove both targets and results between queries.
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, e := store.DatabaseNow(ctx, tx)
		if e != nil || now.Unix() < 0 {
			return ErrUnavailable
		}
		actor, e := auth.ResolveActorForSession(ctx, tx, session, now, authz.CommandsRead, auth.LockNone)
		if e != nil {
			return ErrForbidden
		}
		qualified, e := auth.QualifyForList(ctx, tx, actor, auth.OperationFor("commands.list", authz.CommandsRead))
		if e != nil {
			return ErrForbidden
		}
		restricted, e := auth.AccessRestricted(ctx, tx, actor, qualified)
		if e != nil {
			return ErrUnavailable
		}
		// The first page starts beyond every row.
		cursorAt := pgtype.Timestamptz{InfinityModifier: pgtype.Infinity, Valid: true}
		if before != "" {
			// Another actor's invocation is as unknown as a missing one.
			e = tx.QueryRow(ctx, `SELECT created_at FROM command_invocations i WHERE id=$1 AND actor_user_id=$2
			AND (NOT $3::boolean OR EXISTS (SELECT FROM command_targets t WHERE t.invocation_id=i.id AND public.access_endpoint($2,$4,false,NULL::uuid[],t.endpoint_id)))`, cursorID, user, restricted, qualified).Scan(&cursorAt)
			if errors.Is(e, pgx.ErrNoRows) {
				return ErrInvalid
			}
			if e != nil {
				return ErrUnavailable
			}
		}
		rows, e := tx.Query(ctx, `SELECT i.id::text,i.subcommand,i.target_snapshot_json,i.request_json,
			ARRAY(SELECT t.endpoint_id::text FROM command_targets t WHERE t.invocation_id=i.id AND (NOT $5::boolean OR public.access_endpoint($1,$6,false,NULL::uuid[],t.endpoint_id)))
			FROM command_invocations i WHERE i.actor_user_id=$1 AND (i.created_at,i.id)<($2::timestamptz,$3::uuid)
			AND (NOT $5::boolean OR EXISTS (SELECT FROM command_targets t WHERE t.invocation_id=i.id AND public.access_endpoint($1,$6,false,NULL::uuid[],t.endpoint_id)))
			ORDER BY i.created_at DESC,i.id DESC LIMIT $4`, user, cursorAt, cursorID, pageItems+1, restricted, qualified)
		if e != nil {
			return ErrUnavailable
		}
		defer rows.Close()
		for rows.Next() {
			item := CommandInvocation{Results: []CommandResultProjection{}}
			var raw, requestRaw []byte
			var remaining []string
			if e = rows.Scan(&item.ID, &item.Subcommand, &raw, &requestRaw, &remaining); e != nil {
				return ErrUnavailable
			}
			request, decodeErr := protocol.DecodeCommandRequestV1(requestRaw)
			if decodeErr != nil {
				return ErrUnavailable
			}
			snapshot, decodeErr := commandTargetSnapshot(raw, request)
			if decodeErr != nil {
				return ErrUnavailable
			}
			item.Target = request.Target
			// Erasure removes the target row, not the digest-bound snapshot.
			// Keep the original order and include retired and revoked targets.
			present := make(map[string]bool, len(remaining))
			for _, id := range remaining {
				present[id] = true
			}
			item.TargetEndpointIDs = make([]string, 0, len(remaining))
			for _, entry := range snapshot.Targets {
				if id := entry.TargetBinding.EndpointID; present[id] {
					item.TargetEndpointIDs = append(item.TargetEndpointIDs, id)
				}
			}
			values = append(values, item)
		}
		if rows.Err() != nil {
			return ErrUnavailable
		}
		if uint64(len(values)) > pageItems {
			values = values[:pageItems]
			nextCursor = values[len(values)-1].ID
		}
		// Finish reading invocations before reusing the transaction connection.
		if err := loadCommandResults(ctx, tx, values, user, qualified); err != nil {
			return err
		}
		return loadCommandFailures(ctx, tx, values, user, qualified)
	})
	return OwnerCommandListResponse(values, nextCursor), err
}

// loadCommandResults reads the results of a whole page in one query.
func loadCommandResults(ctx context.Context, tx pgx.Tx, values []CommandInvocation, user uuid.UUID, qualified []uuid.UUID) error {
	if len(values) == 0 {
		return nil
	}
	ids := make([]string, len(values))
	positions := make(map[string]int, len(values))
	for i := range values {
		ids[i] = values[i].ID
		positions[values[i].ID] = i
	}
	rows, err := tx.Query(ctx, `SELECT result.invocation_id::text,result.endpoint_id::text,result.exit_status,result.target_state,result.output_manifest_digest,result.output_truncated,result.completed_at,(SELECT chunk.payload FROM command_output_chunks chunk WHERE chunk.invocation_id=result.invocation_id AND chunk.endpoint_id=result.endpoint_id ORDER BY chunk.ordinal LIMIT 1) FROM command_results result WHERE result.invocation_id=ANY($1::uuid[]) AND public.access_endpoint($2,$3,false,NULL::uuid[],result.endpoint_id) ORDER BY result.invocation_id,result.endpoint_id`, ids, user, qualified)
	if err != nil {
		return ErrUnavailable
	}
	defer rows.Close()
	for rows.Next() {
		var invocationID string
		var result CommandResultProjection
		var payload []byte
		if rows.Scan(&invocationID, &result.EndpointID, &result.ExitStatus, &result.TargetState, &result.OutputManifestDigest, &result.Truncated, &result.CompletedAt, &payload) != nil {
			return ErrUnavailable
		}
		if len(payload) != 0 {
			summary, decodeErr := protocol.DecodeOperationOutputSummaryV1(payload)
			if decodeErr != nil {
				return ErrUnavailable
			}
			result.OutputSummary = &summary
			pretty, marshalErr := json.MarshalIndent(summary, "", "  ")
			if marshalErr != nil {
				return ErrUnavailable
			}
			result.Output = string(pretty)
		}
		item := &values[positions[invocationID]]
		item.Results = append(item.Results, result)
	}
	if rows.Err() != nil {
		return ErrUnavailable
	}
	return nil
}

// loadCommandFailures reads the failed targets of a page that have no result.
// A target that failed with no completed attempt was ended by the server. One
// whose report retention has since removed is left out.
func loadCommandFailures(ctx context.Context, tx pgx.Tx, values []CommandInvocation, user uuid.UUID, qualified []uuid.UUID) error {
	if len(values) == 0 {
		return nil
	}
	ids := make([]string, len(values))
	positions := make(map[string]int, len(values))
	for i := range values {
		ids[i] = values[i].ID
		positions[values[i].ID] = i
	}
	rows, err := tx.Query(ctx, `SELECT target.invocation_id::text,target.endpoint_id::text,target.closed_reason,failure.failure_json,EXISTS(SELECT 1 FROM command_delivery_attempts attempt WHERE attempt.invocation_id=target.invocation_id AND attempt.endpoint_id=target.endpoint_id AND attempt.state='completed') FROM command_targets target LEFT JOIN command_failure_receipts failure ON failure.invocation_id=target.invocation_id AND failure.endpoint_id=target.endpoint_id WHERE target.invocation_id=ANY($1::uuid[]) AND public.access_endpoint($2,$3,false,NULL::uuid[],target.endpoint_id) AND target.state='failed' AND NOT EXISTS(SELECT 1 FROM command_results result WHERE result.invocation_id=target.invocation_id AND result.endpoint_id=target.endpoint_id) ORDER BY target.invocation_id,target.endpoint_id`, ids, user, qualified)
	if err != nil {
		return ErrUnavailable
	}
	defer rows.Close()
	for rows.Next() {
		var invocationID, endpointID string
		var raw []byte
		var completed bool
		var closed *string
		if rows.Scan(&invocationID, &endpointID, &closed, &raw, &completed) != nil {
			return ErrUnavailable
		}
		reason := string(audit.OperationTerminalAttemptsExhausted)
		if closed != nil {
			reason = *closed
		} else if raw != nil {
			report, decodeErr := protocol.DecodeOperationFailureRequestV1(raw)
			if decodeErr != nil {
				return ErrUnavailable
			}
			reason = string(report.FailureReason)
		} else if completed {
			continue
		}
		item := &values[positions[invocationID]]
		item.Failures = append(item.Failures, CommandFailureProjection{EndpointID: endpointID, Reason: reason})
	}
	if rows.Err() != nil {
		return ErrUnavailable
	}
	return nil
}

type commandListResponse struct {
	Items []CommandInvocation `json:"items"`
	// NextCursor is the before value for the next older page, when there is one.
	NextCursor string `json:"nextCursor,omitempty"`
}

// OwnerCommandListResponse is the server-owned public response projection for
// the Owner command list. Keeping the outer object here lets contract fixtures
// use the exact production encoder rather than recreating it from console code.
func OwnerCommandListResponse(values []CommandInvocation, nextCursor string) any {
	if values == nil {
		values = []CommandInvocation{}
	}
	return commandListResponse{Items: values, NextCursor: nextCursor}
}

// commandTargetSnapshot reads back the record of a command's targets, held to
// the digest in its request.
func commandTargetSnapshot(raw []byte, request protocol.CommandRequestV1) (protocol.OperationTargetSnapshotV1, error) {
	digest, err := decodeDigest(request.TargetSnapshotDigest)
	if err != nil {
		return protocol.OperationTargetSnapshotV1{}, err
	}
	return StoredTargetSnapshot(raw, digest)
}

// sortEndpointIDs puts targets in the order that their record needs.
func sortEndpointIDs(ids []uuid.UUID) {
	slices.SortFunc(ids, func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) })
}

func (s *Store) CreateCommand(ctx context.Context, session auth.Session, subcommand ReadOnlySubcommand, target *protocol.HomebrewPackageReferenceV1, targets []string) (CommandInvocation, error) {
	return s.createCommand(ctx, nil, session, subcommand, target, targets, false)
}

// CreateGroupCommand is CreateCommand for a group's members: the Linux ones are
// left out, and the invocation names them.
func (s *Store) CreateGroupCommand(ctx context.Context, session auth.Session, subcommand ReadOnlySubcommand, target *protocol.HomebrewPackageReferenceV1, members []string) (CommandInvocation, error) {
	return s.createCommand(ctx, nil, session, subcommand, target, members, true)
}

// SavedCheckOperation requires one complete assignment for each target.
func SavedCheckOperation() auth.Operation {
	return auth.OperationFor("vetted-commands.run", authz.VettedCommandsRun, authz.CommandsRun, authz.CommandsRead)
}

// CreateSavedCommandInTx queues a check in the transaction that locked and
// authorised its stored targets and will write its receipt.
func (s *Store) CreateSavedCommandInTx(ctx context.Context, tx pgx.Tx, session auth.Session, subcommand ReadOnlySubcommand, target *protocol.HomebrewPackageReferenceV1, targets []string) (CommandInvocation, error) {
	if tx == nil {
		return CommandInvocation{}, ErrInvalid
	}
	return s.createCommand(ctx, tx, session, subcommand, target, targets, false)
}

func (s *Store) createCommand(ctx context.Context, savedTx pgx.Tx, session auth.Session, subcommand ReadOnlySubcommand, target *protocol.HomebrewPackageReferenceV1, targets []string, group bool) (CommandInvocation, error) {
	if s == nil || s.pool == nil || s.appender == nil || !subcommand.Valid() || len(targets) == 0 {
		return CommandInvocation{}, ErrInvalid
	}
	user, _, err := auth.OperationIdentity(session)
	if err != nil {
		return CommandInvocation{}, ErrForbidden
	}
	if commandNeedsTarget(subcommand) != (target != nil) {
		return CommandInvocation{}, ErrInvalid
	}
	result := CommandInvocation{ID: uuid.NewString(), Subcommand: subcommand, TargetEndpointIDs: append([]string(nil), targets...), Target: target, Results: []CommandResultProjection{}}
	write := func(tx pgx.Tx) error {
		now, e := store.DatabaseNow(ctx, tx)
		if e != nil || now.Unix() < 0 {
			return ErrUnavailable
		}
		if savedTx == nil {
			if e := secrettarget.LockGroupDelivery(ctx, tx); e != nil {
				return ErrUnavailable
			}
		}
		primary := authz.CommandsRun
		op := auth.OperationFor("commands.run", authz.CommandsRun, authz.CommandsRead)
		if savedTx != nil {
			primary = authz.VettedCommandsRun
			op = SavedCheckOperation()
		}
		actor, e := auth.ResolveActorForSession(ctx, tx, session, now, primary, auth.LockUpdate)
		if e != nil {
			return ErrForbidden
		}
		if e := requireCommandTargets(ctx, tx, actor, op, targets); e != nil {
			return e
		}
		members := targets
		if group {
			if result.SkippedTargets, e = targetplatform.SkippedAmong(ctx, tx, targets); e != nil {
				return ErrUnavailable
			}
			if members, e = dropLinuxMembers(ctx, tx, targets); e != nil {
				return e
			}
			result.TargetEndpointIDs = members
		}
		ids := make([]uuid.UUID, 0, len(members))
		seen := map[uuid.UUID]struct{}{}
		for _, id := range members {
			parsed, parseErr := canonicalUUID(id)
			if parseErr != nil {
				return ErrInvalid
			}
			if _, duplicate := seen[parsed]; duplicate {
				return ErrInvalid
			}
			seen[parsed] = struct{}{}
			ids = append(ids, parsed)
		}
		sortEndpointIDs(ids)
		if err := requireNoLinuxTarget(ctx, tx, ids); err != nil {
			return err
		}
		ids, result.LeftOut, e = s.keepServedMacs(ctx, tx, ids)
		if e != nil {
			return e
		}
		result.TargetEndpointIDs = endpointStrings(ids)
		coordinates, e := policyservice.LockSelectedCoordinatesMany(ctx, tx, ids)
		if e != nil || len(coordinates) != len(ids) {
			return ErrConflict
		}
		locked, e := lockCreationTargets(ctx, tx, ids)
		if e != nil {
			return e
		}
		if e = bindCreationPolicies(ctx, tx, locked, coordinates); e != nil {
			return e
		}
		entries := make([]protocol.OperationTargetSnapshotEntryV1, 0, len(locked))
		for _, bound := range locked {
			entries = append(entries, bound.snapshotEntry())
		}
		snapshot := protocol.OperationTargetSnapshotV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationTargetSnapshotV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, Targets: entries}
		snapshotDigest, e := protocol.HashOperationV1(snapshot)
		if e != nil {
			return ErrInvalid
		}
		request := protocol.CommandRequestV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.CommandRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: result.ID, Subcommand: string(subcommand), Mutating: false, Target: target, Flags: []string{}, TargetSnapshotDigest: protocol.EncodeOperationDigestV1(snapshotDigest), Creator: protocol.OperationRequestCreatorV1{Kind: "console-user", UserID: ptr(user.String())}, CreatedAt: uint64(now.Unix())} // #nosec G115 -- the non-negative database time check above bounds the conversion.
		requestRaw, e := json.Marshal(request)
		if e != nil {
			return ErrInvalid
		}
		if _, e = protocol.DecodeCommandRequestV1(requestRaw); e != nil {
			return ErrInvalid
		}
		requestDigest, e := protocol.HashOperationV1(request)
		if e != nil {
			return ErrInvalid
		}
		snapshotRaw, e := json.Marshal(snapshot)
		if e != nil {
			return ErrUnavailable
		}
		if _, e = tx.Exec(ctx, `INSERT INTO command_invocations(id,actor_user_id,subcommand,target_snapshot_json,request_digest,request_json,created_at,agent_use_id)VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, result.ID, user, string(subcommand), snapshotRaw, requestDigest[:], requestRaw, now, session.AgentUseID()); e != nil {
			return storeFault(e)
		}
		if _, e = tx.Exec(ctx, `INSERT INTO command_targets(invocation_id,endpoint_id,state) SELECT $1,unnest($2::uuid[]),'queued'`, result.ID, ids); e != nil {
			return storeFault(e)
		}
		entry, e := audit.NewOperationCreated(user.String(), result.ID, now)
		if e != nil || s.appender.Append(ctx, tx, entry) != nil {
			return ErrUnavailable
		}
		if session.AgentGrant != nil && auth.RequireAgentGrant(ctx, tx, session, primary, true, op.AnyOf[0].All...) != nil {
			return ErrForbidden
		}
		return nil
	}
	if savedTx != nil {
		err = write(savedTx)
	} else {
		err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, write)
	}
	if err != nil {
		return CommandInvocation{}, err
	}
	return result, nil
}

func endpointStrings(ids []uuid.UUID) []string {
	values := make([]string, len(ids))
	for i, id := range ids {
		values[i] = id.String()
	}
	return values
}

func requireCommandTargets(ctx context.Context, tx pgx.Tx, actor auth.Actor, op auth.Operation, targets []string) error {
	qualified, err := auth.QualifyForList(ctx, tx, actor, op)
	if err != nil {
		return ErrForbidden
	}
	restricted, err := auth.AccessRestricted(ctx, tx, actor, qualified)
	if err != nil {
		return ErrUnavailable
	}
	if !restricted {
		return nil
	}
	requested := make([]devicescope.Target, 0, len(targets))
	for _, target := range targets {
		id, err := canonicalUUID(target)
		if err != nil {
			return ErrInvalid
		}
		requested = append(requested, devicescope.Target{Kind: devicescope.TargetEndpoint, ID: id})
	}
	decision, err := auth.Decide(ctx, tx, actor, op, requested...)
	if err != nil {
		return ErrUnavailable
	}
	if decision.Result != auth.Permit {
		return ErrForbidden
	}
	return nil
}

// CreateScheduledReadOnlyCommandInTx materializes the same immutable,
// containment-coordinator command as CreateCommand from a schedule's already
// claimed transaction. The schedule creator is still a console user, but a
// browser session is neither available nor required at the due event.
func (s *Store) CreateScheduledReadOnlyCommandInTx(ctx context.Context, tx pgx.Tx, now time.Time, actorUserID string, subcommand ReadOnlySubcommand, target *protocol.HomebrewPackageReferenceV1, targets []string) (CommandInvocation, error) {
	persist, err := s.PrepareScheduledReadOnlyCommandInTx(ctx, tx, now, actorUserID, subcommand, target, targets)
	if err != nil {
		return CommandInvocation{}, err
	}
	return persist()
}

// PrepareScheduledReadOnlyCommandInTx checks authority, locks policy and target
// coordinates, and builds an invocation without writing it. Persist in tx only
// after every saved check for the schedule has settled.
func (s *Store) PrepareScheduledReadOnlyCommandInTx(ctx context.Context, tx pgx.Tx, now time.Time, actorUserID string, subcommand ReadOnlySubcommand, target *protocol.HomebrewPackageReferenceV1, targets []string) (func() (CommandInvocation, error), error) {
	if s == nil || s.pool == nil || s.appender == nil || ctx == nil || tx == nil || now.Unix() < 0 || !subcommand.Valid() || len(targets) == 0 || commandNeedsTarget(subcommand) != (target != nil) {
		return nil, ErrInvalid
	}
	user, err := canonicalUUID(actorUserID)
	if err != nil {
		return nil, ErrForbidden
	}
	if err := secrettarget.LockGroupDelivery(ctx, tx); err != nil {
		return nil, ErrUnavailable
	}
	principal, err := auth.ResolveActiveUserPrincipal(ctx, tx, user, auth.LockShare)
	if err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return nil, ErrForbidden
		}
		return nil, ErrUnavailable
	}
	if err := requireCommandTargets(ctx, tx, auth.Actor{Principal: principal}, SavedCheckOperation(), targets); err != nil {
		return nil, err
	}
	ids := make([]uuid.UUID, 0, len(targets))
	seen := map[uuid.UUID]struct{}{}
	for _, id := range targets {
		parsed, parseErr := canonicalUUID(id)
		if parseErr != nil {
			return nil, ErrInvalid
		}
		if _, duplicate := seen[parsed]; duplicate {
			return nil, ErrInvalid
		}
		seen[parsed] = struct{}{}
		ids = append(ids, parsed)
	}
	sortEndpointIDs(ids)
	if err := requireNoLinuxTarget(ctx, tx, ids); err != nil {
		return nil, err
	}
	ids, leftOut, err := s.keepServedMacs(ctx, tx, ids)
	if err != nil {
		return nil, err
	}
	// A device that follows no policy yet has no coordinates.
	coordinates, err := policyservice.LockSelectedCoordinatesMany(ctx, tx, ids)
	if err != nil {
		return nil, ErrUnavailable
	}
	// Keep the policy lock before endpoint/key locks, but never defer a
	// check for policy until the endpoint and key authority has been checked.
	locked, err := lockCreationTargets(ctx, tx, ids)
	if err != nil {
		return nil, err
	}
	issued, err := policyservice.IssuedPolicies(ctx, tx, coordinates)
	if err != nil {
		return nil, ErrUnavailable
	}
	if len(issued) != len(ids) {
		return nil, policyservice.ErrPolicyNotFound
	}
	entries := make([]protocol.OperationTargetSnapshotEntryV1, 0, len(locked))
	for _, bound := range locked {
		policy := issued[bound.endpointID]
		bound.policyRevision, bound.policyDigest = policy.Revision, policy.Envelope
		entries = append(entries, bound.snapshotEntry())
	}
	snapshot := protocol.OperationTargetSnapshotV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationTargetSnapshotV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, Targets: entries}
	snapshotDigest, err := protocol.HashOperationV1(snapshot)
	if err != nil {
		return nil, ErrInvalid
	}
	result := CommandInvocation{ID: uuid.NewString(), Subcommand: subcommand, TargetEndpointIDs: endpointStrings(ids), Target: target, Results: []CommandResultProjection{}, LeftOut: leftOut}
	request := protocol.CommandRequestV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.CommandRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: result.ID, Subcommand: string(subcommand), Mutating: false, Target: target, Flags: []string{}, TargetSnapshotDigest: protocol.EncodeOperationDigestV1(snapshotDigest), Creator: protocol.OperationRequestCreatorV1{Kind: "console-user", UserID: ptr(user.String())}, CreatedAt: uint64(now.Unix())} // #nosec G115 -- checked non-negative above.
	requestRaw, err := json.Marshal(request)
	if err != nil {
		return nil, ErrInvalid
	}
	if _, err = protocol.DecodeCommandRequestV1(requestRaw); err != nil {
		return nil, ErrInvalid
	}
	requestDigest, err := protocol.HashOperationV1(request)
	if err != nil {
		return nil, ErrInvalid
	}
	snapshotRaw, err := json.Marshal(snapshot)
	if err != nil {
		return nil, ErrUnavailable
	}
	return func() (CommandInvocation, error) {
		return s.persistScheduledReadOnlyCommand(ctx, tx, now, user, ids, result, snapshotRaw, requestRaw, requestDigest[:])
	}, nil
}

func (s *Store) persistScheduledReadOnlyCommand(ctx context.Context, tx pgx.Tx, now time.Time, user uuid.UUID, ids []uuid.UUID, result CommandInvocation, snapshotRaw, requestRaw, requestDigest []byte) (CommandInvocation, error) {
	if _, err := tx.Exec(ctx, `INSERT INTO command_invocations(id,actor_user_id,subcommand,target_snapshot_json,request_digest,request_json,created_at)VALUES($1,$2,$3,$4,$5,$6,$7)`, result.ID, user, string(result.Subcommand), snapshotRaw, requestDigest, requestRaw, now); err != nil {
		return CommandInvocation{}, ErrUnavailable
	}
	if _, err := tx.Exec(ctx, `INSERT INTO command_targets(invocation_id,endpoint_id,state) SELECT $1,unnest($2::uuid[]),'queued'`, result.ID, ids); err != nil {
		return CommandInvocation{}, ErrUnavailable
	}
	entry, err := audit.NewOperationCreated(user.String(), result.ID, now)
	if err != nil || s.appender.Append(ctx, tx, entry) != nil {
		return CommandInvocation{}, ErrUnavailable
	}
	return result, nil
}
func ptr(v string) *string { return &v }

// NextCommandOffer allocates one immutable protocol offer for an authenticated endpoint.
func (s *Store) NextCommandOffer(ctx context.Context, endpointID string) (protocol.CommandOfferV1, error) {
	endpoint, err := canonicalUUID(endpointID)
	if err != nil {
		return protocol.CommandOfferV1{}, ErrUnauthorized
	}
	var offer protocol.CommandOfferV1
	idle := false
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, e := store.DatabaseNow(ctx, tx)
		if e != nil || now.Unix() < 0 {
			return ErrUnavailable
		}
		var invocation uuid.UUID
		var requestRaw, snapshotRaw, requestDigest []byte
		ended := false
		for {
			var attemptRaw []byte
			var current *uuid.UUID
			var principal *auth.DeliveryPrincipal
			var trigger string
			e = tx.QueryRow(ctx, `SELECT target.invocation_id,invocation.request_json,invocation.target_snapshot_json,
 invocation.request_digest,target.current_delivery_attempt_id,coalesce(run.trigger,''),
 `+auth.DeliveryPrincipalSQL+`
 FROM command_targets target JOIN command_invocations invocation ON invocation.id=target.invocation_id
 CROSS JOIN LATERAL (SELECT invocation.actor_user_id AS user_id,invocation.agent_use_id,false AS secrets,
   target.endpoint_id,NULL::uuid AS enrolment_id) requester
 LEFT JOIN vetted_command_runs run ON run.command_invocation_id=invocation.id
 WHERE target.endpoint_id=$1 AND target.state IN ('queued','offered')
 ORDER BY invocation.created_at LIMIT 1 FOR UPDATE OF target`, endpoint).Scan(&invocation, &requestRaw, &snapshotRaw, &requestDigest, &current, &trigger, &principal)
			if errors.Is(e, pgx.ErrNoRows) {
				if ended {
					idle = true
					return nil
				}
				return store.ExpectedRollback(ErrNotFound)
			}
			if e != nil {
				return ErrUnavailable
			}
			if current != nil {
				if e = tx.QueryRow(ctx, `SELECT offer_json FROM command_delivery_attempts WHERE id=$1 AND invocation_id=$2 AND endpoint_id=$3 AND state='offered'`, *current, invocation, endpoint).Scan(&attemptRaw); e != nil {
					return ErrUnavailable
				}
				decoded, e := protocol.DecodeCommandOfferV1(attemptRaw)
				if e != nil {
					return ErrUnavailable
				}
				if decoded.LeaseExpiresAt > uint64(now.Unix()) { // #nosec G115 -- the non-negative database time check above bounds the conversion.
					offer = decoded
					return nil
				}
				var attempts uint64
				if e = tx.QueryRow(ctx, `SELECT count(*) FROM command_delivery_attempts WHERE invocation_id=$1 AND endpoint_id=$2`, invocation, endpoint).Scan(&attempts); e != nil {
					return ErrUnavailable
				}
				if attempts < protocol.OperationTransportMaximumDeliveryAttempts {
					if _, e = tx.Exec(ctx, `UPDATE command_targets SET state='queued',current_delivery_attempt_id=NULL WHERE invocation_id=$1 AND endpoint_id=$2 AND current_delivery_attempt_id=$3`, invocation, endpoint, *current); e != nil {
						return ErrUnavailable
					}
				} else {
					if e = s.endExhaustedCommand(ctx, tx, invocation, endpoint, now); e != nil {
						return e
					}
					ended = true
					continue
				}
			}
			rights := []authz.Capability{authz.CommandsRun, authz.CommandsRead}
			if trigger != "" {
				rights = append(rights, authz.VettedCommandsRun)
			}
			if principal.Has(rights...) {
				break
			}
			if _, e = tx.Exec(ctx, `UPDATE command_targets SET state='failed',closed_reason='requester-ended',current_delivery_attempt_id=NULL
 WHERE invocation_id=$1 AND endpoint_id=$2`, invocation, endpoint); e != nil {
				return storeFault(e)
			}
			entry, e := audit.NewOperationTargetTerminal(audit.Server(), invocation.String(), endpoint.String(), audit.OperationTargetAuthorityRevoked, audit.OperationTerminalAuthorityRevoked, now)
			if e != nil || s.appender.Append(ctx, tx, entry) != nil {
				return ErrUnavailable
			}
			ended = true
		}
		request, e := protocol.DecodeCommandRequestV1(requestRaw)
		if e != nil {
			return ErrUnavailable
		}
		snapshot, e := commandTargetSnapshot(snapshotRaw, request)
		if e != nil {
			return ErrUnavailable
		}
		var entry *protocol.OperationTargetSnapshotEntryV1
		for i := range snapshot.Targets {
			if snapshot.Targets[i].TargetBinding.EndpointID == endpoint.String() {
				entry = &snapshot.Targets[i]
				break
			}
		}
		if entry == nil {
			return ErrUnavailable
		}
		attempt := uuid.New()
		offer, e = protocol.BuildCommandOfferV1(protocol.CommandOfferDraftV1{OperationID: request.OperationID, DeliveryAttemptID: attempt.String(), RequestDigest: encodeDigest(requestDigest), TargetBinding: entry.TargetBinding, Subcommand: request.Subcommand, Mutating: false, Target: request.Target, Flags: request.Flags, PolicyIdentity: entry.PolicyIdentity, OfferedAt: uint64(now.Unix()), LeaseExpiresAt: uint64(now.Add(time.Duration(protocol.OperationTransportOfferLeaseSeconds) * time.Second).Unix())}) // #nosec G115 -- current database time is non-negative and the fixed lease cannot overflow int64.
		if e != nil {
			return ErrUnavailable
		}
		offerRaw, e := json.Marshal(offer)
		if e != nil {
			return ErrUnavailable
		}
		digest, e := decodeDigest(offer.OfferDigest)
		if e != nil {
			return ErrUnavailable
		}
		if _, e = tx.Exec(ctx, `INSERT INTO command_delivery_attempts(id,invocation_id,endpoint_id,offer_digest,offer_json,state,offered_at,lease_expires_at)VALUES($1,$2,$3,$4,$5,'offered',$6,$7)`, attempt, invocation, endpoint, digest, offerRaw, now, now.Add(time.Duration(protocol.OperationTransportOfferLeaseSeconds)*time.Second)); e != nil {
			return storeFault(e)
		}
		if cmd, e := tx.Exec(ctx, `UPDATE command_targets SET state='offered',current_delivery_attempt_id=$3 WHERE invocation_id=$1 AND endpoint_id=$2 AND state='queued'`, invocation, endpoint, attempt); e != nil {
			return storeFault(e)
		} else if cmd.RowsAffected() != 1 {
			return ErrConflict
		}
		return nil
	})
	if err == nil && idle {
		return protocol.CommandOfferV1{}, ErrNotFound
	}
	return offer, err
}

// endExhaustedCommand fails a command whose every delivery attempt lapsed
// without a report. It runs only when the Mac asks for work, and the Mac asks
// for none while it runs a command. The target keeps no attempt, so a late
// report is refused.
func (s *Store) endExhaustedCommand(ctx context.Context, tx pgx.Tx, invocation, endpoint uuid.UUID, now time.Time) error {
	if _, err := tx.Exec(ctx, `DELETE FROM command_output_chunks WHERE invocation_id=$1 AND endpoint_id=$2`, invocation, endpoint); err != nil {
		return storeFault(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE command_targets SET state='failed',current_delivery_attempt_id=NULL WHERE invocation_id=$1 AND endpoint_id=$2`, invocation, endpoint); err != nil {
		return storeFault(err)
	}
	entry, err := audit.NewOperationTargetTerminal(audit.Server(), invocation.String(), endpoint.String(), audit.OperationTargetFailed, audit.OperationTerminalAttemptsExhausted, now)
	if err != nil || s.appender.Append(ctx, tx, entry) != nil {
		return ErrUnavailable
	}
	return nil
}
func (s *Store) ReportCommandResult(ctx context.Context, endpointID string, input protocol.CommandResultV1) (protocol.CommandResultReceiptV1, error) {
	resultDigest, resultJSON, err := validatedProtocol(input)
	if s == nil || s.pool == nil || s.appender == nil || ctx == nil || err != nil || input.CompletedAt > math.MaxInt64 {
		return protocol.CommandResultReceiptV1{}, ErrInvalid
	}
	input, err = protocol.DecodeCommandResultV1(resultJSON)
	if err != nil {
		return protocol.CommandResultReceiptV1{}, ErrInvalid
	}
	op, attempt, endpoint, offerDigest, err := commandIngressCoordinates(endpointID, input.OperationID, input.DeliveryAttemptID, input.OfferDigest)
	if err != nil {
		return protocol.CommandResultReceiptV1{}, err
	}
	journalDigest, err := decodeDigest(input.JournalDigest)
	if err != nil {
		return protocol.CommandResultReceiptV1{}, ErrInvalid
	}
	var receipt protocol.CommandResultReceiptV1
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil || now.Unix() < 0 {
			return ErrUnavailable
		}
		if err := requireActiveDevice(ctx, tx, endpoint); err != nil {
			return err
		}
		storedOffer, state, current, err := lockCommandAttempt(ctx, tx, op, endpoint, attempt)
		if err != nil {
			return err
		}
		if current != attempt || !bytes.Equal(storedOffer, offerDigest) {
			return ErrUnauthorized
		}
		var storedResultDigest, storedReceipt []byte
		err = tx.QueryRow(ctx, `SELECT result_digest,receipt_json FROM command_results WHERE invocation_id=$1 AND endpoint_id=$2`, op, endpoint).Scan(&storedResultDigest, &storedReceipt)
		if err == nil {
			if !bytes.Equal(storedResultDigest, resultDigest) {
				return ErrConflict
			}
			receipt, err = protocol.DecodeCommandResultReceiptV1(storedReceipt)
			return err
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return ErrUnavailable
		}
		if state != "offered" {
			return ErrConflict
		}
		rows, err := tx.Query(ctx, `SELECT chunk_json FROM command_output_chunks WHERE invocation_id=$1 AND endpoint_id=$2 AND delivery_attempt_id=$3 ORDER BY ordinal`, op, endpoint, attempt)
		if err != nil {
			return ErrUnavailable
		}
		chunks := []protocol.OperationOutputChunkV1{}
		for rows.Next() {
			var raw []byte
			if err := rows.Scan(&raw); err != nil {
				rows.Close()
				return ErrUnavailable
			}
			chunk, err := protocol.DecodeOperationOutputChunkV1(raw)
			if err != nil {
				rows.Close()
				return ErrUnavailable
			}
			chunks = append(chunks, chunk)
		}
		rows.Close()
		if rows.Err() != nil {
			return ErrUnavailable
		}
		if !protocol.VerifyOperationOutputManifestV1(input.OutputManifest, chunks, input.OperationID, input.DeliveryAttemptID, input.OfferDigest) {
			return ErrConflict
		}
		if err := bindCommandJournalDigest(ctx, tx, attempt, journalDigest); err != nil {
			return err
		}
		manifestRaw, err := json.Marshal(input.OutputManifest)
		if err != nil {
			return ErrInvalid
		}
		manifestDigest, err := protocol.HashOperationV1(input.OutputManifest)
		if err != nil {
			return ErrInvalid
		}
		receipt = protocol.CommandResultReceiptV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.CommandResultReceiptV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: input.OperationID, DeliveryAttemptID: input.DeliveryAttemptID, OfferDigest: input.OfferDigest, OutputManifestDigest: protocol.EncodeOperationDigestV1(manifestDigest), TargetState: "succeeded", AcceptedAt: uint64(now.Unix())} // #nosec G115 -- the non-negative database time check above bounds the conversion.
		receiptJSON, err := json.Marshal(receipt)
		if err != nil {
			return ErrUnavailable
		}
		if _, err := protocol.DecodeCommandResultReceiptV1(receiptJSON); err != nil {
			return ErrUnavailable
		}
		completedAt := time.Unix(int64(input.CompletedAt), 0).UTC() // #nosec G115 -- the MaxInt64 check before decoding bounds this conversion.
		if _, err = tx.Exec(ctx, `INSERT INTO command_results(invocation_id,endpoint_id,delivery_attempt_id,offer_digest,journal_digest,exit_status,target_state,output_manifest_json,output_manifest_digest,output_truncated,result_digest,result_json,receipt_json,completed_at) VALUES($1,$2,$3,$4,$5,$6,'succeeded',$7,$8,$9,$10,$11,$12,$13)`, op, endpoint, attempt, offerDigest, journalDigest, input.ExitStatus, manifestRaw, receipt.OutputManifestDigest, input.OutputManifest.Truncated, resultDigest, resultJSON, receiptJSON, completedAt); err != nil {
			return storeFault(err)
		}
		if tag, err := tx.Exec(ctx, `UPDATE command_delivery_attempts SET state='completed' WHERE id=$1 AND state='offered'`, attempt); err != nil {
			return storeFault(err)
		} else if tag.RowsAffected() != 1 {
			return ErrConflict
		}
		if tag, err := tx.Exec(ctx, `UPDATE command_targets SET state='succeeded' WHERE invocation_id=$1 AND endpoint_id=$2 AND current_delivery_attempt_id=$3`, op, endpoint, attempt); err != nil {
			return storeFault(err)
		} else if tag.RowsAffected() != 1 {
			return ErrConflict
		}
		entry, err := audit.NewOperationTargetTerminal(audit.Server(), op.String(), endpoint.String(), audit.OperationTargetSucceeded, audit.OperationTerminalSucceeded, now)
		if err != nil || s.appender.Append(ctx, tx, entry) != nil {
			return ErrUnavailable
		}
		return nil
	})
	return receipt, err
}

var _ = errors.Is
