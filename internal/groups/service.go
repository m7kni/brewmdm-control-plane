package groups

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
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
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appsbooks"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/cataloguewake"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/groupsdb"
)

// TargetLimitError carries only injected, bounded cardinalities. HTTP adapters
// may present those coordinates without retaining arbitrary endpoint input.
type TargetLimitError struct {
	Count, Maximum uint64
}

func (error TargetLimitError) Error() string        { return "device group target limit exceeded" }
func (error TargetLimitError) Is(target error) bool { return target == ErrConflict }

// ErrStaleRevision refuses a revision built on a membership that is no longer
// current. It is a conflict, so callers that only know ErrConflict still refuse.
var ErrStaleRevision = fmt.Errorf("%w: stale group revision", ErrConflict)

func lockGroupWriter(ctx context.Context, tx pgx.Tx) error {
	if err := secrettarget.LockGroupWriter(ctx, tx); err != nil {
		return ErrUnavailable
	}
	return nil
}

func (service *Service) Create(ctx context.Context, input CreateInput) (MutationResult, error) {
	if !service.valid() || ctx == nil {
		return MutationResult{}, ErrInvalid
	}
	userID, sessionID, name, description, endpoints, err := service.validateMutation(ctx, input.UserID, input.SessionID, input.Name, input.Description, input.EndpointIDs, input.IdempotencyDigest, input.RequestFingerprint)
	if err != nil {
		return MutationResult{}, err
	}
	var result MutationResult
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		if err := lockGroupWriter(ctx, tx); err != nil {
			return err
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := requireMutation(ctx, tx, userID, sessionID, now, authz.DeviceGroupsManage); err != nil {
			return err
		}
		if err := lockReceipt(ctx, tx, input.IdempotencyDigest); err != nil {
			return err
		}
		replayed, found, err := loadReceipt(ctx, tx, input.IdempotencyDigest, input.RequestFingerprint, "create", uuid.Nil)
		if err != nil {
			return err
		}
		if found {
			if err := lockBrowserGroup(ctx, tx, replayed.groupID); err != nil {
				return err
			}
			result, err = loadMutationResult(ctx, tx, replayed.groupID, replayed.revision)
			if err != nil {
				return err
			}
			result.Replayed = true
			return nil
		}
		var collision uuid.UUID
		nameErr := tx.QueryRow(ctx, `SELECT id FROM device_groups WHERE lower(name)=lower($1) FOR UPDATE`, name).Scan(&collision)
		if nameErr == nil {
			if err := codeownership.RequireBrowserMutableTx(ctx, tx, "group", collision); err != nil {
				return err
			}
		} else if !errors.Is(nameErr, pgx.ErrNoRows) {
			return ErrUnavailable
		}
		if err := lockActiveEndpoints(ctx, tx, endpoints); err != nil {
			return err
		}
		enrolments, err := service.validateEnrolmentIDs(endpoints, input.EnrolmentIDs)
		if err != nil {
			return err
		}
		if err := requireNewAgentlessMembers(ctx, tx, enrolments, nil); err != nil {
			return err
		}
		groupID := uuid.New()
		if _, err := tx.Exec(ctx, `INSERT INTO device_groups (id,name,description,current_revision,created_by_user_id,created_at,updated_at)
			VALUES ($1,$2,$3,0,$4,$5,$5)`, groupID, name, description, userID, now); err != nil {
			if uniqueViolation(err) {
				return ErrConflict
			}
			return ErrUnavailable
		}
		digest := membershipDigest(endpoints, enrolments...)
		if err := insertRevision(ctx, tx, groupID, 1, name, description, digest, endpoints, userID, now, enrolments, true); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE device_groups SET current_revision=1,updated_at=$2 WHERE id=$1`, groupID, now); err != nil {
			return ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_group_mutation_receipts (idempotency_digest,request_fingerprint,action,group_id,revision,created_at)
			VALUES ($1,$2,'create',$3,1,$4)`, input.IdempotencyDigest, input.RequestFingerprint, groupID, now); err != nil {
			return ErrUnavailable
		}
		if err := appendGroupCreated(ctx, tx, groupID, userID, now); err != nil {
			return err
		}
		if err := auth.RecordAgentResource(ctx, tx, groupID.String()); err != nil {
			return ErrUnavailable
		}
		result, err = loadMutationResult(ctx, tx, groupID, 1)
		return err
	})
	if err != nil {
		return MutationResult{}, err
	}
	return result, nil
}

// Revise appends a revision whatever the current revision is.
func (service *Service) Revise(ctx context.Context, input ReviseInput) (MutationResult, error) {
	return service.ReviseAt(ctx, input, 0)
}

// ReviseAt appends a revision only when expectedRevision is still current; 0
// means unconditional only when the MDM roster is omitted. A replayed receipt
// returns its original result before the comparison, so a retry survives later revisions.
func (service *Service) ReviseAt(ctx context.Context, input ReviseInput, expectedRevision uint64) (MutationResult, error) {
	if !service.valid() || ctx == nil || (input.EnrolmentIDs != nil && expectedRevision == 0) {
		return MutationResult{}, ErrInvalid
	}
	groupID, err := canonicalUUID(input.GroupID)
	if err != nil {
		return MutationResult{}, ErrNotFound
	}
	userID, sessionID, name, description, endpoints, err := service.validateMutation(ctx, input.UserID, input.SessionID, input.Name, input.Description, input.EndpointIDs, input.IdempotencyDigest, input.RequestFingerprint)
	if err != nil {
		return MutationResult{}, err
	}
	var requestedEnrolments []uuid.UUID
	if input.EnrolmentIDs != nil {
		requestedEnrolments, err = service.validateEnrolmentIDs(endpoints, input.EnrolmentIDs)
		if err != nil {
			return MutationResult{}, err
		}
	}
	var result MutationResult
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		var removalScope *mdm.TargetMutationScope
		if input.EnrolmentIDs != nil {
			// The lifecycle prefix must precede the group row lock, even
			// though the exact departure is checked only under the latter.
			removalScope, err = appsbooks.LockStaticGroupExitTargets(ctx, tx, groupID, requestedEnrolments)
			if err != nil {
				return ErrUnavailable
			}
		}
		if err := lockGroupWriter(ctx, tx); err != nil {
			return err
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := requireMutation(ctx, tx, userID, sessionID, now, authz.DeviceGroupsManage); err != nil {
			return err
		}
		if err := lockReceipt(ctx, tx, input.IdempotencyDigest); err != nil {
			return err
		}
		if err := requireGroupEdit(ctx, tx, groupID, userID); err != nil {
			return err
		}
		if err := requireCheckPolicyAuthority(ctx, tx, groupID, userID, sessionID); err != nil {
			return err
		}
		replayed, found, err := loadReceipt(ctx, tx, input.IdempotencyDigest, input.RequestFingerprint, "revise", groupID)
		if err != nil {
			return err
		}
		if found {
			if err := lockBrowserGroup(ctx, tx, replayed.groupID); err != nil {
				return err
			}
			result, err = loadMutationResult(ctx, tx, replayed.groupID, replayed.revision)
			if err != nil {
				return err
			}
			result.Replayed = true
			return nil
		}
		var current int64
		if err := tx.QueryRow(ctx, `SELECT current_revision FROM device_groups WHERE id=$1 FOR UPDATE`, groupID).Scan(&current); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil || current <= 0 || current == math.MaxInt64 {
			return ErrUnavailable
		}
		if expectedRevision != 0 && expectedRevision != uint64(current) { // #nosec G115 -- current is checked positive above.
			return ErrStaleRevision
		}
		eligible, err := secrettarget.GroupEligible(ctx, tx, groupID)
		if err != nil {
			return ErrUnavailable
		}
		if err := lockActiveEndpoints(ctx, tx, endpoints); err != nil {
			return err
		}
		next := current + 1
		carried, err := carriedEnrolments(ctx, tx, groupID, current)
		if err != nil {
			return err
		}
		// Read the kind after taking the group lock, so a rule created while
		// we waited on that lock is visible before a static edit is admitted.
		var dynamic bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM device_group_rules WHERE group_id=$1)`, groupID).Scan(&dynamic); err != nil {
			return ErrUnavailable
		}
		enrolments := carried
		if input.EnrolmentIDs != nil {
			if dynamic {
				return ErrConflict
			}
			enrolments = requestedEnrolments
			if err := requireNewAgentlessMembers(ctx, tx, enrolments, carried); err != nil {
				return err
			}
		} else if !dynamic {
			if err := service.validateMembershipSize(len(endpoints), len(carried)); err != nil {
				return err
			}
		}
		digest := membershipDigest(endpoints, enrolments...)
		changes, err := definitionChanges(ctx, tx, groupID, current, name, description, digest)
		if err != nil {
			return err
		}
		if err := insertRevision(ctx, tx, groupID, next, name, description, digest, endpoints, userID, now, enrolments, eligible); err != nil {
			return err
		}
		if command, err := tx.Exec(ctx, `UPDATE device_groups SET name=$2,description=$3,current_revision=$4,updated_at=$5 WHERE id=$1`, groupID, name, description, next, now); err != nil || command.RowsAffected() != 1 {
			if uniqueViolation(err) {
				return ErrConflict
			}
			return ErrUnavailable
		}
		if input.EnrolmentIDs != nil {
			actor := auth.ReadActor(ctx, input.UserID, input.SessionID)
			switch err := appsbooks.QueueStaticGroupExitRemovals(ctx, tx, removalScope, actor, groupID, current, enrolments); {
			case errors.Is(err, mdm.ErrTargetMutationSetChanged):
				return ErrConflict
			case errors.Is(err, auth.ErrSessionUnavailable), errors.Is(err, appsbooks.ErrAssignmentForbidden):
				return ErrForbidden
			case err != nil:
				return ErrUnavailable
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_group_mutation_receipts (idempotency_digest,request_fingerprint,action,group_id,revision,created_at)
			VALUES ($1,$2,'revise',$3,$4,$5)`, input.IdempotencyDigest, input.RequestFingerprint, groupID, next, now); err != nil {
			return ErrUnavailable
		}
		if err := appendGroupUpdated(ctx, tx, groupID, userID, now, changes...); err != nil {
			return err
		}
		if err := auth.RecordAgentResource(ctx, tx, groupID.String()); err != nil {
			return ErrUnavailable
		}
		// The device locks above can wait; confirm again before commit.
		if err := requireCheckPolicyAuthority(ctx, tx, groupID, userID, sessionID); err != nil {
			return err
		}
		result, err = loadMutationResult(ctx, tx, groupID, next)
		return err
	})
	if err != nil {
		return MutationResult{}, err
	}
	return result, nil
}

func (service *Service) List(ctx context.Context, input ListInput) (Page, error) {
	if !service.valid() || ctx == nil || !validBoundedText(input.Search, service.limits.CursorUTF8Bytes) || !validBoundedText(input.Cursor, service.limits.CursorUTF8Bytes) {
		return Page{}, ErrInvalid
	}
	actor := auth.ReadActor(ctx, input.UserID, input.SessionID)
	cursor, err := decodeCursor(input.Cursor, input.Search)
	if err != nil {
		return Page{}, ErrInvalid
	}
	result := Page{Items: []Group{}}
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := requireRead(ctx, tx, actor, now); err != nil {
			return err
		}
		accessActor, err := auth.ResolveActorForSession(ctx, tx, actor, now, authz.DeviceGroupsRead, auth.LockNone)
		if err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return ErrUnavailable
		}
		qualified, err := auth.QualifyForList(ctx, tx, accessActor, auth.OperationFor("groups.list", authz.DeviceGroupsRead))
		if err != nil {
			return ErrForbidden
		}
		statement := `WITH access_scope AS MATERIALIZED (
				SELECT fleet, group_id FROM public.access_rows($3::uuid, $4::uuid[], false, NULL::uuid[])
			)
			SELECT ` + groupSummaryColumns + `
			FROM device_groups g
			WHERE position(lower($1) in lower(g.name)) > 0
			  AND (EXISTS (SELECT 1 FROM access_scope WHERE fleet) OR EXISTS (SELECT 1 FROM access_scope sc WHERE sc.group_id = g.id))
			ORDER BY lower(g.name),g.id
			LIMIT $2`
		arguments := []any{input.Search, service.limits.PageItems + 1, accessActor.Principal.UserID, qualified}
		if cursor.Name != "" {
			statement = `WITH access_scope AS MATERIALIZED (
					SELECT fleet, group_id FROM public.access_rows($5::uuid, $6::uuid[], false, NULL::uuid[])
				)
				SELECT ` + groupSummaryColumns + `
				FROM device_groups g
				WHERE position(lower($1) in lower(g.name)) > 0
				  AND (EXISTS (SELECT 1 FROM access_scope WHERE fleet) OR EXISTS (SELECT 1 FROM access_scope sc WHERE sc.group_id = g.id))
				  AND (lower(g.name),g.id) > ($2,$3::uuid)
				ORDER BY lower(g.name),g.id
				LIMIT $4`
			arguments = []any{input.Search, cursor.Name, cursor.ID, service.limits.PageItems + 1, accessActor.Principal.UserID, qualified}
		}
		rows, err := tx.Query(ctx, statement, arguments...)
		if err != nil {
			return ErrUnavailable
		}
		defer rows.Close()
		for rows.Next() {
			group, err := scanGroup(rows)
			if err != nil {
				return ErrUnavailable
			}
			result.Items = append(result.Items, group)
		}
		if err := rows.Err(); err != nil {
			return ErrUnavailable
		}
		rows.Close()
		if uint64(len(result.Items)) > service.limits.PageItems {
			last := result.Items[service.limits.PageItems-1]
			next, err := encodeCursor(groupCursor{Search: input.Search, Name: strings.ToLower(last.Name), ID: last.ID})
			if err != nil {
				return ErrUnavailable
			}
			result.Items = result.Items[:service.limits.PageItems]
			result.NextCursor = &next
		}
		if err := attachDeviceReportedMembership(ctx, tx, result.Items); err != nil {
			return err
		}
		return attachGroupOwnership(ctx, tx, result.Items)
	})
	if err != nil {
		return Page{}, err
	}
	return result, nil
}

func (service *Service) Read(ctx context.Context, userIDString, sessionIDString, groupIDString string) (MutationResult, error) {
	if !service.valid() || ctx == nil {
		return MutationResult{}, ErrInvalid
	}
	actor := auth.ReadActor(ctx, userIDString, sessionIDString)
	groupID, err := canonicalUUID(groupIDString)
	if err != nil {
		return MutationResult{}, ErrNotFound
	}
	var result MutationResult
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := requireRead(ctx, tx, actor, now); err != nil {
			return err
		}
		accessActor, err := auth.ResolveActorForSession(ctx, tx, actor, now, authz.DeviceGroupsRead, auth.LockNone)
		if err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return ErrUnavailable
		}
		decision, err := auth.Decide(ctx, tx, accessActor, auth.OperationFor("groups.read", authz.DeviceGroupsRead),
			devicescope.Target{Kind: devicescope.TargetGroup, ID: groupID})
		if err != nil {
			return ErrUnavailable
		}
		if decision.Result == auth.Invisible {
			return ErrNotFound
		}
		if decision.Result != auth.Permit {
			return ErrForbidden
		}
		var current int64
		if err := tx.QueryRow(ctx, `SELECT current_revision FROM device_groups WHERE id=$1`, groupID).Scan(&current); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil || current <= 0 {
			return ErrUnavailable
		}
		result, err = loadMutationResult(ctx, tx, groupID, current)
		if err != nil {
			return err
		}
		if len(result.Revision.EndpointIDs) > 0 || len(result.Revision.AgentlessEnrolmentIDs) > 0 {
			if err := service.addMemberDisplay(ctx, tx, actor, now, groupID, current, &result); err != nil {
				return err
			}
		}
		return addDirectoryEvidence(ctx, tx, actor, now, groupID, &result, service.limits.ResponseBytes)
	})
	if err != nil {
		return MutationResult{}, err
	}
	return result, nil
}

// addMemberDisplay visits members in the exact revision and only for an
// actor with FleetRead. The required response wins every byte over display
// data, including when there is no room for even one display row.
func (service *Service) addMemberDisplay(ctx context.Context, tx pgx.Tx, actor auth.Session, now time.Time, groupID uuid.UUID, revision int64, result *MutationResult) error {
	if err := auth.RequireActorSecondaryRead(ctx, tx, actor, now, authz.DeviceGroupsRead, authz.FleetRead, false); err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return nil
		}
		return ErrUnavailable
	}
	display, err := inventory.ReadEnrolmentDisplay(ctx, tx, result.Revision.AgentlessEnrolmentIDs)
	if err != nil {
		return ErrUnavailable
	}
	result.MDMDisplay = display
	if len(result.Revision.EndpointIDs) == 0 {
		return nil
	}
	core, err := json.Marshal(CurrentDetail{Result: *result})
	if err != nil {
		return ErrUnavailable
	}
	// In addition to the member objects, allow for the array field and the
	// trailing newline. Use JSON lengths so escaping costs the correct bytes.
	overhead := uint64(len(core)) + lenEndpointMembersField + 1
	var remaining uint64
	if overhead < service.limits.ResponseBytes {
		remaining = service.limits.ResponseBytes - overhead
	}
	rows, err := tx.Query(ctx, `SELECT endpoint.id,endpoint.name,endpoint.platform,
		CASE WHEN endpoint.status='active' THEN CASE
			WHEN endpoint.first_authoritative_activity_at IS NULL THEN 'never-seen'
			WHEN endpoint.last_seen_at < transaction_timestamp() - p.stale_after THEN 'stale'
			ELSE 'current' END
		END, identity_names.device_name, identity_names.logical_name, names.model_name
		FROM device_group_memberships m JOIN managed_endpoints endpoint ON endpoint.id=m.endpoint_id
		`+inventory.AgentNames+`
		CROSS JOIN endpoint_liveness_runtime_policy p
		WHERE m.group_id=$1 AND m.revision=$2 AND p.singleton AND endpoint.platform IS NOT NULL
		ORDER BY endpoint.id`, groupID, revision)
	if err != nil {
		return ErrUnavailable
	}
	defer rows.Close()
	for rows.Next() {
		var member EndpointMember
		if err := rows.Scan(&member.EndpointID, &member.Name, &member.Platform, &member.Liveness, &member.DeviceName, &member.LogicalName, &member.ModelName); err != nil {
			return ErrUnavailable
		}
		encoded, err := json.Marshal(member)
		if err != nil {
			return ErrUnavailable
		}
		size := uint64(len(encoded))
		if len(result.EndpointMembers) != 0 {
			size++ // array separator
		}
		if size > remaining {
			result.EndpointMembersIncomplete = true
			break
		}
		remaining -= size
		result.EndpointMembers = append(result.EndpointMembers, member)
	}
	rows.Close()
	if rows.Err() != nil {
		return ErrUnavailable
	}
	return nil
}

const lenEndpointMembersField = uint64(len(`,"endpointMembers":[]`))

func (service *Service) ReadRevision(ctx context.Context, userIDString, sessionIDString, groupIDString string, revision uint64) (Revision, error) {
	if !service.valid() || ctx == nil || revision == 0 || revision > math.MaxInt64 {
		return Revision{}, ErrInvalid
	}
	actor := auth.ReadActor(ctx, userIDString, sessionIDString)
	groupID, err := canonicalUUID(groupIDString)
	if err != nil {
		return Revision{}, ErrNotFound
	}
	var result Revision
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		var accessActor auth.Actor
		var op auth.Operation
		if actor.AgentGrant != nil && actor.AgentGrant.Capability == authz.CommandsRun {
			if err := auth.RequireAgentGrant(ctx, tx, actor, authz.CommandsRun, false, authz.DeviceGroupsRead); err != nil {
				if errors.Is(err, auth.ErrSessionUnavailable) {
					return ErrForbidden
				}
				return ErrUnavailable
			}
			accessActor, err = auth.ResolveActorForSession(ctx, tx, actor, now, authz.CommandsRun, auth.LockNone)
			op = auth.OperationFor("groups.read-revision", authz.CommandsRun, authz.DeviceGroupsRead)
		} else {
			if err := requireRead(ctx, tx, actor, now); err != nil {
				return err
			}
			accessActor, err = auth.ResolveActorForSession(ctx, tx, actor, now, authz.DeviceGroupsRead, auth.LockNone)
			op = auth.OperationFor("groups.read-revision", authz.DeviceGroupsRead)
		}
		if err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return ErrUnavailable
		}
		decision, err := auth.Decide(ctx, tx, accessActor, op,
			devicescope.Target{Kind: devicescope.TargetGroupRevision, ID: groupID, Revision: revision})
		if err != nil {
			return ErrUnavailable
		}
		if decision.Result == auth.Invisible {
			return ErrNotFound
		}
		if decision.Result != auth.Permit {
			return ErrForbidden
		}
		result, err = loadRevision(ctx, tx, groupID, int64(revision)) // #nosec G115 -- revision is rejected above MaxInt64.
		return err
	})
	if err != nil {
		return Revision{}, err
	}
	return result, nil
}

// ResolveRevisionTx is deliberately transaction-scoped and takes an exact
// immutable revision. Root-owned command materialization must call it after
// its own current operations.create authority decision; it cannot widen to a
// group's moving current revision.
func (service *Service) ResolveRevisionTx(ctx context.Context, tx pgx.Tx, groupIDString string, revision uint64) (FrozenRevision, error) {
	if service == nil || tx == nil || ctx == nil || revision == 0 || revision > math.MaxInt64 {
		return FrozenRevision{}, ErrInvalid
	}
	groupID, err := canonicalUUID(groupIDString)
	if err != nil {
		return FrozenRevision{}, ErrNotFound
	}
	loaded, err := loadRevision(ctx, tx, groupID, int64(revision))
	if err != nil {
		return FrozenRevision{}, err
	}
	return FrozenRevision{GroupID: loaded.GroupID, Revision: loaded.Revision, Name: loaded.Name, Description: loaded.Description, MembershipDigest: loaded.MembershipDigest, EndpointIDs: append([]string(nil), loaded.EndpointIDs...)}, nil
}

func (service *Service) valid() bool {
	if service == nil || service.pool == nil {
		return false
	}
	for _, value := range []uint64{service.limits.PageItems, service.limits.CursorUTF8Bytes, service.limits.ResponseBytes, service.limits.NameUTF8Bytes, service.limits.DescriptionUTF8Bytes, service.limits.MaximumTargets} {
		if value == 0 || value >= uint64(math.MaxInt64) {
			return false
		}
	}
	return true
}

func (service *Service) validateMutation(ctx context.Context, userString, sessionString, name string, description *string, endpointStrings []string, idempotency, fingerprint []byte) (uuid.UUID, uuid.UUID, string, any, []uuid.UUID, error) {
	userID, sessionID, err := mutationSession(ctx, userString, sessionString)
	if err != nil {
		return uuid.Nil, uuid.Nil, "", nil, nil, ErrForbidden
	}
	if len(idempotency) != sha256.Size || len(fingerprint) != sha256.Size {
		return uuid.Nil, uuid.Nil, "", nil, nil, ErrInvalid
	}
	nullableDescription, endpoints, err := service.validateDefinition(name, description, endpointStrings)
	if err != nil {
		return uuid.Nil, uuid.Nil, "", nil, nil, err
	}
	return userID, sessionID, name, nullableDescription, endpoints, nil
}

// validateDefinition is the one name/description/membership validator shared
// by browser mutations and the transaction-scoped declarative apply seam.
func (service *Service) validateDefinition(name string, description *string, endpointStrings []string) (any, []uuid.UUID, error) {
	if !validBoundedText(name, service.limits.NameUTF8Bytes) || len(name) == 0 || (description != nil && !validBoundedText(*description, service.limits.DescriptionUTF8Bytes)) {
		return nil, nil, ErrInvalid
	}
	endpoints, err := canonicalEndpointIDs(endpointStrings)
	if err != nil {
		return nil, nil, ErrInvalid
	}
	if uint64(len(endpoints)) > service.limits.MaximumTargets {
		return nil, nil, TargetLimitError{Count: uint64(len(endpoints)), Maximum: service.limits.MaximumTargets}
	}
	var nullableDescription any
	if description != nil {
		nullableDescription = *description
	}
	return nullableDescription, endpoints, nil
}

func (service *Service) validateEnrolmentIDs(endpoints []uuid.UUID, values []string) ([]uuid.UUID, error) {
	ids, err := canonicalEndpointIDs(values)
	if err != nil {
		return nil, ErrInvalid
	}
	return ids, service.validateMembershipSize(len(endpoints), len(ids))
}

func (service *Service) validateMembershipSize(endpoints, enrolments int) error {
	if count := uint64(endpoints) + uint64(enrolments); count > service.limits.MaximumTargets { // #nosec G115 -- counts come from slice lengths.
		return TargetLimitError{Count: count, Maximum: service.limits.MaximumTargets}
	}
	return nil
}

// requireMutation checks the browser session, or, for the nil session ID that
// mutationSession returns only for an admitted grant of the same user, the live
// grant and its issuing Owner, both locked through commit.
func requireMutation(ctx context.Context, tx pgx.Tx, userID, sessionID uuid.UUID, now time.Time, capability authz.Capability) error {
	if sessionID == uuid.Nil {
		actor, ok := auth.AdmittedAgent(ctx)
		if !ok || actor.UserID != userID.String() {
			return ErrForbidden
		}
		if err := auth.RequireAgentGrant(ctx, tx, actor, capability, true); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return ErrUnavailable
		}
		return nil
	}
	if err := auth.RequireSessionCapability(ctx, tx, userID, sessionID, now, capability); err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		}
		return ErrUnavailable
	}
	return nil
}

func requireRead(ctx context.Context, tx pgx.Tx, actor auth.Session, now time.Time) error {
	if err := auth.RequireActorCapabilityRead(ctx, tx, actor, now, authz.DeviceGroupsRead); err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		}
		return ErrUnavailable
	}
	return nil
}

func lockReceipt(ctx context.Context, tx pgx.Tx, digest []byte) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended(encode($1::bytea,'hex'),0))`, digest); err != nil {
		return ErrUnavailable
	}
	return nil
}

type receipt struct {
	groupID  uuid.UUID
	revision int64
}

func loadReceipt(ctx context.Context, tx pgx.Tx, idempotency, fingerprint []byte, action string, expectedGroup uuid.UUID) (receipt, bool, error) {
	var stored receipt
	row, err := groupsdb.New(tx).LoadDeviceGroupMutationReceipt(ctx, idempotency)
	if errors.Is(err, pgx.ErrNoRows) {
		return receipt{}, false, nil
	}
	if err == nil && row.GroupID.Valid {
		stored.groupID = uuid.UUID(row.GroupID.Bytes)
		stored.revision = row.Revision
	}
	if err != nil || !row.GroupID.Valid || !bytes.Equal(row.RequestFingerprint, fingerprint) || row.Action != action || (expectedGroup != uuid.Nil && stored.groupID != expectedGroup) {
		if err != nil {
			return receipt{}, false, ErrUnavailable
		}
		return receipt{}, false, ErrConflict
	}
	return stored, true, nil
}

func lockActiveEndpoints(ctx context.Context, tx pgx.Tx, ids []uuid.UUID) error {
	if len(ids) == 0 {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT id,status FROM managed_endpoints WHERE id=ANY($1::uuid[]) ORDER BY id FOR UPDATE`, ids)
	if err != nil {
		return ErrUnavailable
	}
	defer rows.Close()
	matched := 0
	for rows.Next() {
		var id uuid.UUID
		var status string
		if err := rows.Scan(&id, &status); err != nil || status != "active" {
			return ErrConflict
		}
		matched++
	}
	if rows.Err() != nil {
		return ErrUnavailable
	}
	if matched != len(ids) {
		return ErrConflict
	}
	return nil
}

func insertRevision(ctx context.Context, tx pgx.Tx, groupID uuid.UUID, revision int64, name string, description any, digest []byte, endpoints []uuid.UUID, userID uuid.UUID, now time.Time, enrolments []uuid.UUID, eligible bool) error {
	if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions (group_id,revision,name_snapshot,description_snapshot,membership_digest,created_by_user_id,created_at,protected_target_eligible,previous_revision)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,NULLIF($2::bigint-1,0))`, groupID, revision, name, description, digest, userID, now, eligible); err != nil {
		return ErrUnavailable
	}
	if err := WriteMembership(ctx, tx, groupID, revision, endpoints, enrolments); err != nil {
		return ErrUnavailable
	}
	return PublishMembershipChanges(ctx, tx, groupID, revision)
}

// WriteMembership replaces a group roster. Compare with open spans before
// inserting so unchanged members never reach the unique index as new rows.
func WriteMembership(ctx context.Context, tx pgx.Tx, groupID uuid.UUID, revision int64, endpoints, enrolments []uuid.UUID) error {
	if _, err := tx.Exec(ctx, `SELECT end_device_group_memberships($1,$2,$3,$4)`, groupID, revision, endpoints, enrolments); err != nil {
		return err
	}
	if len(endpoints) > 0 {
		if _, err := tx.Exec(ctx, `INSERT INTO device_group_membership_spans (group_id,added_revision,endpoint_id)
			SELECT $1,$2,added.id FROM (
				SELECT unnest($3::uuid[])
				EXCEPT SELECT endpoint_id FROM device_group_membership_spans WHERE group_id=$1 AND removed_revision=9223372036854775807
			) AS added(id)`, groupID, revision, endpoints); err != nil {
			return err
		}
	}
	if len(enrolments) > 0 {
		if _, err := tx.Exec(ctx, `INSERT INTO device_group_enrolment_membership_spans (group_id,added_revision,enrolment_id)
			SELECT $1,$2,added.id FROM (
				SELECT unnest($3::uuid[])
				EXCEPT SELECT enrolment_id FROM device_group_enrolment_membership_spans WHERE group_id=$1 AND removed_revision=9223372036854775807
			) AS added(id)`, groupID, revision, enrolments); err != nil {
			return err
		}
	}
	return nil
}

// PublishMembershipChanges publishes one notification event for each device
// or agentless enrolment that joined or left the group between the previous
// revision and this one (the revision writer in this package and the
// pre-authorised enrolment placement both call it). A first revision has no previous members, so every
// member joined. The standing catalogue hint is independent of subscriptions.
func PublishMembershipChanges(ctx context.Context, tx pgx.Tx, groupID uuid.UUID, revision int64) error {
	if revision > 1 {
		var changed bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM device_group_revisions next
 LEFT JOIN device_group_revisions prev ON prev.group_id=next.group_id AND prev.revision=next.revision-1
 WHERE next.group_id=$1 AND next.revision=$2 AND next.membership_digest IS DISTINCT FROM prev.membership_digest)`, groupID, revision).Scan(&changed); err != nil {
			return ErrUnavailable
		}
		if changed {
			if err := cataloguewake.Signal(ctx, tx); err != nil {
				return ErrUnavailable
			}
		}
	}
	subscribed, err := notification.Subscribed(ctx, tx, notification.GroupMemberJoined, notification.GroupMemberLeft)
	if err != nil {
		return ErrUnavailable
	}
	if !subscribed {
		return nil
	}
	// A span starts on the first revision with a member and ends on the
	// first without it. Keep device events first and joins before leaves.
	rows, err := tx.Query(ctx, `SELECT kind, member, joined FROM (
		SELECT endpoint_id AS member, added_revision=$2 AS joined, $3::text AS kind, 1 AS roster
		FROM device_group_membership_spans WHERE group_id=$1 AND (added_revision=$2 OR removed_revision=$2)
		UNION ALL
		SELECT enrolment_id, added_revision=$2, $4::text, 2
		FROM device_group_enrolment_membership_spans WHERE group_id=$1 AND (added_revision=$2 OR removed_revision=$2)
	) AS changes ORDER BY roster, joined DESC, member`, groupID, revision, notification.SubjectDevice, notification.SubjectEnrolment)
	if err != nil {
		return ErrUnavailable
	}
	changes, err := pgx.CollectRows(rows, pgx.RowToStructByPos[notification.GroupMemberChange])
	if err != nil {
		return ErrUnavailable
	}
	if err := notification.PublishGroupMembersInTx(ctx, tx, groupID, changes); err != nil {
		return ErrUnavailable
	}
	return nil
}

// carriedEnrolments returns the agentless members of an exact revision.
// Other group writers carry these unless they explicitly replace membership.
func carriedEnrolments(ctx context.Context, tx pgx.Tx, groupID uuid.UUID, revision int64) ([]uuid.UUID, error) {
	rows, err := tx.Query(ctx, `SELECT member.enrolment_id FROM device_group_enrolment_memberships AS member
		WHERE member.group_id=$1 AND member.revision=$2
		ORDER BY member.enrolment_id`, groupID, revision)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	ids := []uuid.UUID{}
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, ErrUnavailable
		}
		ids = append(ids, id)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i].String() < ids[j].String() })
	return ids, nil
}

func loadMutationResult(ctx context.Context, tx pgx.Tx, groupID uuid.UUID, revision int64) (MutationResult, error) {
	group, err := scanGroup(tx.QueryRow(ctx, `SELECT `+groupSummaryColumns+` FROM device_groups g WHERE g.id=$1`, groupID))
	if errors.Is(err, pgx.ErrNoRows) {
		return MutationResult{}, ErrNotFound
	} else if err != nil {
		return MutationResult{}, ErrUnavailable
	}
	loaded, err := loadRevision(ctx, tx, groupID, revision)
	if err != nil {
		return MutationResult{}, err
	}
	items := []Group{group}
	if err := attachDeviceReportedMembership(ctx, tx, items); err != nil {
		return MutationResult{}, err
	}
	if err := attachGroupOwnership(ctx, tx, items); err != nil {
		return MutationResult{}, err
	}
	return MutationResult{Group: items[0], Revision: loaded}, nil
}

func loadRevision(ctx context.Context, tx pgx.Tx, groupID uuid.UUID, revision int64) (Revision, error) {
	var result Revision
	var digest []byte
	if err := tx.QueryRow(ctx, `SELECT group_id,revision,name_snapshot,description_snapshot,membership_digest,created_by_user_id,created_at
		FROM device_group_revisions WHERE group_id=$1 AND revision=$2`, groupID, revision).Scan(&result.GroupID, &result.Revision, &result.Name, &result.Description, &digest, &result.CreatedByUserID, &result.CreatedAt); errors.Is(err, pgx.ErrNoRows) {
		return Revision{}, ErrNotFound
	} else if err != nil || len(digest) != sha256.Size {
		return Revision{}, ErrUnavailable
	}
	result.MembershipDigest = base64.RawURLEncoding.EncodeToString(digest)
	rows, err := tx.Query(ctx, `SELECT endpoint_id FROM device_group_memberships WHERE group_id=$1 AND revision=$2 ORDER BY endpoint_id`, groupID, revision)
	if err != nil {
		return Revision{}, ErrUnavailable
	}
	defer rows.Close()
	result.EndpointIDs = []string{}
	for rows.Next() {
		var endpointID uuid.UUID
		if err := rows.Scan(&endpointID); err != nil {
			return Revision{}, ErrUnavailable
		}
		result.EndpointIDs = append(result.EndpointIDs, endpointID.String())
	}
	if err := rows.Err(); err != nil {
		return Revision{}, ErrUnavailable
	}
	rows.Close()
	members, err := tx.Query(ctx, `SELECT enrolment_id FROM device_group_enrolment_memberships WHERE group_id=$1 AND revision=$2 ORDER BY enrolment_id`, groupID, revision)
	if err != nil {
		return Revision{}, ErrUnavailable
	}
	defer members.Close()
	result.AgentlessEnrolmentIDs = []string{}
	result.MDMMembers = []MDMMember{}
	for members.Next() {
		var enrolmentID uuid.UUID
		if err := members.Scan(&enrolmentID); err != nil {
			return Revision{}, ErrUnavailable
		}
		id := enrolmentID.String()
		result.AgentlessEnrolmentIDs = append(result.AgentlessEnrolmentIDs, id)
		result.MDMMembers = append(result.MDMMembers, MDMMember{EnrolmentID: id, Source: MemberSourceMDM})
	}
	if err := members.Err(); err != nil {
		return Revision{}, ErrUnavailable
	}
	return result, nil
}

// Each count is scoped to the indexed group and current revision. Counting
// both relations independently avoids multiplying rows for mixed groups.
const groupEndpointCount = `(SELECT count(*) FROM device_group_memberships m WHERE m.group_id=g.id AND m.revision=g.current_revision)`
const groupMDMCount = `(SELECT count(*) FROM device_group_enrolment_memberships e WHERE e.group_id=g.id AND e.revision=g.current_revision)`

const groupSummaryColumns = `g.id,g.name,g.description,g.current_revision,g.created_at,g.updated_at,
	EXISTS (SELECT 1 FROM device_group_rules r WHERE r.group_id=g.id),` + groupEndpointCount + `,` + groupMDMCount

// MemberCountsTx adds counts for a bounded set of group IDs after the caller
// checks primary. Naming groups alone does not grant access to their counts.
func MemberCountsTx(ctx context.Context, tx pgx.Tx, actor auth.Session, now time.Time, primary authz.Capability, ids []uuid.UUID) (map[uuid.UUID]uint64, error) {
	if err := auth.RequireActorSecondaryRead(ctx, tx, actor, now, primary, authz.DeviceGroupsRead, false); err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return nil, ErrForbidden
		}
		return nil, ErrUnavailable
	}
	accessActor, err := auth.ResolveActorForSession(ctx, tx, actor, now, primary, auth.LockNone)
	if err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return nil, ErrForbidden
		}
		return nil, ErrUnavailable
	}
	qualified, err := auth.QualifyForList(ctx, tx, accessActor, auth.OperationFor("groups.member-counts", primary, authz.DeviceGroupsRead))
	if err != nil {
		return nil, ErrForbidden
	}
	rows, err := tx.Query(ctx, `WITH access_scope AS MATERIALIZED (
		SELECT fleet, group_id FROM public.access_rows($2::uuid, $3::uuid[], false, NULL::uuid[])
	)
	SELECT g.id, `+groupEndpointCount+` + `+groupMDMCount+`
	FROM device_groups g
	WHERE g.id=ANY($1::uuid[])
	  AND (EXISTS (SELECT 1 FROM access_scope WHERE fleet) OR EXISTS (SELECT 1 FROM access_scope sc WHERE sc.group_id = g.id))`,
		ids, accessActor.Principal.UserID, qualified)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	result := make(map[uuid.UUID]uint64, len(ids))
	for rows.Next() {
		var id uuid.UUID
		var count int64
		if err := rows.Scan(&id, &count); err != nil || count < 0 {
			return nil, ErrUnavailable
		}
		result[id] = uint64(count)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return result, nil
}

func scanGroup(row pgx.Row) (Group, error) {
	var result Group
	var revision, endpointCount, mdmCount int64
	var dynamic bool
	if err := row.Scan(&result.ID, &result.Name, &result.Description, &revision, &result.CreatedAt, &result.UpdatedAt, &dynamic, &endpointCount, &mdmCount); err != nil {
		return Group{}, err
	}
	if revision <= 0 || endpointCount < 0 || mdmCount < 0 {
		return Group{}, errors.New("scan group summary")
	}
	result.CurrentRevision = uint64(revision)
	result.EndpointCount = uint64(endpointCount)
	result.MemberCount = result.EndpointCount + uint64(mdmCount)
	result.Kind = KindStatic
	if dynamic {
		result.Kind = KindDynamic
	}
	return result, nil
}

// membershipDigest commits to the agent endpoints and any agentless enrolments. A revision without
// agentless members keeps the exact digest it always had.
func membershipDigest(ids []uuid.UUID, enrolments ...uuid.UUID) []byte {
	hash := sha256.New()
	_, _ = hash.Write([]byte("brewmdm.device-group-membership/v1\x00"))
	for _, id := range ids {
		_, _ = hash.Write([]byte(id.String()))
		_, _ = hash.Write([]byte{'\x00'})
	}
	if len(enrolments) > 0 {
		_, _ = hash.Write([]byte("brewmdm.device-group-agentless-enrolments/v1\x00"))
		for _, id := range enrolments {
			_, _ = hash.Write([]byte(id.String()))
			_, _ = hash.Write([]byte{'\x00'})
		}
	}
	return hash.Sum(nil)
}

// MembershipDigest is the digest every group revision writer must use, so a
// writer outside this package (pre-authorised enrolment completion) stays in
// step with evaluation. Endpoint ids and agentless enrolment ids are each
// expected in ascending order.
func MembershipDigest(endpoints, enrolments []uuid.UUID) []byte {
	return membershipDigest(endpoints, enrolments...)
}

// CarriedAgentlessEnrolments returns the agentless members that a revision
// written without an MDM membership change must carry forward.
func CarriedAgentlessEnrolments(ctx context.Context, tx pgx.Tx, groupID uuid.UUID, revision int64) ([]uuid.UUID, error) {
	return carriedEnrolments(ctx, tx, groupID, revision)
}

// mutationSession resolves a browser session, or an admitted agent grant of
// the same user, which has no session ID and resolves to uuid.Nil.
func mutationSession(ctx context.Context, userString, sessionString string) (uuid.UUID, uuid.UUID, error) {
	if actor, ok := auth.AdmittedAgent(ctx); ok && sessionString == "" && actor.UserID == userString {
		userID, err := canonicalUUID(userString)
		return userID, uuid.Nil, err
	}
	return canonicalSession(userString, sessionString)
}

func canonicalSession(userString, sessionString string) (uuid.UUID, uuid.UUID, error) {
	userID, err := canonicalUUID(userString)
	if err != nil {
		return uuid.Nil, uuid.Nil, err
	}
	sessionID, err := canonicalUUID(sessionString)
	if err != nil {
		return uuid.Nil, uuid.Nil, err
	}
	return userID, sessionID, nil
}

func canonicalUUID(value string) (uuid.UUID, error) {
	return canonicalid.ParseOr(value, errors.New("canonical UUID required"))
}

func canonicalEndpointIDs(values []string) ([]uuid.UUID, error) {
	ids := make([]uuid.UUID, 0, len(values))
	seen := make(map[uuid.UUID]struct{}, len(values))
	for _, value := range values {
		id, err := canonicalUUID(value)
		if err != nil {
			return nil, err
		}
		if _, duplicate := seen[id]; duplicate {
			return nil, errors.New("duplicate endpoint")
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}
	sort.Slice(ids, func(left, right int) bool { return ids[left].String() < ids[right].String() })
	return ids, nil
}

func validBoundedText(value string, maximum uint64) bool {
	return utf8.ValidString(value) && !strings.ContainsRune(value, '\x00') && uint64(len([]byte(value))) <= maximum
}

func uniqueViolation(err error) bool {
	var databaseError interface{ SQLState() string }
	return errors.As(err, &databaseError) && databaseError.SQLState() == "23505"
}

type groupCursor struct{ Search, Name, ID string }

func encodeCursor(cursor groupCursor) (string, error) {
	encoded, err := json.Marshal(cursor)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(encoded), nil
}

func decodeCursor(value, search string) (groupCursor, error) {
	if value == "" {
		return groupCursor{}, nil
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return groupCursor{}, err
	}
	var cursor groupCursor
	if err := json.Unmarshal(decoded, &cursor); err != nil || cursor.Search != search || cursor.Name == "" {
		return groupCursor{}, errors.New("invalid group cursor")
	}
	if _, err := canonicalUUID(cursor.ID); err != nil {
		return groupCursor{}, err
	}
	return cursor, nil
}
