package profiles

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/userenrollment"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// ErrRemovalRights marks a target whose issued access rights do not include
// profile removal. It always accompanies ErrForbidden and names no device.
var ErrRemovalRights = errors.New("MDM profile removal right is not issued to a target")

// directWithdrawal is one enrolment's part of a withdrawal.
type directWithdrawal struct {
	enrolment                              uuid.UUID
	enabled, checkedOut, userEnrollment    bool
	rights                                 pgtype.Int8
	target                                 schema.Target
	assignment, profile                    uuid.UUID
	declaration                            uuid.UUID
	generation                             int64
	route                                  Route
	visibleName, state                     string
	receipt, action, command, queue, named uuid.UUID
	predecessor                            pgtype.UUID
}

func (d *directWithdrawal) active() bool { return d.enabled && !d.checkedOut }

// WithdrawDirectAssignmentsTx removes one profile's direct assignment from every
// given enrolment, in the caller's transaction and under the caller's target
// mutation scope. Its statements do not grow with the enrolments. It asks for the
// authority and access right that RemoveAndEnqueue asks for, and writes for each
// enrolment the intent receipt, route action, queued command and audit entries
// that an ordinary single-device removal writes. The per-device idempotency
// digest derives from the caller's operation key, never the raw key.
//
// An enrolment that cannot receive commands now gets none:
//
// A checked-out enrolment is gone for good: queued commands of the assignment
// are parked and the assignment becomes absent with its effective projection
// cleared, as the observer paths leave it.
//
// A disabled enrolment may come back. Its assignment keeps the removal pending
// exactly as the ordinary path leaves it (desired absent, the removal state,
// the receipt and authorised set), but queues nothing now: the profile
// reconciler schedules the RemoveProfile when the enrolment re-enables, so the
// installed profile is still removed.
func (store *PostgresStore) WithdrawDirectAssignmentsTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, session auth.Session, enrolments []uuid.UUID, payloadIdentifier, operationKey string) error {
	if store == nil || store.pool == nil || store.appender == nil || tx == nil || scope == nil || len(enrolments) == 0 || slices.Contains(enrolments, uuid.Nil) || !validPayloadIdentifier(payloadIdentifier) || !adminapi.MDMIdempotencyKeyLongEnough(len(operationKey)) {
		return ErrInvalidDelivery
	}
	if err := scope.Require(tx, enrolments); err != nil {
		return err
	}
	if err := requireProfileRemovalAuthority(ctx, tx, session); err != nil {
		return err
	}
	if reservedAssignedProfileWithdrawalIdentifier(payloadIdentifier) {
		return ErrForbidden
	}
	actor, sessionID, err := auth.OperationIdentity(session)
	if err != nil {
		return ErrForbidden
	}
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return ErrInvalidDelivery
	}
	devices, err := readDirectWithdrawals(ctx, tx, enrolments, payloadIdentifier)
	if err != nil {
		return err
	}
	if session.AgentGrant != nil {
		files := make([]uuid.UUID, len(devices))
		for i, device := range devices {
			files[i] = device.profile
		}
		var fileVault bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_profiles WHERE id=ANY($1::uuid[]) AND source='editor_filevault')`, files).Scan(&fileVault); err != nil {
			return err
		}
		if fileVault {
			if err := auth.RequireAgentGrant(ctx, tx, session, authz.OperationsCreate, true); err != nil {
				if errors.Is(err, auth.ErrSessionUnavailable) {
					return ErrForbidden
				}
				return err
			}
		}
	}
	sets, err := withdrawalAuthoritySets(ctx, tx, devices, payloadIdentifier)
	if err != nil {
		return err
	}
	if err := retireDirectAssignments(ctx, tx, devices, now); err != nil {
		return err
	}
	saved := make([]routeAuditSubject, len(devices))
	for i, device := range devices {
		saved[i] = routeAuditSubject{assignment: device.assignment, generation: device.generation, route: device.route}
	}
	if err := recordProfileRouteAuditsTx(ctx, tx, "mdm.profile.intent-saved", actor, saved); err != nil {
		return err
	}
	if err := queueWithdrawalCommands(ctx, tx, actor, devices, payloadIdentifier, now); err != nil {
		return err
	}
	return insertWithdrawalReceipts(ctx, tx, session, actor, sessionID, devices, sets, payloadIdentifier, operationKey, now)
}

// readDirectWithdrawals locks what the withdrawal changes, in the order a single
// removal does, and refuses a target that cannot accept it.
func readDirectWithdrawals(ctx context.Context, tx pgx.Tx, enrolments []uuid.UUID, identifier string) ([]*directWithdrawal, error) {
	rows, err := tx.Query(ctx, `SELECT enrolment.id,enrolment.enabled,enrolment.checked_out,enrolment.enrolment_type IN ('user-enrollment-device','user-enrollment'),rights.rights_mask
FROM mdm_enrolments enrolment LEFT JOIN mdm_issued_access_rights rights ON rights.enrolment_id=enrolment.id WHERE enrolment.id=ANY($1::uuid[]) ORDER BY enrolment.id`, enrolments)
	if err != nil {
		return nil, ErrInvalidDelivery
	}
	devices, byEnrolment := []*directWithdrawal{}, map[uuid.UUID]*directWithdrawal{}
	var read directWithdrawal
	if _, err := pgx.ForEachRow(rows, []any{&read.enrolment, &read.enabled, &read.checkedOut, &read.userEnrollment, &read.rights}, func() error {
		device := read
		devices, byEnrolment[device.enrolment] = append(devices, &device), &device
		return nil
	}); err != nil {
		return nil, ErrInvalidDelivery
	}
	if len(devices) != len(enrolments) {
		return nil, ErrNotFound
	}
	targets, err := validationtarget.ReadMany(ctx, tx, enrolments)
	if err != nil {
		return nil, ErrInvalidDelivery
	}
	for _, device := range devices {
		target, found := targets[device.enrolment]
		if !found && !device.checkedOut {
			return nil, ErrInvalidDelivery
		}
		device.target = target
		if !device.active() {
			continue
		}
		if !device.rights.Valid {
			return nil, ErrNotFound
		}
		right, err := schema.RequiredAccessRight("RemoveProfile", target)
		if err != nil || right != "AllowInstallationRemoval" || !schema.AllowsAccessRight(device.rights.Int64, right) {
			return nil, fmt.Errorf("%w: %w", ErrForbidden, ErrRemovalRights)
		}
	}
	rows, err = tx.Query(ctx, `SELECT enrolment_id,id,generation,desired_profile_id,desired_route,profile_declaration_id,owner='direct' AND desired_present,COALESCE(visible_name,'') FROM mdm_profile_assignments WHERE enrolment_id=ANY($1::uuid[]) AND profile_identifier=$2 ORDER BY enrolment_id FOR UPDATE`, enrolments, identifier)
	if err != nil {
		return nil, err
	}
	assignments := make([]uuid.UUID, 0, len(devices))
	var enrolment, assignment uuid.UUID
	var generation int64
	var profile, declaration pgtype.UUID
	var route, visibleName string
	var direct bool
	if _, err := pgx.ForEachRow(rows, []any{&enrolment, &assignment, &generation, &profile, &route, &declaration, &direct, &visibleName}, func() error {
		if !direct || !profile.Valid {
			return ErrConflict
		}
		device := byEnrolment[enrolment]
		device.assignment, device.generation, device.profile, device.route = assignment, generation+1, fromPGUUID(profile), Route(route)
		device.declaration, device.visibleName, device.receipt = fromPGUUID(declaration), visibleName, uuid.New()
		assignments = append(assignments, assignment)
		return nil
	}); err != nil {
		return nil, err
	}
	if len(assignments) != len(devices) {
		return nil, ErrNotFound
	}
	if _, err := tx.Exec(ctx, `SELECT id FROM mdm_profile_documents WHERE enrolment_id=ANY($1::uuid[]) AND profile_identifier=$2 ORDER BY enrolment_id,id FOR UPDATE`, enrolments, identifier); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `SELECT id FROM mdm_profile_route_actions WHERE assignment_id=ANY($1::uuid[]) AND state='pending' ORDER BY assignment_id,id FOR UPDATE`, assignments); err != nil {
		return nil, err
	}
	_, err = tx.Exec(ctx, `SELECT queue.id FROM mdm_enrolment_queue queue JOIN mdm_profile_command_ownership ownership ON ownership.queue_id=queue.id WHERE ownership.assignment_id=ANY($1::uuid[]) AND queue.state IN('queued','in_flight') ORDER BY ownership.assignment_id,queue.id FOR UPDATE OF queue`, assignments)
	return devices, err
}

// withdrawalAuthoritySets is the authorised set that each receipt records. The
// profile being withdrawn is still desired here, so the set validates its file.
func withdrawalAuthoritySets(ctx context.Context, tx pgx.Tx, devices []*directWithdrawal, identifier string) (map[uuid.UUID][sha256.Size]byte, error) {
	files := make([]uuid.UUID, len(devices))
	for i, device := range devices {
		files[i] = device.profile
	}
	rows, err := tx.Query(ctx, `SELECT id,raw_sha256 FROM mdm_profiles WHERE id=ANY($1::uuid[])`, files)
	if err != nil {
		return nil, err
	}
	digests := map[uuid.UUID][sha256.Size]byte{}
	var id uuid.UUID
	var digest []byte
	if _, err := pgx.ForEachRow(rows, []any{&id, &digest}, func() error {
		if len(digest) != sha256.Size {
			return ErrInvalidDelivery
		}
		digests[id] = [sha256.Size]byte(digest)
		return nil
	}); err != nil {
		return nil, err
	}
	gone, intents := []uuid.UUID{}, make([]authorityIntent, 0, len(devices))
	for _, device := range devices {
		if device.checkedOut {
			gone = append(gone, device.enrolment)
			continue
		}
		intents = append(intents, authorityIntent{enrolment: device.enrolment, incoming: digests[device.profile], target: device.target, interactive: device.visibleName != ""})
	}
	// The authority union can contain larger immutable versions than this one.
	validator, err := NewValidator(16 << 20)
	if err != nil {
		return nil, err
	}
	sets, err := profileAuthoritySets(ctx, tx, validator, uuid.Nil, intents)
	if err != nil {
		return nil, err
	}
	for _, enrolment := range gone {
		sets[enrolment] = profileDeliveryDigest("brewmdm.mdm-configuration-withdrawal-checked-out/v1", []byte(identifier))
	}
	return sets, nil
}

func retireDirectAssignments(ctx context.Context, tx pgx.Tx, devices []*directWithdrawal, now time.Time) error {
	assignments, generations := make([]uuid.UUID, len(devices)), make([]int64, len(devices))
	for i, device := range devices {
		assignments[i], generations[i] = device.assignment, device.generation
	}
	predecessors, err := retireProfileGenerationsTx(ctx, tx, assignments, generations, now)
	if err != nil {
		return err
	}
	receipts, states, waits := make([]uuid.UUID, len(devices)), make([]string, len(devices)), make([]pgtype.UUID, len(devices))
	for i, device := range devices {
		switch {
		case device.checkedOut:
			device.state = "absent"
		case device.declaration != uuid.Nil:
			device.state = "declarative_withdrawal_observation_pending"
		default:
			device.state = "imperative_remove_pending"
		}
		if !device.checkedOut {
			device.predecessor = predecessors[device.assignment]
		}
		receipts[i], states[i], waits[i] = device.receipt, device.state, device.predecessor
	}
	updated, err := tx.Exec(ctx, `UPDATE mdm_profile_assignments assignment SET desired_present=false,desired_profile_id=NULL,
 effective_profile_id=CASE WHEN next.state<>'absent' THEN assignment.effective_profile_id END,effective_route=CASE WHEN next.state<>'absent' THEN assignment.effective_route END,
 generation=next.generation,transition_state=next.state,authority_receipt_id=next.receipt,blocking_predecessor_queue_id=next.predecessor,retry_after=NULL,updated_at=$1
FROM unnest($2::uuid[],$3::bigint[],$4::text[],$5::uuid[],$6::uuid[]) AS next(id,generation,state,receipt,predecessor) WHERE assignment.id=next.id`, now, assignments, generations, states, receipts, waits)
	if err != nil {
		return err
	}
	if updated.RowsAffected() != int64(len(devices)) {
		return ErrConflict
	}
	return nil
}

// queueWithdrawalCommands queues the removal, or for a profile that arrived by
// declaration the observation that precedes it, on every enrolment that can take
// one and waits for no earlier command.
func queueWithdrawalCommands(ctx context.Context, tx pgx.Tx, actor uuid.UUID, devices []*directWithdrawal, identifier string, now time.Time) error {
	var declarations []uuid.UUID
	queued := []*directWithdrawal{}
	for _, device := range devices {
		if !device.active() || device.predecessor.Valid {
			continue
		}
		requestType := "RemoveProfile"
		if device.declaration != uuid.Nil {
			requestType = "ProfileList"
		}
		if err := profileCommandTarget(device.rights.Int64, device.target, requestType, device.declaration != uuid.Nil); err != nil {
			if errors.Is(err, ErrForbidden) && device.declaration != uuid.Nil {
				continue
			}
			return err
		}
		if device.userEnrollment {
			target := device.target
			target.Enrollment = "user"
			if err := userenrollment.CommandRefusal(requestType, target); err != nil {
				return err
			}
		}
		if device.named = device.profile; device.declaration != uuid.Nil {
			declarations = append(declarations, device.declaration)
		}
		device.action, device.command, device.queue = uuid.New(), uuid.New(), uuid.New()
		queued = append(queued, device)
	}
	if len(queued) == 0 {
		return nil
	}
	declared, err := profilesForDeclarationsTx(ctx, tx, declarations, identifier)
	if err != nil {
		return err
	}
	count := len(queued)
	enrolments, assignments, actions, queues := make([]uuid.UUID, count), make([]uuid.UUID, count), make([]uuid.UUID, count), make([]uuid.UUID, count)
	commands, commandUUIDs, requestTypes, payloads := make([]uuid.UUID, count), make([]string, count), make([]string, count), make([][]byte, count)
	generations, actionNames, held, owners, observers := make([]int64, count), make([]string, count), make([]uuid.UUID, count), make([]pgtype.UUID, count), make([]pgtype.UUID, count)
	entries := []audit.Entry{}
	for i, device := range queued {
		commandUUID := device.command.String()
		requestTypes[i], actionNames[i] = "RemoveProfile", "remove"
		var payload []byte
		if device.declaration != uuid.Nil {
			requestTypes[i], actionNames[i] = "ProfileList", "withdrawal_observation"
			owners[i], observers[i] = pgconv.UUID(device.declaration), pgconv.UUID(device.queue)
			var found bool
			if device.named, found = declared[device.declaration]; !found {
				return ErrInvalidDelivery
			}
			payload, err = profileListCommand(commandUUID)
		} else {
			payload, err = removeProfileCommand(commandUUID, identifier)
			if err == nil {
				var entry audit.Entry
				entry, err = audit.NewMDMProfileRemovalRequested(actor.String(), device.enrolment.String(), identifier, commandUUID, now)
				entries = append(entries, entry)
			}
		}
		if err != nil {
			return err
		}
		enrolments[i], assignments[i], actions[i], queues[i] = device.enrolment, device.assignment, device.action, device.queue
		commands[i], commandUUIDs[i], payloads[i] = uuid.New(), commandUUID, payload
		generations[i], held[i] = device.generation, device.named
	}
	// The withdrawal receipt records the person. These commands carry out the saved assignment.
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at,requested_by_user_id,request_authority,agent_use_id)
SELECT next.id,next.command_uuid,next.request_type,next.payload,$1,NULL,NULL,NULL FROM unnest($2::uuid[],$3::text[],$4::text[],$5::bytea[]) AS next(id,command_uuid,request_type,payload)`, now.Add(mdmcommand.DefaultCommandTTL), commands, commandUUIDs, requestTypes, payloads); err != nil {
		return err
	}
	// The scope holds every enrolment row, so no other writer takes a position.
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state)
SELECT next.id,next.enrolment,next.command,COALESCE((SELECT max(queue.queue_position) FROM mdm_enrolment_queue queue WHERE queue.enrolment_id=next.enrolment),0)+1,'queued' FROM unnest($1::uuid[],$2::uuid[],$3::uuid[]) AS next(id,enrolment,command)`, queues, enrolments, commands); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_profile_route_actions(id,assignment_id,generation,action,profile_id,declaration_id,pre_observation_queue_id,state)
SELECT next.id,next.assignment,next.generation,next.action,next.profile,next.declaration,next.observer,'pending' FROM unnest($1::uuid[],$2::uuid[],$3::bigint[],$4::text[],$5::uuid[],$6::uuid[],$7::uuid[]) AS next(id,assignment,generation,action,profile,declaration,observer)`, actions, assignments, generations, actionNames, held, owners, observers); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_profile_command_ownership(queue_id,assignment_id,generation,action_id,profile_id,declaration_id,command_uuid)
SELECT * FROM unnest($1::uuid[],$2::uuid[],$3::bigint[],$4::uuid[],$5::uuid[],$6::uuid[],$7::text[])`, queues, assignments, generations, actions, held, owners, commandUUIDs); err != nil {
		return err
	}
	// Only a removal that was queued is recorded as requested: an audit entry
	// must never name a command that does not exist.
	return audit.NewPostgresAppender().AppendSet(ctx, tx, entries)
}

func insertWithdrawalReceipts(ctx context.Context, tx pgx.Tx, session auth.Session, actor, sessionID uuid.UUID, devices []*directWithdrawal, sets map[uuid.UUID][sha256.Size]byte, identifier, operationKey string, now time.Time) error {
	count := len(devices)
	receipts, assignments := make([]uuid.UUID, count), make([]uuid.UUID, count)
	keys, fingerprints, authorised, responses := make([][]byte, count), make([][]byte, count), make([][]byte, count), make([]string, count)
	for i, device := range devices {
		key := profileDeliveryDigest("brewmdm.mdm-configuration-withdrawal-profile/v1", []byte(operationKey+"\x00"+device.enrolment.String()+"\x00"+identifier))
		fingerprint, set := removalRequestFingerprint(device.enrolment, identifier, session.UserID), sets[device.enrolment]
		result := Removal{EnrolmentID: device.enrolment.String(), PayloadIdentifier: identifier, RequestedAt: now, State: device.state}
		if device.command != uuid.Nil {
			result.CommandUUID = device.command.String()
		}
		response, err := json.Marshal(result)
		if err != nil {
			return err
		}
		receipts[i], assignments[i] = device.receipt, device.assignment
		keys[i], fingerprints[i], authorised[i], responses[i] = key[:], fingerprint[:], set[:], string(response)
	}
	// The withdrawal's receipt answers a replay. A receipt that is here already
	// belongs to an operation that this one must not repeat.
	stored, err := tx.Exec(ctx, `INSERT INTO mdm_profile_intent_receipts(id,idempotency_digest,request_fingerprint,assignment_id,generation,actor_user_id,actor_session_id,authority,authorised_profile_set_digest,created_at,desired_profile_id,desired_present,response,agent_use_id,presentation,visible_name)
SELECT next.id,next.key,next.fingerprint,assignment.id,assignment.generation,$1,$2,'operations.create',next.authorised,$3,assignment.desired_profile_id,assignment.desired_present,next.response::jsonb,$4,assignment.presentation,assignment.visible_name
FROM unnest($5::uuid[],$6::uuid[],$7::bytea[],$8::bytea[],$9::bytea[],$10::text[]) AS next(id,assignment,key,fingerprint,authorised,response) JOIN mdm_profile_assignments assignment ON assignment.id=next.assignment
ON CONFLICT (idempotency_digest) DO NOTHING`, actor, nullableUUID(sessionID), now, session.AgentUseID(), receipts, assignments, keys, fingerprints, authorised, responses)
	if err != nil {
		return fmt.Errorf("persist profile withdrawal receipts: %w", err)
	}
	if stored.RowsAffected() != int64(count) {
		return ErrConflict
	}
	return nil
}
