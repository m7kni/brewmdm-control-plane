package profiles

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

type LayerSourceRef struct {
	AssignmentID uuid.UUID
	Revision     int64
}
type LayerUnit struct {
	CompileUnit  string
	Identifier   string
	ProfileID    uuid.UUID
	Raw          []byte
	Contributors []LayerSourceRef
	// StandingContributor prevents a fleet claim from taking direct ownership.
	StandingContributor bool
	// Reapply starts fresh delivery for a currently targeted unit after
	// CheckOut or loss of its previous generation's command queue.
	Reapply bool
}
type LayerAuthority struct {
	EvaluationID uuid.UUID
	Generation   int64
}
type LayerUnitResult struct {
	CompileUnit       string
	AssignmentID      uuid.UUID
	ProfileGeneration int64
	Changed           bool
	Rejected          string
	Detail            string
}

func LayerContributorDigest(refs []LayerSourceRef) ([sha256.Size]byte, error) {
	ordered := append([]LayerSourceRef(nil), refs...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].AssignmentID.String() < ordered[j].AssignmentID.String() })
	var text strings.Builder
	text.WriteString("brewmdm.layer-unit-authority.v1\x00")
	for i, ref := range ordered {
		if ref.AssignmentID == uuid.Nil || ref.Revision <= 0 || (i > 0 && ordered[i-1].AssignmentID == ref.AssignmentID) {
			return [sha256.Size]byte{}, ErrInvalidDelivery
		}
		fmt.Fprintf(&text, "%s:%d\n", ref.AssignmentID, ref.Revision)
	}
	return sha256.Sum256([]byte(text.String())), nil
}

// LayerProfileRouteRecoveryNeededTx detects missing paired activations on
// declarative layers. A nil assignment selects all
// units in the enrolment; callers hold the generation-owning locks. It does not
// authorize delivery or cover C2/native activation recovery.
func (store *PostgresStore) LayerProfileRouteRecoveryNeededTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolment uuid.UUID, assignment *uuid.UUID) (bool, error) {
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return false, err
	}
	if store == nil || tx == nil || enrolment == uuid.Nil {
		return false, ErrInvalidDelivery
	}
	var missing bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(
SELECT 1 FROM mdm_layer_units unit
JOIN mdm_profile_assignments a ON a.id=unit.profile_assignment_id AND a.enrolment_id=unit.enrolment_id
JOIN mdm_declarations configuration ON configuration.id=a.profile_declaration_id
WHERE a.enrolment_id=$1 AND ($2::uuid IS NULL OR a.id=$2) AND a.owner='layer' AND a.desired_present AND a.desired_route='declarative'
AND configuration.origin='profile_route' AND configuration.declaration_type='com.apple.configuration.legacy'
AND NOT EXISTS(SELECT 1 FROM mdm_declarations activation JOIN mdm_declaration_assignments assigned ON assigned.declaration_id=activation.id AND assigned.enrolment_id=a.enrolment_id
WHERE activation.identifier=configuration.identifier||'.activation' AND activation.origin='profile_route' AND activation.declaration_type='com.apple.activation.simple'))`, enrolment, assignment).Scan(&missing)
	return missing, err
}

// LayerTransportRepairsTx compares live winning units against the same route
// used at apply and poll time. Ownership can change without changing either
// the winners or the enrolment's default route.
func (store *PostgresStore) LayerTransportRepairsTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolment uuid.UUID, input RouteInputs, selected []string) (map[string]bool, error) {
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return nil, err
	}
	if len(selected) == 0 {
		return nil, nil
	}
	rows, err := tx.Query(ctx, `SELECT unit.compile_unit,a.id,a.desired_route,`+commandOwnedLayer+`,p.raw_profile,
 a.blocking_predecessor_queue_id IS NULL AND EXISTS (
 SELECT 1 FROM mdm_declarations d JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id
 JOIN mdm_declaration_assignments assigned ON assigned.declaration_id=d.id AND assigned.enrolment_id=a.enrolment_id
 WHERE d.id=a.profile_declaration_id AND d.origin='profile_route' AND d.declaration_type='com.apple.configuration.legacy'
 AND (r.payload ? 'ProfileAssetReference')<>$3)
FROM mdm_layer_units unit
JOIN mdm_profile_assignments a ON a.id=unit.profile_assignment_id AND a.enrolment_id=unit.enrolment_id
JOIN mdm_profiles p ON p.id=a.desired_profile_id
WHERE unit.enrolment_id=$1 AND unit.compile_unit=ANY($2::text[])
AND a.owner='layer' AND a.desired_present AND a.presentation='automatic'
ORDER BY unit.compile_unit`, enrolment, selected, input.profileAsset())
	if err != nil {
		return nil, err
	}
	type repair struct {
		Unit       string
		Assignment uuid.UUID
	}
	needed := make(map[string]bool)
	var repairs []repair
	var candidate repair
	var route string
	var raw []byte
	var transportChanged bool
	_, err = pgx.ForEachRow(rows, []any{&candidate.Unit, &candidate.Assignment, &route, &input.commandOwnedLayer, &raw, &transportChanged}, func() error {
		decision, err := input.selectForProfile(raw)
		if err != nil || !decision.Persistable {
			return ErrInvalidDelivery
		}
		if route != string(decision.Route) {
			// A route mismatch necessarily fails delayed validation of the old
			// receipt. Recompose under fresh authority, retaining any barrier.
			needed[candidate.Unit] = true
		} else if decision.Route == RouteDeclarative && transportChanged {
			repairs = append(repairs, candidate)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, repair := range repairs {
		valid, err := store.LayerDelayedAuthorityTx(ctx, tx, scope, enrolment, repair.Assignment)
		if err != nil {
			return nil, err
		}
		if valid {
			needed[repair.Unit] = true
		}
	}
	return needed, nil
}

// LayerQueueResetsTx finds desired units made absent by CheckOut or an erase, or whose
// actions survived Authenticate without their queue entries. This is a recovery
// signal, not authority: the composer must select and lock the current winners.
func (store *PostgresStore) LayerQueueResetsTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolment uuid.UUID) (map[string]bool, error) {
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT unit.compile_unit FROM mdm_layer_units unit
JOIN mdm_profile_assignments a ON a.id=unit.profile_assignment_id AND a.enrolment_id=unit.enrolment_id
JOIN mdm_enrolments e ON e.id=a.enrolment_id JOIN mdm_devices d USING(device_channel_id)
WHERE unit.enrolment_id=$1 AND a.owner='layer' AND a.desired_present
AND e.enabled AND NOT e.checked_out
AND (unit.compile_unit='pppc' OR (e.token_update_tally>0 AND d.authentication_generation IS NOT NULL
 AND a.effective_profile_id IS NULL AND a.effective_route IS NULL))
AND (a.transition_state='absent' OR EXISTS(SELECT 1 FROM mdm_profile_route_actions action WHERE action.assignment_id=a.id AND action.generation=a.generation AND action.action<>'predecessor_observation'))
AND (a.transition_state='absent' OR NOT EXISTS(SELECT 1 FROM mdm_profile_command_ownership owned WHERE owned.assignment_id=a.id AND owned.generation=a.generation))`, enrolment)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	reset := make(map[string]bool)
	for rows.Next() {
		var unit string
		if err := rows.Scan(&unit); err != nil {
			return nil, err
		}
		reset[unit] = true
	}
	return reset, rows.Err()
}

// ApplyLayerUnitsTx owns the transaction's profile assignment and receipt
// mutations; the caller first locks the device channel, head and route inputs.
// A unit may advance its contributor authority without replacing identical
// profile bytes or changing a device generation.
func (store *PostgresStore) ApplyLayerUnitsTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolment uuid.UUID, input RouteInputs, decision RouteDecision, authority LayerAuthority, present []LayerUnit, withdraw []string) ([]LayerUnitResult, error) {
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return nil, err
	}
	if store == nil || tx == nil || enrolment == uuid.Nil || authority.EvaluationID == uuid.Nil || authority.Generation < 1 || (!decision.Persistable && len(present) > 0) {
		return nil, ErrInvalidDelivery
	}
	validator, err := NewValidator(16 << 20)
	if err != nil {
		return nil, err
	}
	var results []LayerUnitResult
	manifestStored := false
	seen := map[string]bool{}
	for _, unit := range present {
		if unit.CompileUnit == "" || unit.Identifier == "" || unit.ProfileID == uuid.Nil || seen[unit.CompileUnit] {
			return nil, ErrInvalidDelivery
		}
		seen[unit.CompileUnit] = true
		result, err := store.applyPresentLayerUnitTx(ctx, tx, scope, enrolment, input, authority, unit, validator, &manifestStored)
		if err != nil {
			return nil, err
		}
		results = append(results, result)
	}
	for _, unit := range withdraw {
		if unit == "" || seen[unit] {
			return nil, ErrInvalidDelivery
		}
		seen[unit] = true
		result, err := store.withdrawLayerUnitTx(ctx, tx, scope, enrolment, authority, unit)
		if err != nil {
			return nil, err
		}
		results = append(results, result)
	}
	if manifestStored {
		if err := declarative.SettleLayerProfileSyncTx(ctx, tx, scope, enrolment); err != nil {
			return nil, err
		}
	}
	return results, nil
}

func (store *PostgresStore) applyPresentLayerUnitTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolment uuid.UUID, input RouteInputs, authority LayerAuthority, unit LayerUnit, validator *Validator, manifestStored *bool) (LayerUnitResult, error) {
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return LayerUnitResult{}, err
	}
	result := LayerUnitResult{CompileUnit: unit.CompileUnit}
	digest, err := LayerContributorDigest(unit.Contributors)
	if err != nil {
		return result, err
	}
	profile, err := validator.Validate(unit.Raw, input.Target)
	if err != nil {
		return result, err
	}
	if profile.ProfileIdentifier != unit.Identifier {
		return result, ErrInvalidDelivery
	}
	var storedDigest []byte
	if err := tx.QueryRow(ctx, `SELECT raw_sha256 FROM mdm_profiles WHERE id=$1 AND raw_profile=$2 AND profile_identifier=$3`, unit.ProfileID, unit.Raw, unit.Identifier).Scan(&storedDigest); err != nil {
		return result, err
	}
	if !bytes.Equal(storedDigest, profile.RawSHA256[:]) {
		return result, ErrInvalidDelivery
	}
	var assignment uuid.UUID
	var priorProfile *uuid.UUID
	var priorRoute, owner, state, presentation string
	var generation int64
	var declaration *uuid.UUID
	var priorDigest []byte
	var priorPresent bool
	err = tx.QueryRow(ctx, `SELECT id,desired_profile_id,desired_route,owner,transition_state,generation,profile_declaration_id,desired_present,presentation,`+commandOwnedLayer+` FROM mdm_profile_assignments a WHERE enrolment_id=$1 AND profile_identifier=$2 FOR UPDATE`, enrolment, unit.Identifier).Scan(&assignment, &priorProfile, &priorRoute, &owner, &state, &generation, &declaration, &priorPresent, &presentation, &input.commandOwnedLayer)
	exists := err == nil
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return result, err
	}
	if !exists {
		assignment = uuid.New()
		generation = 0
		owner = "layer"
	}
	if owner == "direct" {
		result.Rejected = "adoption-refused"
		if presentation != "automatic" || unit.StandingContributor {
			return result, nil
		}
		if priorPresent || state != "absent" {
			result.Detail = "command-in-flight"
			return result, nil
		}
		var blocked, editor, inFlight bool
		if err := tx.QueryRow(ctx, `SELECT blocking_predecessor_queue_id IS NOT NULL,EXISTS(SELECT 1 FROM mdm_profile_documents WHERE assignment_id=$1),EXISTS(SELECT 1 FROM mdm_profile_command_ownership owned JOIN mdm_enrolment_queue queue ON queue.id=owned.queue_id WHERE owned.assignment_id=$1 AND queue.state IN ('queued','in_flight')) FROM mdm_profile_assignments WHERE id=$1`, assignment).Scan(&blocked, &editor, &inFlight); err != nil {
			return result, err
		}
		if blocked {
			result.Detail = "predecessor-pending"
			return result, nil
		}
		if inFlight {
			result.Detail = "command-in-flight"
			return result, nil
		}
		if editor {
			result.Detail = "editor-document-bound"
			return result, nil
		}
		result.Rejected = ""
		if _, err := tx.Exec(ctx, `SAVEPOINT layer_adoption`); err != nil {
			return result, err
		}
		_, err = tx.Exec(ctx, `UPDATE mdm_profile_assignments SET owner='layer',layer_generation=$2 WHERE id=$1`, assignment, authority.Generation)
		if err != nil {
			if _, rollbackErr := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT layer_adoption`); rollbackErr != nil {
				return result, rollbackErr
			}
			if _, releaseErr := tx.Exec(ctx, `RELEASE SAVEPOINT layer_adoption`); releaseErr != nil {
				return result, releaseErr
			}
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != "P0001" || pgErr.Message != "layer adoption refused" {
				return result, err
			}
			result.Rejected = "adoption-refused"
			result.Detail = "adoption-guard"
			return result, nil
		}
		if _, err := tx.Exec(ctx, `RELEASE SAVEPOINT layer_adoption`); err != nil {
			return result, err
		}
	}
	if exists {
		err = tx.QueryRow(ctx, `SELECT contributors_digest FROM mdm_layer_units WHERE profile_assignment_id=$1 FOR UPDATE`, assignment).Scan(&priorDigest)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return result, err
		}
		if owner == "layer" && errors.Is(err, pgx.ErrNoRows) {
			return result, ErrInvalidDelivery
		}
	}
	contentChanged := !exists || !priorPresent || priorProfile == nil
	if priorProfile != nil && priorPresent {
		var previousDigest []byte
		var previousUUID string
		if err := tx.QueryRow(ctx, `SELECT raw_sha256,profile_uuid::text FROM mdm_profiles WHERE id=$1`, *priorProfile).Scan(&previousDigest, &previousUUID); err != nil {
			return result, err
		}
		contentChanged = !bytes.Equal(previousDigest, profile.RawSHA256[:])
		if contentChanged && previousUUID == profile.ProfileUUID {
			return result, ErrInvalidDelivery
		}
		if !contentChanged {
			unit.ProfileID = *priorProfile
		}
	}
	decision, err := input.selectForProfile(unit.Raw)
	if err != nil || !decision.Persistable {
		return result, ErrInvalidDelivery
	}
	projectionRecovery := false
	if exists && owner == "layer" && priorPresent && !contentChanged && priorRoute == string(RouteDeclarative) && decision.Route == RouteDeclarative && bytes.Equal(priorDigest, digest[:]) {
		projectionRecovery, err = store.LayerProfileRouteRecoveryNeededTx(ctx, tx, scope, enrolment, &assignment)
		if err != nil {
			return result, err
		}
	}
	// Identical winners may advance only a damaged projection, so that a missing
	// activation is repaired without any change of content. The composer must
	// have allocated a fresh selected evaluation for its receipt.
	changed := contentChanged || priorRoute != string(decision.Route) || projectionRecovery || unit.Reapply
	if !changed && decision.Route == RouteDeclarative && declaration != nil {
		changed, err = profileTransportChanged(ctx, tx, *declaration, input)
		if err != nil {
			return result, err
		}
	}
	if !changed && bytes.Equal(priorDigest, digest[:]) {
		result.AssignmentID = assignment
		result.ProfileGeneration = generation
		return result, nil
	}
	now, err := storeNow(ctx, tx)
	if err != nil {
		return result, err
	}
	nextGeneration := generation
	if changed {
		nextGeneration++
	}
	receiptID := uuid.New()
	var predecessor pgtype.UUID
	if exists && changed {
		predecessor, err = retireProfileGenerationTx(ctx, tx, assignment, nextGeneration, now)
		if err != nil {
			return result, err
		}
	}
	// An older server may have published the edit as a declaration. The
	// observed profile is command-owned, so the ordinary withdrawal probe
	// (which demands DDM ownership) cannot succeed. Retract only the offer;
	// keep the effective profile and the predecessor fence until replacement.
	if input.commandOwnedLayer && priorRoute == string(RouteDeclarative) && declaration != nil {
		engine := declarative.NewPostgresEngine(store.pool, false).WithStatusSubscriptionsEnabled(store.routing.DDMStatusSubscriptionsEnabled)
		if err := engine.UnassignProfileRouteLegacyTx(ctx, tx, scope, *declaration, enrolment); err != nil {
			return result, err
		}
		if err := recordProfileRouteAuditTx(ctx, tx, "mdm.profile.declarative-removal", uuid.Nil, assignment, generation, RouteDeclarative); err != nil {
			return result, err
		}
		if _, err := tx.Exec(ctx, `UPDATE mdm_profile_assignments SET profile_declaration_id=NULL WHERE id=$1`, assignment); err != nil {
			return result, err
		}
		declaration = nil
		*manifestStored = true
	}
	state = "imperative_install_pending"
	if decision.Route == RouteDeclarative {
		state = "declarative_apply_pending"
	} else if declaration != nil && changed {
		state = "declarative_withdrawal_observation_pending"
	}
	routeDigest := RouteInputDigest(input, decision)
	if changed {
		_, err = tx.Exec(ctx, `INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state,blocking_predecessor_queue_id,retry_after,owner,layer_generation,authority_receipt_id) VALUES($1,$2,$3,$4,true,$5,$6,$7,$8,$9,$10,NULL,'layer',$11,$12) ON CONFLICT (enrolment_id,profile_identifier) DO UPDATE SET desired_profile_id=EXCLUDED.desired_profile_id,desired_present=true,desired_route=EXCLUDED.desired_route,route_reason=EXCLUDED.route_reason,route_input_digest=EXCLUDED.route_input_digest,generation=EXCLUDED.generation,transition_state=EXCLUDED.transition_state,blocking_predecessor_queue_id=EXCLUDED.blocking_predecessor_queue_id,retry_after=NULL,layer_generation=EXCLUDED.layer_generation,authority_receipt_id=EXCLUDED.authority_receipt_id,updated_at=$13`, assignment, enrolment, unit.Identifier, unit.ProfileID, string(decision.Route), string(decision.Reason), routeDigest[:], nextGeneration, state, predecessor, authority.Generation, receiptID, now)
		if err != nil {
			return result, err
		}
	} else {
		_, err = tx.Exec(ctx, `UPDATE mdm_profile_assignments SET authority_receipt_id=$2,layer_generation=$3,updated_at=$4 WHERE id=$1 AND owner='layer'`, assignment, receiptID, authority.Generation, now)
		if err != nil {
			return result, err
		}
	}
	if err := insertLayerReceipt(ctx, tx, receiptID, assignment, unit.CompileUnit, nextGeneration, authority, digest, profile.RawSHA256, decision.Route, now); err != nil {
		return result, err
	}
	lastChanged := authority.Generation
	if !changed {
		if err := tx.QueryRow(ctx, `SELECT last_changed_generation FROM mdm_layer_units WHERE enrolment_id=$1 AND compile_unit=$2`, enrolment, unit.CompileUnit).Scan(&lastChanged); err != nil {
			return result, err
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_layer_units(enrolment_id,compile_unit,profile_assignment_id,last_changed_generation,authority_generation,contributors_digest,profile_id) VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (enrolment_id,compile_unit) DO UPDATE SET last_changed_generation=EXCLUDED.last_changed_generation,authority_generation=EXCLUDED.authority_generation,contributors_digest=EXCLUDED.contributors_digest,profile_id=EXCLUDED.profile_id`, enrolment, unit.CompileUnit, assignment, lastChanged, authority.Generation, digest[:], unit.ProfileID); err != nil {
		return result, err
	}
	result.AssignmentID = assignment
	result.ProfileGeneration = nextGeneration
	result.Changed = changed
	if !changed || (predecessor.Valid && !projectionRecovery) {
		return result, nil
	}
	commandUUID := uuid.NewString()
	payload, err := installProfileCommand(commandUUID, profile.Raw)
	if err != nil {
		return result, err
	}
	action, requestType := "install", "InstallProfile"
	actionProfileID := unit.ProfileID
	declarationID := uuid.Nil
	if state == "declarative_withdrawal_observation_pending" {
		action, requestType = "withdrawal_observation", "ProfileList"
		if declaration == nil {
			return result, ErrInvalidDelivery
		}
		declarationID = *declaration
		actionProfileID, err = profileForDeclarationTx(ctx, tx, declarationID, unit.Identifier)
		if err != nil {
			return result, err
		}
		payload, err = profileListCommand(commandUUID)
		if err != nil {
			return result, err
		}
	} else if decision.Route == RouteDeclarative {
		if store.routing.ProfileOrigin == "" {
			return result, ErrProfileHostUnavailable
		}
		current := uuid.Nil
		if declaration != nil {
			current = *declaration
		}
		declarationID, err = store.publishProfile(ctx, tx, scope, enrolment, assignment, unit.ProfileID, current, input, profile.Raw, true)
		if err != nil {
			return result, err
		}
		*manifestStored = true
		var token string
		if err := tx.QueryRow(ctx, `SELECT declarations_token FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1`, enrolment).Scan(&token); err != nil {
			return result, err
		}
		payload, err = declarative.DeclarativeManagementCommand(commandUUID, token, now)
		if err != nil {
			return result, err
		}
		action, requestType = "declarative_apply", "DeclarativeManagement"
		if _, err := tx.Exec(ctx, `UPDATE mdm_profile_assignments SET profile_declaration_id=$2 WHERE id=$1`, assignment, declarationID); err != nil {
			return result, err
		}
	}
	// Recovery restores the pair in this generation-owning transaction even
	// while a served predecessor remains fenced. Do not issue new work until
	// its device-observation barrier is cleared by the existing delivery path.
	if predecessor.Valid {
		return result, nil
	}
	if err := validateProfileCommandTargetTx(ctx, tx, scope, enrolment, requestType, action == "withdrawal_observation"); err != nil {
		return result, err
	}
	actionID := uuid.New()
	if _, err := tx.Exec(ctx, insertProfileRouteAction, actionID, assignment, nextGeneration, action, actionProfileID, nullableUUID(declarationID)); err != nil {
		return result, err
	}
	queue, err := enqueueProfileCommand(ctx, store, tx, scope, commandorigin.Automatic("standing profile assignment"), enrolment, assignment, nextGeneration, actionID, actionProfileID, declarationID, commandUUID, requestType, payload, now)
	if err != nil {
		return result, err
	}
	if action == "withdrawal_observation" {
		if _, err := tx.Exec(ctx, `UPDATE mdm_profile_route_actions SET pre_observation_queue_id=$2 WHERE id=$1`, actionID, queue); err != nil {
			return result, err
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_profile_deliveries(id,profile_id,enrolment_id,command_uuid,source,requested_at,assignment_generation,selected_route,profile_declaration_id) VALUES($1,$2,$3,$4,'layer_compiled',$5,$6,$7,$8)`, uuid.New(), unit.ProfileID, enrolment, commandUUID, now, nextGeneration, string(decision.Route), nullableUUID(declarationID)); err != nil {
		return result, err
	}
	return result, nil
}

func insertLayerReceipt(ctx context.Context, tx pgx.Tx, id, assignment uuid.UUID, unit string, generation int64, authority LayerAuthority, digest, raw [sha256.Size]byte, route Route, now time.Time) error {
	key := sha256.Sum256([]byte("brewmdm.layer-receipt.v1\x00" + authority.EvaluationID.String() + "\x00" + unit))
	fingerprint := sha256.Sum256([]byte("brewmdm.layer-receipt-request.v1\x00" + hex.EncodeToString(raw[:]) + "\x00" + string(route) + fmt.Sprintf("\x00%d", generation)))
	_, err := tx.Exec(ctx, `INSERT INTO mdm_profile_intent_receipts(id,idempotency_digest,request_fingerprint,assignment_id,generation,actor_user_id,actor_session_id,authority,authorised_profile_set_digest,created_at,desired_profile_id,desired_present,response,layer_evaluation_id) SELECT $1,$2,$3,$4,$5,NULL,NULL,'layer_composition',$6,$7,desired_profile_id,desired_present,'{}'::jsonb,$8 FROM mdm_profile_assignments WHERE id=$4`, id, key[:], fingerprint[:], assignment, generation, digest[:], now, authority.EvaluationID)
	return err
}

func storeNow(ctx context.Context, tx pgx.Tx) (time.Time, error) { return store.DatabaseNow(ctx, tx) }
