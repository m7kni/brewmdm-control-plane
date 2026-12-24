package campaign

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	policyservice "github.com/m7kni/brewmdm-control-plane/internal/policy"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/targetplatform"
)

type Store struct {
	pool     *pgxpool.Pool
	commands *command.Store
}

func NewStore(pool *pgxpool.Pool, commands *command.Store) *Store {
	return &Store{pool: pool, commands: commands}
}

type CreateInput struct {
	OwnerUserID, SessionID     string
	Agent                      *auth.Session
	IdempotencyDigest          []byte
	RequestFingerprint         []byte
	Operation                  protocol.HomebrewPolicyOperationV1
	Target                     protocol.HomebrewPackageReferenceV1
	TargetEndpointIDs          []string
	CumulativeStageBasisPoints []uint64
	// CaskUpgradePolicy is what a cask upgrade does with apps that update themselves.
	CaskUpgradePolicy *protocol.HomebrewCaskUpgradePolicyV1
}

type GroupProvenance struct {
	GroupID, Name, MembershipDigest string
	Revision                        uint64
	// Skipped is the group members this action left out.
	Skipped []targetplatform.Skipped `json:"skippedTargets,omitempty"`
}

type TargetSelectionResolver func(context.Context, pgx.Tx) ([]string, *GroupProvenance, error)

type Target struct {
	EndpointID  string
	Ordinal     uint64
	StageNumber uint64
}

type Child struct {
	Counts      command.TargetCounts
	StageNumber uint64
	BatchNumber uint64
	OperationID string
}

type TargetCounts struct {
	Pending, Queued, Offered, Acknowledged, Running uint64
	Succeeded, Failed, Cancelled, Expired           uint64
	AuthorityRevoked                                uint64
}

type View struct {
	CampaignID, State string
	Operation         protocol.HomebrewPolicyOperationV1
	Package           protocol.HomebrewPackageReferenceV1
	CaskUpgradePolicy *protocol.HomebrewCaskUpgradePolicyV1
	CurrentStage      uint64
	Stages            []Stage
	Targets           []Target
	Children          []Child
	Counts            TargetCounts
	Group             *GroupProvenance
	CreatedAt         time.Time
	UpdatedAt         time.Time
	Replayed          bool
	// LeftOut names requested Macs that are not in the campaign. Only creation
	// returns it, and a replay does not repeat it.
	LeftOut []policyservice.LeftOutMac
}

type MutationInput struct {
	OwnerUserID, SessionID, CampaignID string
	Agent                              *auth.Session
	IdempotencyDigest                  []byte
	RequestFingerprint                 []byte
}

func (store *Store) Create(ctx context.Context, input CreateInput) (View, error) {
	return store.create(ctx, input, nil)
}

func (store *Store) CreateResolved(ctx context.Context, input CreateInput, resolver TargetSelectionResolver) (View, error) {
	if resolver == nil {
		return View{}, ErrInvalid
	}
	return store.create(ctx, input, resolver)
}

func (store *Store) Read(ctx context.Context, ownerIDText, sessionIDText, campaignIDText string) (View, error) {
	if !store.valid() || ctx == nil {
		return View{}, ErrInvalid
	}
	campaignID, err := campaignUUID(campaignIDText)
	if err != nil {
		return View{}, ErrNotFound
	}
	var result View
	err = storepkg.WithTx(ctx, store.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := auth.RequireActorCapabilityRead(ctx, tx, auth.ReadActor(ctx, ownerIDText, sessionIDText), now, authz.OperationsRead); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return fmt.Errorf("read campaign authority: %w", ErrUnavailable)
		}
		result, err = loadViewTx(ctx, tx, campaignID)
		return err
	})
	if err != nil {
		return View{}, err
	}
	return result, nil
}

// Summary is a campaign without its device snapshot or child operations.
type Summary struct {
	ID, State, Command, Kind, Identity string
	Policy                             *protocol.HomebrewCaskUpgradePolicyV1
	CurrentStage, StageCount           int64
	CreatedAt                          time.Time
}

// List reads campaigns newest first. A cursor names the last campaign shown.
func (store *Store) List(ctx context.Context, session auth.Session, cursor string, limit uint64) ([]Summary, error) {
	if !store.valid() || limit == 0 || limit >= math.MaxInt64 {
		return nil, ErrInvalid
	}
	var after *uuid.UUID
	if cursor != "" {
		id, err := campaignUUID(cursor)
		if err != nil {
			return nil, ErrInvalid
		}
		after = &id
	}
	var result []Summary
	err := storepkg.WithTx(ctx, store.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.OperationsRead); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return ErrUnavailable
		}
		rows, err := tx.Query(ctx, `SELECT id::text,state,command_kind,package_kind,package_identity,cask_upgrade_policy,current_stage,stage_count,created_at
			FROM operation_campaigns WHERE $1::uuid IS NULL OR (created_at,id) < (SELECT created_at,id FROM operation_campaigns WHERE id=$1)
			ORDER BY created_at DESC,id DESC LIMIT $2`, after, limit+1)
		if err != nil {
			return ErrUnavailable
		}
		result, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Summary])
		if err != nil {
			return ErrUnavailable
		}
		return nil
	})
	return result, err
}

func (store *Store) Promote(ctx context.Context, input MutationInput) (View, error) {
	ownerID, sessionID, campaignID, err := store.validateMutation(ctx, input)
	if err != nil {
		return View{}, err
	}
	var result View
	err = storepkg.WithTx(ctx, store.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := command.RequireOperationWriteAuthority(ctx, tx, input.Agent, ownerID, sessionID, now, authz.OperationsCreate); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended(encode($1::bytea,'hex'),0))`, input.IdempotencyDigest); err != nil {
			return ErrUnavailable
		}
		replayed, found, err := loadMutationReceipt(ctx, tx, input, "promote", campaignID)
		if err != nil {
			return err
		}
		if found {
			result, err = loadViewTx(ctx, tx, replayed)
			result.Replayed = err == nil
			return err
		}
		var candidateState string
		if err := tx.QueryRow(ctx, `SELECT state FROM operation_campaigns WHERE id=$1`, campaignID).Scan(&candidateState); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return ErrUnavailable
		}
		if candidateState != "awaiting-promotion" {
			return ErrConflict
		}
		if err := store.commands.LockMaterializationInTx(ctx, tx); err != nil {
			return classifyCommandError(err)
		}
		var policySingleton bool
		if err := tx.QueryRow(ctx, `SELECT singleton FROM policy_state WHERE singleton FOR UPDATE`).Scan(&policySingleton); err != nil || !policySingleton {
			return ErrUnavailable
		}
		targets, err := lockCampaignTargetEndpoints(ctx, tx, campaignID)
		if err != nil {
			return err
		}
		var state string
		var currentStage, stageCount int64
		if err := tx.QueryRow(ctx, `SELECT state,current_stage,stage_count FROM operation_campaigns
			WHERE id=$1 FOR UPDATE`, campaignID).Scan(&state, &currentStage, &stageCount); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return ErrUnavailable
		}
		if state != "awaiting-promotion" || currentStage <= 0 || currentStage >= stageCount {
			return ErrConflict
		}
		view, err := loadViewTx(ctx, tx, campaignID)
		if err != nil {
			return err
		}
		next := uint64(currentStage + 1)
		if next == 0 || next > uint64(len(view.Stages)) {
			return ErrUnavailable
		}
		if len(targets) != len(view.Targets) {
			return ErrUnavailable
		}
		for index, endpointID := range targets {
			if endpointID.String() != view.Targets[index].EndpointID {
				return ErrUnavailable
			}
		}
		stage := view.Stages[next-1]
		if stage.StartTarget >= stage.EndTarget || stage.EndTarget > uint64(len(targets)) {
			return ErrUnavailable
		}
		if err := command.RequireInstallAuthority(ctx, tx, input.Agent, ownerID, sessionID, now, view.Operation, view.Package, targets[stage.StartTarget:stage.EndTarget]); errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		} else if err != nil {
			return ErrUnavailable
		}
		materialization := CreateInput{Agent: input.Agent, Operation: view.Operation, Target: view.Package, CaskUpgradePolicy: view.CaskUpgradePolicy, RequestFingerprint: input.RequestFingerprint}
		if err := store.materializeStage(ctx, tx, now, campaignID, ownerID, materialization, stage, targets); err != nil {
			return err
		}
		if command, err := tx.Exec(ctx, `UPDATE operation_campaign_stages SET promoted_at=$3
			WHERE campaign_id=$1 AND stage_number=$2 AND promoted_at IS NULL`, campaignID, next, now); err != nil {
			return ErrUnavailable
		} else if command.RowsAffected() != 1 {
			return ErrConflict
		}
		if command, err := tx.Exec(ctx, `UPDATE operation_campaigns
			SET state='active',current_stage=$2,updated_at=$3
			WHERE id=$1 AND state='awaiting-promotion' AND current_stage=$2-1`, campaignID, next, now); err != nil {
			return ErrUnavailable
		} else if command.RowsAffected() != 1 {
			return ErrConflict
		}
		if _, err := tx.Exec(ctx, `INSERT INTO operation_campaign_mutation_receipts
			(idempotency_digest,request_fingerprint,action,campaign_id,resulting_state,resulting_stage,created_at)
			VALUES($1,$2,'promote',$3,'active',$4,$5)`, input.IdempotencyDigest, input.RequestFingerprint,
			campaignID, next, now); err != nil {
			return ErrUnavailable
		}
		result, err = loadViewTx(ctx, tx, campaignID)
		if err != nil {
			return err
		}
		if err := auth.RecordAgentResource(ctx, tx, campaignID.String()); err != nil {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return View{}, err
	}
	return result, nil
}

func (store *Store) Cancel(ctx context.Context, input MutationInput) (View, error) {
	ownerID, sessionID, campaignID, err := store.validateMutation(ctx, input)
	if err != nil {
		return View{}, err
	}
	var result View
	err = storepkg.WithTx(ctx, store.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := command.RequireOperationWriteAuthority(ctx, tx, input.Agent, ownerID, sessionID, now, authz.OperationsCancel); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended(encode($1::bytea,'hex'),0))`, input.IdempotencyDigest); err != nil {
			return ErrUnavailable
		}
		replayed, found, err := loadMutationReceipt(ctx, tx, input, "cancel", campaignID)
		if err != nil {
			return err
		}
		if found {
			result, err = loadViewTx(ctx, tx, replayed)
			result.Replayed = err == nil
			return err
		}
		var candidateState string
		if err := tx.QueryRow(ctx, `SELECT state FROM operation_campaigns WHERE id=$1`, campaignID).Scan(&candidateState); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return ErrUnavailable
		}
		if candidateState == "completed" || candidateState == "cancelled" {
			return ErrConflict
		}
		if _, err := lockCampaignTargetEndpoints(ctx, tx, campaignID); err != nil {
			return err
		}
		var state string
		var currentStage int64
		if err := tx.QueryRow(ctx, `SELECT state,current_stage FROM operation_campaigns
			WHERE id=$1 FOR UPDATE`, campaignID).Scan(&state, &currentStage); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil || currentStage <= 0 {
			return ErrUnavailable
		}
		if state == "completed" || state == "cancelled" {
			return ErrConflict
		}
		rows, err := tx.Query(ctx, `SELECT operation_id FROM operation_campaign_children
			WHERE campaign_id=$1 ORDER BY operation_id`, campaignID)
		if err != nil {
			return ErrUnavailable
		}
		var children []uuid.UUID
		for rows.Next() {
			var operationID uuid.UUID
			if rows.Scan(&operationID) != nil {
				rows.Close()
				return ErrUnavailable
			}
			children = append(children, operationID)
		}
		rows.Close()
		if rows.Err() != nil || len(children) == 0 {
			return ErrUnavailable
		}
		// The campaign ends before its targets do: the trigger that weighs each
		// ended target then has nothing left to decide, where it would count the
		// whole stage again for every one.
		command, err := tx.Exec(ctx, `UPDATE operation_campaigns SET state='cancelled',updated_at=$2
			WHERE id=$1 AND state IN ('active','awaiting-promotion','halted')`, campaignID, now)
		if err != nil {
			return ErrUnavailable
		}
		if command.RowsAffected() != 1 {
			return ErrConflict
		}
		for _, operationID := range children {
			if _, err := store.commands.CancelAuthorizedInTx(ctx, tx, now, ownerID, operationID); err != nil {
				return classifyCommandError(err)
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO operation_campaign_mutation_receipts
			(idempotency_digest,request_fingerprint,action,campaign_id,resulting_state,resulting_stage,created_at)
			VALUES($1,$2,'cancel',$3,'cancelled',$4,$5)`, input.IdempotencyDigest, input.RequestFingerprint,
			campaignID, currentStage, now); err != nil {
			return ErrUnavailable
		}
		result, err = loadViewTx(ctx, tx, campaignID)
		if err != nil {
			return err
		}
		if err := auth.RecordAgentResource(ctx, tx, campaignID.String()); err != nil {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return View{}, err
	}
	return result, nil
}

func (store *Store) validateMutation(ctx context.Context, input MutationInput) (uuid.UUID, uuid.UUID, uuid.UUID, error) {
	if !store.valid() || ctx == nil || uint64(len(input.IdempotencyDigest)) != protocol.OperationCommandDigestBytes ||
		uint64(len(input.RequestFingerprint)) != protocol.OperationCommandDigestBytes {
		return uuid.Nil, uuid.Nil, uuid.Nil, ErrInvalid
	}
	ownerID, err := campaignUUID(input.OwnerUserID)
	if err != nil {
		return uuid.Nil, uuid.Nil, uuid.Nil, ErrForbidden
	}
	sessionID, err := command.SessionOrAgentID(input.Agent, input.SessionID)
	if err != nil {
		return uuid.Nil, uuid.Nil, uuid.Nil, ErrForbidden
	}
	campaignID, err := campaignUUID(input.CampaignID)
	if err != nil {
		return uuid.Nil, uuid.Nil, uuid.Nil, ErrNotFound
	}
	return ownerID, sessionID, campaignID, nil
}

// Replays use READ COMMITTED. Hold the parent until the snapshot, targets
// and counts have all been read so erasure cannot split that view.
const campaignReplayReceipt = `SELECT r.request_fingerprint,r.campaign_id,r.action
 FROM operation_campaign_mutation_receipts r JOIN operation_campaigns c ON c.id=r.campaign_id
 WHERE r.idempotency_digest=$1 FOR SHARE OF c`

func loadMutationReceipt(ctx context.Context, tx pgx.Tx, input MutationInput, action string, campaignID uuid.UUID) (uuid.UUID, bool, error) {
	var fingerprint []byte
	var storedCampaign uuid.UUID
	var storedAction string
	err := tx.QueryRow(ctx, campaignReplayReceipt, input.IdempotencyDigest).Scan(
		&fingerprint, &storedCampaign, &storedAction)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, false, nil
	}
	if err != nil {
		return uuid.Nil, false, ErrUnavailable
	}
	if !bytes.Equal(fingerprint, input.RequestFingerprint) || storedCampaign != campaignID || storedAction != action {
		return uuid.Nil, false, ErrConflict
	}
	return storedCampaign, true, nil
}

func (store *Store) create(ctx context.Context, input CreateInput, resolver TargetSelectionResolver) (View, error) {
	if !store.valid() || ctx == nil || uint64(len(input.IdempotencyDigest)) != protocol.OperationCommandDigestBytes ||
		uint64(len(input.RequestFingerprint)) != protocol.OperationCommandDigestBytes {
		return View{}, ErrInvalid
	}
	ownerID, err := campaignUUID(input.OwnerUserID)
	if err != nil {
		return View{}, ErrForbidden
	}
	sessionID, err := command.SessionOrAgentID(input.Agent, input.SessionID)
	if err != nil {
		return View{}, ErrForbidden
	}
	var directTargets []uuid.UUID
	if resolver == nil {
		directTargets, err = normalizeTargets(input.TargetEndpointIDs)
		if err != nil {
			return View{}, err
		}
		if _, err := ResolveStages(uint64(len(directTargets)), input.CumulativeStageBasisPoints); err != nil {
			return View{}, err
		}
	} else if len(input.TargetEndpointIDs) != 0 {
		return View{}, ErrInvalid
	}

	var result View
	err = storepkg.WithTx(ctx, store.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil || now.Unix() < 0 {
			return ErrUnavailable
		}
		if err := command.RequireOperationWriteAuthority(ctx, tx, input.Agent, ownerID, sessionID, now, authz.OperationsCreate); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended(encode($1::bytea,'hex'),0))`, input.IdempotencyDigest); err != nil {
			return ErrUnavailable
		}
		var storedFingerprint []byte
		var storedCampaign uuid.UUID
		var storedAction string
		err = tx.QueryRow(ctx, campaignReplayReceipt, input.IdempotencyDigest).Scan(&storedFingerprint, &storedCampaign, &storedAction)
		if err == nil {
			if storedAction != "create" || !bytes.Equal(storedFingerprint, input.RequestFingerprint) {
				return ErrConflict
			}
			result, err = loadViewTx(ctx, tx, storedCampaign)
			result.Replayed = err == nil
			return err
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return ErrUnavailable
		}
		if err := store.commands.LockMaterializationInTx(ctx, tx); err != nil {
			return classifyCommandError(err)
		}

		targets := directTargets
		var provenance *GroupProvenance
		if resolver != nil {
			resolved, group, resolveErr := resolver(ctx, tx)
			if resolveErr != nil {
				return resolveErr
			}
			// Before any device is left out: the answer lists those as well.
			if uint64(len(resolved)) > MaximumTargets() {
				return ErrConflict
			}
			if resolved, err = targetplatform.DropLinux(ctx, tx, resolved); errors.Is(err, targetplatform.ErrLinux) {
				return fmt.Errorf("%w: %w", ErrConflict, err)
			} else if err != nil {
				return ErrUnavailable
			}
			targets, err = normalizeTargets(resolved)
			if err != nil || group == nil || validateGroup(group, len(targets)) != nil {
				return ErrConflict
			}
			provenance = cloneGroup(group)
		}
		// Every stage, not only the one materialised now.
		if err := targetplatform.RequireNoLinux(ctx, tx, targets); errors.Is(err, targetplatform.ErrLinux) {
			return fmt.Errorf("%w: %w", ErrConflict, err)
		} else if err != nil {
			return ErrUnavailable
		}
		targets, leftOut, err := store.commands.LeaveOutLostKeyMacs(ctx, tx, targets)
		if err != nil {
			return ErrUnavailable
		}
		if len(targets) == 0 {
			return fmt.Errorf("%w: %w", ErrConflict, policyservice.ErrPolicyKeyLost)
		}
		stages, err := ResolveStages(uint64(len(targets)), input.CumulativeStageBasisPoints)
		if err != nil {
			return err
		}
		// policy_state comes before the target rows, whose endpoint foreign keys
		// take FOR KEY SHARE on every target, as in promotion and operation
		// creation. Taking it later, when the first stage materialises, deadlocks
		// with a policy fetch that holds it and locks a target endpoint (#1417).
		var policySingleton bool
		if err := tx.QueryRow(ctx, `SELECT singleton FROM policy_state WHERE singleton FOR UPDATE`).Scan(&policySingleton); err != nil || !policySingleton {
			return ErrUnavailable
		}
		// This covers every stage: a promotion adds no target.
		if err := command.RequireInstallAuthority(ctx, tx, input.Agent, ownerID, sessionID, now, input.Operation, input.Target, targets); errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		} else if err != nil {
			return ErrUnavailable
		}
		campaignID := uuid.New()
		if err := insertCampaign(ctx, tx, now, campaignID, ownerID, input, stages, targets, provenance); err != nil {
			return err
		}
		if err := store.materializeStage(ctx, tx, now, campaignID, ownerID, input, stages[0], targets); err != nil {
			return err
		}
		if err := insertCreateReceipt(ctx, tx, now, campaignID, input); err != nil {
			return err
		}
		result, err = loadViewTx(ctx, tx, campaignID)
		if err != nil {
			return err
		}
		result.LeftOut = leftOut
		if err := auth.RecordAgentResource(ctx, tx, campaignID.String()); err != nil {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return View{}, err
	}
	return result, nil
}

// insertCampaign writes a campaign with its frozen stages and targets.
func insertCampaign(ctx context.Context, tx pgx.Tx, now time.Time, campaignID, ownerID uuid.UUID, input CreateInput, stages []Stage, targets []uuid.UUID, provenance *GroupProvenance) error {
	snapshotJSON, snapshotDigest, err := campaignSnapshot(targets, stages)
	if err != nil {
		return ErrUnavailable
	}
	if _, err := tx.Exec(ctx, `INSERT INTO operation_campaigns
		(id,creator_user_id,command_kind,package_kind,package_identity,target_snapshot_digest,target_snapshot_json,
		 state,current_stage,stage_count,automatic_halt_failure_ratio_basis_points,
		 staged_ratio_basis_points_denominator,created_at,updated_at,cask_upgrade_policy)
		VALUES($1,$2,$3,$4,$5,$6,$7,'active',1,$8,$9,$10,$11,$11,$12)`,
		campaignID, ownerID, campaignCommandKind(input.Operation), string(input.Target.Kind), input.Target.Identity,
		snapshotDigest, snapshotJSON, len(stages),
		protocol.OperationCampaignV1AutomaticHaltFailureRatioBasisPoints,
		protocol.OperationCampaignV1StagedRatioBasisPointsDenominator, now, input.CaskUpgradePolicy); err != nil {
		return ErrUnavailable
	}
	for _, stage := range stages {
		var promotedAt *time.Time
		if stage.Number == 1 {
			value := now
			promotedAt = &value
		}
		if _, err := tx.Exec(ctx, `INSERT INTO operation_campaign_stages
			(campaign_id,stage_number,cumulative_basis_points,start_target_ordinal,end_target_ordinal,promoted_at)
			VALUES($1,$2,$3,$4,$5,$6)`, campaignID, stage.Number, stage.CumulativeBasisPoints,
			stage.StartTarget, stage.EndTarget, promotedAt); err != nil {
			return ErrUnavailable
		}
	}
	ordinals, stageNumbers := make([]int64, len(targets)), make([]int64, len(targets))
	for ordinal := range targets {
		stageNumber, ok := stageForOrdinal(stages, uint64(ordinal)) // #nosec G115 -- a slice index is not negative.
		if !ok {
			return ErrUnavailable
		}
		ordinals[ordinal], stageNumbers[ordinal] = int64(ordinal), int64(stageNumber) // #nosec G115 -- the protocol bounds the number of stages.
	}
	if _, err := tx.Exec(ctx, `INSERT INTO operation_campaign_targets (campaign_id,endpoint_id,target_ordinal,stage_number)
		SELECT $1,target.endpoint_id,target.ordinal,target.stage_number
		FROM unnest($2::uuid[],$3::bigint[],$4::bigint[]) AS target(endpoint_id,ordinal,stage_number)`,
		campaignID, targets, ordinals, stageNumbers); err != nil {
		return ErrUnavailable
	}
	if provenance != nil {
		digest, err := commandDigest(provenance.MembershipDigest)
		if err != nil {
			return ErrConflict
		}
		if _, err := tx.Exec(ctx, `INSERT INTO operation_campaign_group_provenance
			(campaign_id,group_id,revision,name_snapshot,membership_digest,membership_count)
			VALUES($1,$2,$3,$4,$5,$6)`, campaignID, provenance.GroupID, provenance.Revision,
			provenance.Name, digest, len(targets)); err != nil {
			return ErrUnavailable
		}
	}
	return nil
}

func insertCreateReceipt(ctx context.Context, tx pgx.Tx, now time.Time, campaignID uuid.UUID, input CreateInput) error {
	if _, err := tx.Exec(ctx, `INSERT INTO operation_campaign_mutation_receipts
		(idempotency_digest,request_fingerprint,action,campaign_id,resulting_state,resulting_stage,created_at)
		VALUES($1,$2,'create',$3,'active',1,$4)`, input.IdempotencyDigest, input.RequestFingerprint,
		campaignID, now); err != nil {
		return ErrUnavailable
	}
	return nil
}

func insertChild(ctx context.Context, tx pgx.Tx, now time.Time, campaignID uuid.UUID, stage, batch uint64, operationID string) error {
	if _, err := tx.Exec(ctx, `INSERT INTO operation_campaign_children
		(campaign_id,stage_number,batch_number,operation_id,created_at)
		VALUES($1,$2,$3,$4,$5)`, campaignID, stage, batch, operationID, now); err != nil {
		return ErrUnavailable
	}
	return nil
}

func (store *Store) materializeStage(ctx context.Context, tx pgx.Tx, now time.Time, campaignID, ownerID uuid.UUID, input CreateInput, stage Stage, targets []uuid.UUID) error {
	maximum := protocol.OperationCommandOperationTargets
	start, end := stage.StartTarget, stage.EndTarget
	if end > uint64(len(targets)) || start >= end || maximum == 0 {
		return ErrUnavailable
	}
	batch := uint64(0)
	for offset := start; offset < end; offset += maximum {
		batch++
		limit := offset + maximum
		if limit > end {
			limit = end
		}
		endpointIDs := make([]string, 0, limit-offset)
		for _, endpointID := range targets[offset:limit] {
			endpointIDs = append(endpointIDs, endpointID.String())
		}
		idempotency, fingerprint := childDigests(campaignID, stage.Number, batch, input.RequestFingerprint)
		created, err := store.commands.MaterializeAuthorizedInTx(ctx, tx, now, command.MaterializeInput{Agent: input.Agent,
			CreatorUserID: ownerID.String(), IdempotencyDigest: idempotency, RequestFingerprint: fingerprint,
			Operation: input.Operation, Target: input.Target, CaskUpgradePolicy: input.CaskUpgradePolicy, TargetEndpointIDs: endpointIDs,
		})
		if err != nil {
			return classifyCommandError(err)
		}
		if err := insertChild(ctx, tx, now, campaignID, stage.Number, batch, created.Request.OperationID); err != nil {
			return err
		}
	}
	return nil
}

func loadViewTx(ctx context.Context, tx pgx.Tx, campaignID uuid.UUID) (View, error) {
	result := View{Targets: []Target{}}
	var commandKind, packageKind string
	var currentStage, stageCount int64
	var snapshotDigest, snapshotJSON []byte
	if err := tx.QueryRow(ctx, `SELECT id::text,state,command_kind,package_kind,package_identity,
		target_snapshot_digest,target_snapshot_json,current_stage,stage_count,created_at,updated_at,cask_upgrade_policy
		FROM operation_campaigns WHERE id=$1`, campaignID).Scan(
		&result.CampaignID, &result.State, &commandKind, &packageKind, &result.Package.Identity,
		&snapshotDigest, &snapshotJSON,
		&currentStage, &stageCount, &result.CreatedAt, &result.UpdatedAt, &result.CaskUpgradePolicy); errors.Is(err, pgx.ErrNoRows) {
		return View{}, ErrNotFound
	} else if err != nil || currentStage <= 0 || stageCount <= 0 {
		return View{}, fmt.Errorf("read campaign row: %w", ErrUnavailable)
	}
	operation, target, ok := campaignProtocolTarget(commandKind, packageKind, result.Package.Identity, result.CaskUpgradePolicy)
	if !ok {
		return View{}, ErrUnavailable
	}
	result.Operation, result.Package, result.CurrentStage = operation, target, uint64(currentStage)
	rows, err := tx.Query(ctx, `SELECT stage_number,cumulative_basis_points,start_target_ordinal,end_target_ordinal
		FROM operation_campaign_stages WHERE campaign_id=$1 ORDER BY stage_number`, campaignID)
	if err != nil {
		return View{}, fmt.Errorf("read campaign stages: %w", ErrUnavailable)
	}
	for rows.Next() {
		var number, boundary, start, end int64
		if rows.Scan(&number, &boundary, &start, &end) != nil || number <= 0 || boundary <= 0 || start < 0 || end <= start {
			rows.Close()
			return View{}, ErrUnavailable
		}
		result.Stages = append(result.Stages, Stage{
			Number:                uint64(number), // #nosec G115 -- checked positive above.
			CumulativeBasisPoints: uint64(boundary),
			StartTarget:           uint64(start),
			EndTarget:             uint64(end), // #nosec G115 -- checked positive above.
		})
	}
	rows.Close()
	if rows.Err() != nil || int64(len(result.Stages)) != stageCount {
		return View{}, ErrUnavailable
	}
	rows, err = tx.Query(ctx, `SELECT endpoint_id::text,target_ordinal,stage_number
		FROM operation_campaign_targets WHERE campaign_id=$1 ORDER BY target_ordinal`, campaignID)
	if err != nil {
		return View{}, fmt.Errorf("read campaign counts: %w", ErrUnavailable)
	}
	for rows.Next() {
		var target Target
		var ordinal, stage int64
		if rows.Scan(&target.EndpointID, &ordinal, &stage) != nil || ordinal < 0 || stage <= 0 {
			rows.Close()
			return View{}, ErrUnavailable
		}
		target.Ordinal, target.StageNumber = uint64(ordinal), uint64(stage)
		result.Targets = append(result.Targets, target)
	}
	rows.Close()
	if rows.Err() != nil {
		return View{}, ErrUnavailable
	}
	if err := attestCampaignSnapshot(snapshotJSON, snapshotDigest, result.Stages, result.Targets, result.State); err != nil {
		return View{}, err
	}
	// Read all batches and their outcomes together. A frozen target stays
	// pending until its stage has an operation for it.
	result.Counts.Pending = uint64(len(result.Targets))
	rows, err = tx.Query(ctx, `SELECT child.stage_number,child.batch_number,child.operation_id::text,ot.state,count(*)
		FROM operation_campaign_children AS child
		JOIN operation_targets AS ot ON ot.operation_id=child.operation_id
		JOIN operation_campaign_targets AS target
		  ON target.campaign_id=child.campaign_id AND target.stage_number=child.stage_number
		 AND target.endpoint_id=ot.endpoint_id
		WHERE child.campaign_id=$1
		GROUP BY child.stage_number,child.batch_number,child.operation_id,ot.state
		ORDER BY child.stage_number,child.batch_number`, campaignID)
	if err != nil {
		return View{}, ErrUnavailable
	}
	for rows.Next() {
		var stage, batch, count int64
		var operationID, state string
		if rows.Scan(&stage, &batch, &operationID, &state, &count) != nil || stage <= 0 || batch <= 0 {
			rows.Close()
			return View{}, ErrUnavailable
		}
		if len(result.Children) == 0 || result.Children[len(result.Children)-1].OperationID != operationID {
			result.Children = append(result.Children, Child{StageNumber: uint64(stage), BatchNumber: uint64(batch), OperationID: operationID})
		}
		child := &result.Children[len(result.Children)-1]
		if !addCount(&result.Counts, &child.Counts, state, count) {
			rows.Close()
			return View{}, ErrUnavailable
		}
	}
	rows.Close()
	if rows.Err() != nil {
		return View{}, ErrUnavailable
	}
	// Later stages have no operation rows to cancel. Their targets can
	// never be promoted once the campaign ends, so none are still waiting.
	if result.State == "cancelled" {
		result.Counts.Cancelled += result.Counts.Pending
		result.Counts.Pending = 0
	}
	var groupID uuid.UUID
	var revision int64
	var name string
	var digest []byte
	err = tx.QueryRow(ctx, `SELECT group_id,revision,name_snapshot,membership_digest
		FROM operation_campaign_group_provenance WHERE campaign_id=$1`, campaignID).Scan(&groupID, &revision, &name, &digest)
	if err == nil {
		if revision <= 0 || len(digest) != sha256.Size {
			return View{}, ErrUnavailable
		}
		result.Group = &GroupProvenance{GroupID: groupID.String(), Revision: uint64(revision), Name: name,
			MembershipDigest: campaignEncodeDigest(digest)}
		if result.Group.Skipped, err = targetplatform.SkippedInGroup(ctx, tx, result.Group.GroupID, result.Group.Revision); err != nil {
			return View{}, ErrUnavailable
		}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return View{}, ErrUnavailable
	}
	return result, nil
}

// lockCampaignTargetEndpoints establishes the campaign mutation lock order:
// frozen endpoints first, then the campaign row in the caller. Command
// terminalization already uses endpoint -> operation target -> campaign via
// the reconciliation trigger, so this order prevents an inverse wait cycle.
func lockCampaignTargetEndpoints(ctx context.Context, tx pgx.Tx, campaignID uuid.UUID) ([]uuid.UUID, error) {
	rows, err := tx.Query(ctx, `SELECT endpoint_id FROM operation_campaign_targets
		WHERE campaign_id=$1 ORDER BY endpoint_id`, campaignID)
	if err != nil {
		return nil, ErrUnavailable
	}
	var endpoints []uuid.UUID
	for rows.Next() {
		var endpointID uuid.UUID
		if rows.Scan(&endpointID) != nil || endpointID == uuid.Nil {
			rows.Close()
			return nil, ErrUnavailable
		}
		endpoints = append(endpoints, endpointID)
	}
	rows.Close()
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	if len(endpoints) == 0 {
		return nil, ErrNotFound
	}
	rows, err = tx.Query(ctx, `SELECT id FROM managed_endpoints WHERE id=ANY($1::uuid[]) ORDER BY id FOR UPDATE`, endpoints)
	if err != nil {
		return nil, ErrUnavailable
	}
	locked, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil || !slices.Equal(locked, endpoints) {
		return nil, ErrUnavailable
	}
	return endpoints, nil
}

func (store *Store) valid() bool {
	return store != nil && store.pool != nil && store.commands != nil
}

func normalizeTargets(values []string) ([]uuid.UUID, error) {
	if len(values) == 0 || uint64(len(values)) > MaximumTargets() {
		return nil, ErrInvalid
	}
	result := make([]uuid.UUID, 0, len(values))
	seen := make(map[uuid.UUID]struct{}, len(values))
	for _, value := range values {
		parsed, err := campaignUUID(value)
		if err != nil {
			return nil, ErrInvalid
		}
		if _, exists := seen[parsed]; exists {
			return nil, ErrInvalid
		}
		seen[parsed] = struct{}{}
		result = append(result, parsed)
	}
	sort.Slice(result, func(left, right int) bool { return bytes.Compare(result[left][:], result[right][:]) < 0 })
	return result, nil
}

type snapshotTarget struct {
	EndpointID  string `json:"endpointId"`
	Ordinal     uint64 `json:"ordinal"`
	StageNumber uint64 `json:"stageNumber"`
}

func campaignSnapshot(targets []uuid.UUID, stages []Stage) ([]byte, []byte, error) {
	members := make([]snapshotTarget, 0, len(targets))
	for ordinal, endpointID := range targets {
		stage, ok := stageForOrdinal(stages, uint64(ordinal))
		if !ok {
			return nil, nil, ErrInvalid
		}
		members = append(members, snapshotTarget{EndpointID: endpointID.String(), Ordinal: uint64(ordinal), StageNumber: stage})
	}
	return encodeCampaignSnapshot(members)
}

func encodeCampaignSnapshot(members []snapshotTarget) ([]byte, []byte, error) {
	raw, err := json.Marshal(struct {
		FormatVersion uint64           `json:"formatVersion"`
		Targets       []snapshotTarget `json:"targets"`
	}{protocol.OperationCampaignV1FormatVersion, members})
	if err != nil {
		return nil, nil, err
	}
	hash := sha256.New()
	_, _ = hash.Write([]byte("brewmdm.operation-campaign-target-snapshot.v1\x00"))
	_, _ = hash.Write(raw)
	return raw, hash.Sum(nil), nil
}

func attestCampaignSnapshot(snapshotJSON, snapshotDigest []byte, stages []Stage, targets []Target, state string) error {
	if len(snapshotDigest) != sha256.Size || len(stages) == 0 {
		return ErrUnavailable
	}
	boundaries := make([]uint64, len(stages))
	for index, stage := range stages {
		boundaries[index] = stage.CumulativeBasisPoints
	}
	// Terminal erasure leaves gaps, not a new rollout. Check the original
	// stage plan and the exact surviving (possibly empty) snapshot separately.
	originalCount := stages[len(stages)-1].EndTarget
	if state != "completed" && state != "cancelled" && originalCount != uint64(len(targets)) {
		return ErrUnavailable
	}
	expectedStages, err := ResolveStages(originalCount, boundaries)
	if err != nil || len(expectedStages) != len(stages) {
		return ErrUnavailable
	}
	for index := range stages {
		if stages[index] != expectedStages[index] {
			return ErrUnavailable
		}
	}
	members := make([]snapshotTarget, 0, len(targets))
	for index, target := range targets {
		_, err := campaignUUID(target.EndpointID)
		stageNumber, ok := stageForOrdinal(expectedStages, target.Ordinal)
		if err != nil || !ok || target.StageNumber != stageNumber {
			return ErrUnavailable
		}
		if index > 0 && (targets[index-1].Ordinal >= target.Ordinal || targets[index-1].EndpointID >= target.EndpointID) {
			return ErrUnavailable
		}
		members = append(members, snapshotTarget(target))
	}
	canonicalJSON, canonicalDigest, err := encodeCampaignSnapshot(members)
	if err != nil || !bytes.Equal(snapshotJSON, canonicalJSON) || !bytes.Equal(snapshotDigest, canonicalDigest) {
		return ErrUnavailable
	}
	return nil
}

func stageForOrdinal(stages []Stage, ordinal uint64) (uint64, bool) {
	for _, stage := range stages {
		if ordinal >= stage.StartTarget && ordinal < stage.EndTarget {
			return stage.Number, true
		}
	}
	return 0, false
}

func childDigests(campaignID uuid.UUID, stage, batch uint64, parentFingerprint []byte) ([]byte, []byte) {
	coordinate := make([]byte, 0, len(campaignID)+2*8)
	coordinate = append(coordinate, campaignID[:]...)
	var encoded [8]byte
	binary.BigEndian.PutUint64(encoded[:], stage)
	coordinate = append(coordinate, encoded[:]...)
	binary.BigEndian.PutUint64(encoded[:], batch)
	coordinate = append(coordinate, encoded[:]...)
	idempotency := sha256.Sum256(append([]byte("brewmdm.operation-campaign-child-idempotency.v1\x00"), coordinate...))
	fingerprintInput := append([]byte("brewmdm.operation-campaign-child-fingerprint.v1\x00"), coordinate...)
	fingerprintInput = append(fingerprintInput, parentFingerprint...)
	fingerprint := sha256.Sum256(fingerprintInput)
	return idempotency[:], fingerprint[:]
}

func validateGroup(value *GroupProvenance, targetCount int) error {
	if value == nil || value.Revision == 0 || value.Revision > math.MaxInt64 || value.Name == "" || targetCount == 0 {
		return ErrInvalid
	}
	if _, err := campaignUUID(value.GroupID); err != nil {
		return ErrInvalid
	}
	if _, err := commandDigest(value.MembershipDigest); err != nil {
		return ErrInvalid
	}
	return nil
}

func cloneGroup(value *GroupProvenance) *GroupProvenance {
	if value == nil {
		return nil
	}
	cloned := *value
	return &cloned
}

func campaignUUID(value string) (uuid.UUID, error) {
	parsed, err := canonicalid.Read(value)
	if err != nil {
		return uuid.Nil, fmt.Errorf("invalid canonical UUID")
	}
	return parsed, nil
}

func campaignCommandKind(value protocol.HomebrewPolicyOperationV1) string {
	return "homebrew-" + string(value)
}

func campaignProtocolTarget(commandKind, packageKind, identity string, caskUpgradePolicy *protocol.HomebrewCaskUpgradePolicyV1) (protocol.HomebrewPolicyOperationV1, protocol.HomebrewPackageReferenceV1, bool) {
	operation := protocol.HomebrewPolicyOperationV1(bytes.TrimPrefix([]byte(commandKind), []byte("homebrew-")))
	target := protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1(packageKind), Identity: identity}
	request := protocol.NewOperationRequestV1()
	request.OperationID = uuid.NewString()
	request.Operation, request.Target, request.CaskUpgradePolicy = operation, target, caskUpgradePolicy
	request.TargetSnapshotDigest = campaignEncodeDigest(make([]byte, protocol.OperationCommandDigestBytes))
	creator := uuid.NewString()
	request.Creator = protocol.OperationRequestCreatorV1{Kind: "console-user", UserID: &creator}
	_, err := protocol.BuildOperationBytesV1(request)
	return operation, target, err == nil
}

func commandDigest(value string) ([]byte, error) {
	decoded, err := campaignDecodeDigest(value)
	if err != nil {
		return nil, ErrInvalid
	}
	return decoded, nil
}

func campaignEncodeDigest(value []byte) string { return base64.RawURLEncoding.EncodeToString(value) }

func campaignDecodeDigest(value string) ([]byte, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || uint64(len(decoded)) != protocol.OperationCommandDigestBytes || campaignEncodeDigest(decoded) != value {
		return nil, ErrInvalid
	}
	return decoded, nil
}

func classifyCommandError(err error) error {
	switch {
	case errors.Is(err, targetplatform.ErrLinux):
		return fmt.Errorf("%w: %w", ErrConflict, targetplatform.ErrLinux)
	case errors.Is(err, policyservice.ErrPolicyKeyLost):
		return fmt.Errorf("%w: %w", ErrConflict, policyservice.ErrPolicyKeyLost)
	case errors.Is(err, command.ErrForbidden):
		return ErrForbidden
	case errors.Is(err, command.ErrInvalid):
		return ErrInvalid
	case errors.Is(err, command.ErrConflict), errors.Is(err, command.ErrExpired):
		return ErrConflict
	default:
		return ErrUnavailable
	}
}

func addCount(counts *TargetCounts, batch *command.TargetCounts, state string, value int64) bool {
	if value <= 0 || uint64(value) > counts.Pending {
		return false
	}
	counts.Pending -= uint64(value)
	switch state {
	case "queued":
		counts.Queued += uint64(value)
		batch.Queued = value
	case "offered":
		counts.Offered += uint64(value)
		batch.Offered = value
	case "acknowledged":
		counts.Acknowledged += uint64(value)
		batch.Acknowledged = value
	case "running":
		counts.Running += uint64(value)
		batch.Running = value
	case "succeeded":
		counts.Succeeded += uint64(value)
		batch.Succeeded = value
	case "failed":
		counts.Failed += uint64(value)
		batch.Failed = value
	case "cancelled":
		counts.Cancelled += uint64(value)
		batch.Cancelled = value
	case "expired":
		counts.Expired += uint64(value)
		batch.Expired = value
	case "target-authority-revoked":
		counts.AuthorityRevoked += uint64(value)
		batch.AuthorityRevoked = value
	default:
		return false
	}
	return true
}
