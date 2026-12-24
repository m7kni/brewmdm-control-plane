package campaign

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"

	"github.com/m7kni/brewmdm-control-plane/internal/command"
)

// ScheduledInput is the work of a due schedule that names more devices than one
// operation may. Its operations end when the schedule's window closes.
type ScheduledInput struct {
	CreatorUserID                         string
	IdempotencyDigest, RequestFingerprint []byte
	Operation                             protocol.HomebrewPolicyOperationV1
	Target                                protocol.HomebrewPackageReferenceV1
	CaskUpgradePolicy                     *protocol.HomebrewCaskUpgradePolicyV1
	TargetEndpointIDs                     []string
	Group                                 *GroupProvenance
	ExpiresAt                             time.Time
}

// PrepareScheduledInTx takes every lock that a campaign of one stage needs and
// writes nothing. The caller has checked the creator's authority in tx, and must
// call the returned function in it. That function returns the campaign's id. If it
// fails it has written nothing, and tx can still settle the schedule. Refusals are
// the errors of the command package, as for a single operation.
func (store *Store) PrepareScheduledInTx(ctx context.Context, tx pgx.Tx, now time.Time, input ScheduledInput) (func() (uuid.UUID, error), error) {
	if !store.valid() || ctx == nil || tx == nil {
		return nil, ErrInvalid
	}
	ownerID, err := campaignUUID(input.CreatorUserID)
	if err != nil {
		return nil, ErrInvalid
	}
	targets, err := normalizeTargets(input.TargetEndpointIDs)
	if err != nil || (input.Group != nil && validateGroup(input.Group, len(targets)) != nil) {
		return nil, command.ErrConflict
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended(encode($1::bytea,'hex'),0))`, input.IdempotencyDigest); err != nil {
		return nil, ErrUnavailable
	}
	var fingerprint []byte
	var stored uuid.UUID
	err = tx.QueryRow(ctx, `SELECT request_fingerprint,campaign_id FROM operation_campaign_mutation_receipts
		WHERE idempotency_digest=$1 AND action='create'`, input.IdempotencyDigest).Scan(&fingerprint, &stored)
	if err == nil {
		if !bytes.Equal(fingerprint, input.RequestFingerprint) {
			return nil, command.ErrConflict
		}
		return func() (uuid.UUID, error) { return stored, nil }, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrUnavailable
	}
	if err := store.commands.LockMaterializationInTx(ctx, tx); err != nil {
		return nil, err
	}
	// Every target of the campaign must get work, so a Mac that no operation may
	// name is left out here, before the targets are frozen.
	targets, _, err = store.commands.LeaveOutLostKeyMacs(ctx, tx, targets)
	if err != nil {
		return nil, ErrUnavailable
	}
	if len(targets) == 0 {
		return nil, command.ErrConflict
	}
	// The same order as in create: policy_state before any target (#1417).
	var policySingleton bool
	if err := tx.QueryRow(ctx, `SELECT singleton FROM policy_state WHERE singleton FOR UPDATE`).Scan(&policySingleton); err != nil || !policySingleton {
		return nil, ErrUnavailable
	}
	stages, err := ResolveStages(uint64(len(targets)), []uint64{protocol.OperationCampaignV1StagedRatioBasisPointsDenominator})
	if err != nil {
		return nil, command.ErrConflict
	}
	campaignID := uuid.New()
	var children []func() (command.CreateResult, error)
	for chunk := range slices.Chunk(targets, int(protocol.OperationCommandOperationTargets)) { // #nosec G115 -- a small protocol constant.
		ids := make([]string, len(chunk))
		for index, id := range chunk {
			ids[index] = id.String()
		}
		idempotency, fingerprint := childDigests(campaignID, 1, uint64(len(children)+1), input.RequestFingerprint)
		persist, err := store.commands.PrepareMaterializationInTx(ctx, tx, now, command.MaterializeInput{
			CreatorUserID: input.CreatorUserID, IdempotencyDigest: idempotency, RequestFingerprint: fingerprint,
			Operation: input.Operation, Target: input.Target, CaskUpgradePolicy: input.CaskUpgradePolicy,
			TargetEndpointIDs: ids, ExpiresAt: input.ExpiresAt,
		})
		if err != nil {
			return nil, err
		}
		children = append(children, persist)
	}
	create := CreateInput{
		IdempotencyDigest: input.IdempotencyDigest, RequestFingerprint: input.RequestFingerprint,
		Operation: input.Operation, Target: input.Target, CaskUpgradePolicy: input.CaskUpgradePolicy,
	}
	return func() (uuid.UUID, error) {
		// The window can close between two operations. The savepoint takes back the
		// ones before it, so that no part of the campaign is left.
		err := pgx.BeginFunc(ctx, tx, func(pgx.Tx) error {
			if err := insertCampaign(ctx, tx, now, campaignID, ownerID, create, stages, targets, input.Group); err != nil {
				return err
			}
			for index, persist := range children {
				created, err := persist()
				if err != nil {
					return err
				}
				if err := insertChild(ctx, tx, now, campaignID, 1, uint64(index+1), created.Request.OperationID); err != nil { // #nosec G115 -- a slice index is not negative.
					return err
				}
			}
			return insertCreateReceipt(ctx, tx, now, campaignID, create)
		})
		return campaignID, err
	}, nil
}
