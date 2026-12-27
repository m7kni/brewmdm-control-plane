package policy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/policydb"
)

func (service *Service) ActivateScoped(ctx context.Context, scoped ScopedActivationRequest) (ActivationReceipt, error) {
	request := scoped.activation
	if service == nil || service.pool == nil || service.keys == nil || service.appender == nil || ctx == nil || !request.authenticated() || len(request.idempotencyDigest) != sha256.Size || len(request.requestFingerprint) != sha256.Size || len(request.input.canonical) == 0 {
		return ActivationReceipt{}, ErrPolicyUnavailable
	}
	var result ActivationReceipt
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var err error
		result, err = service.ActivateScopedInTx(ctx, tx, scoped)
		return err
	})
	if err != nil {
		var conflict *SelectorConflictError
		switch {
		case errors.As(err, &conflict):
			return ActivationReceipt{}, conflict
		case errors.Is(err, ErrActivationForbidden):
			return ActivationReceipt{}, ErrActivationForbidden
		case errors.Is(err, ErrActivationConflict), errors.Is(err, ErrActivationInvalid):
			return ActivationReceipt{}, err
		default:
			return ActivationReceipt{}, ErrPolicyUnavailable
		}
	}
	return result, nil
}

// publishScopedTx is the transaction-scoped scoped publish half; callers decide
// authority in the same transaction before calling it.
func (service *Service) publishScopedTx(ctx context.Context, tx pgx.Tx, queries *policydb.Queries, instanceID uuid.UUID, now time.Time, ownerUserID, apiTokenID uuid.UUID, idempotencyDigest, requestFingerprint []byte, selector Selector, input AuthoringInput) (ActivationReceipt, error) {
	var result ActivationReceipt
	state, err := LockStateForUpdate(ctx, tx)
	if err != nil || state.ActiveSigningEpoch < 0 {
		return ActivationReceipt{}, publishFailure(err)
	}
	if stored, err := queries.GetPolicyActivationReceipt(ctx, idempotencyDigest); err == nil {
		if !bytes.Equal(stored.RequestFingerprint, requestFingerprint) || !stored.PolicyID.Valid || stored.Revision <= 0 || !stored.ActivatedByOwnerUserID.Valid || !stored.ActivatedAt.Valid {
			return ActivationReceipt{}, ErrActivationConflict
		}
		result = ActivationReceipt{Status: ActivationStatusReplayed, PolicyID: uuid.UUID(stored.PolicyID.Bytes).String(), Revision: uint64(stored.Revision), ActivatedAt: stored.ActivatedAt.Time.UTC(), ActivatedByOwnerUserID: uuid.UUID(stored.ActivatedByOwnerUserID.Bytes).String()}
		return result, nil
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return ActivationReceipt{}, publishFailure(err)
	}
	if input.upgradeSafetyIntent != nil {
		return ActivationReceipt{}, ErrActivationInvalid // the authored member is fleet-only
	}
	if selector.Kind == SelectorGroup {
		if selector.GroupRevision > math.MaxInt64 {
			return ActivationReceipt{}, ErrActivationInvalid
		}
		groupRevision := int64(selector.GroupRevision) // #nosec G115 -- bounded immediately above.
		var validGroup bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM device_group_revisions AS revision_record JOIN device_group_brewfile_priorities AS group_priority ON group_priority.group_id=revision_record.group_id WHERE revision_record.group_id=$1 AND revision_record.revision=$2 AND group_priority.priority=$3)`, selector.GroupID, groupRevision, selector.GroupPriority).Scan(&validGroup); err != nil || !validGroup {
			return ActivationReceipt{}, ErrActivationInvalid
		}
		if conflict, err := findGroupSelectorConflict(ctx, tx, selector); err != nil {
			return ActivationReceipt{}, err
		} else if conflict != nil {
			return ActivationReceipt{}, conflict
		}
	} else {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM managed_endpoints WHERE id=$1 AND status='active')`, selector.DeviceID).Scan(&exists); err != nil || !exists {
			return ActivationReceipt{}, ErrActivationInvalid
		}
	}
	root, err := service.activeSigningRoot(ctx, queries, instanceID, state.ActiveSigningEpoch, now)
	if err != nil {
		return ActivationReceipt{}, err
	}
	if root.Epoch == 0 || root.Epoch > math.MaxInt64 {
		return ActivationReceipt{}, ErrPolicyUnavailable
	}
	var latest int64
	if err := tx.QueryRow(ctx, `SELECT COALESCE(max(revision),0) FROM policy_baselines`).Scan(&latest); err != nil || latest == math.MaxInt64 {
		return ActivationReceipt{}, publishFailure(err)
	}
	revision := latest + 1
	if revision <= 0 {
		return ActivationReceipt{}, ErrPolicyUnavailable
	}
	policyID, err := uuid.NewRandom()
	if err != nil {
		return ActivationReceipt{}, ErrPolicyUnavailable
	}
	canonical := append([]byte(nil), input.canonical...)
	digest := sha256.Sum256(canonical)
	baseline := policydb.PolicyBaseline{ID: pgconv.UUID(policyID), Revision: revision, ActivatedByOwnerUserID: pgconv.UUID(ownerUserID), ActivatedAt: pgconv.Timestamptz(now.UTC()), SigningEpoch: int64(root.Epoch), CanonicalPayload: canonical, CanonicalPayloadDigest: digest[:]}
	if err := queries.InsertPolicyBaseline(ctx, policydb.InsertPolicyBaselineParams(baseline)); err != nil {
		return ActivationReceipt{}, publishFailure(err)
	}
	if err := publishTapTrustTerms(ctx, queries, input, state.CurrentBaselineRevision, revision); err != nil {
		return ActivationReceipt{}, err
	}
	if err := service.publishVersionCeilings(ctx, tx, input, instanceID, baseline, root, nil, now, state.CurrentBaselineRevision); err != nil {
		return ActivationReceipt{}, err
	}
	if selector.Kind == SelectorDevice {
		_, err = tx.Exec(ctx, `INSERT INTO policy_scoped_activations(baseline_revision,selector_kind,endpoint_id,activated_at) VALUES($1,'device',$2,$3)`, revision, selector.DeviceID, now)
	} else {
		groupRevision := int64(selector.GroupRevision) // #nosec G115 -- NewScopedActivationRequest bounds group revisions to MaxInt64.
		_, err = tx.Exec(ctx, `INSERT INTO policy_scoped_activations(baseline_revision,selector_kind,group_id,group_revision,group_priority,activated_at) VALUES($1,'group',$2,$3,$4,$5)`, revision, selector.GroupID, groupRevision, selector.GroupPriority, now)
	}
	if err != nil {
		return ActivationReceipt{}, publishFailure(err)
	}
	if err := prunePublishedUpgradeRequirements(ctx, tx, queries, state.CurrentBaselineRevision); err != nil {
		return ActivationReceipt{}, err
	}
	if err := queries.InsertPolicyActivationReceipt(ctx, policydb.InsertPolicyActivationReceiptParams{IdempotencyDigest: idempotencyDigest, RequestFingerprint: requestFingerprint, PolicyID: pgconv.UUID(policyID), Revision: revision, ActivatedByOwnerUserID: pgconv.UUID(ownerUserID), ActivatedAt: pgconv.Timestamptz(now.UTC())}); err != nil {
		return ActivationReceipt{}, publishFailure(err)
	}
	entry, err := activationAuditEntry(ownerUserID, policyID, apiTokenID)
	if err != nil {
		return ActivationReceipt{}, ErrPolicyUnavailable
	}
	if err := service.appender.Append(ctx, tx, entry); err != nil {
		return ActivationReceipt{}, publishFailure(err)
	}
	result = ActivationReceipt{Status: ActivationStatusActivated, PolicyID: policyID.String(), Revision: uint64(revision), ActivatedAt: now.UTC(), ActivatedByOwnerUserID: ownerUserID.String()} // #nosec G115 -- revision is positive and bounded by the MaxInt64 guard above.
	return result, nil
}

func findGroupSelectorConflict(ctx context.Context, tx pgx.Tx, selector Selector) (*SelectorConflictError, error) {
	if selector.GroupRevision > math.MaxInt64 {
		return nil, ErrPolicyUnavailable
	}
	groupRevision := int64(selector.GroupRevision) // #nosec G115 -- bounded immediately above.
	var deviceID, firstName, otherID, otherName string
	err := tx.QueryRow(ctx, `
		WITH latest AS (
		  SELECT DISTINCT ON (group_id) group_id, group_revision, group_priority
		  FROM policy_scoped_activations WHERE selector_kind='group'
		  ORDER BY group_id, baseline_revision DESC
		)
		SELECT candidate.endpoint_id::text, candidate_group.name, other.group_id::text, other_group.name
		FROM device_groups AS candidate_group
		JOIN device_group_memberships AS candidate ON candidate.group_id=candidate_group.id AND candidate.revision=$3
		JOIN latest AS other ON other.group_priority=$2 AND other.group_id<>$1
		JOIN device_groups AS other_group ON other_group.id=other.group_id
		JOIN device_group_memberships AS matched ON matched.group_id=other.group_id AND matched.revision=other.group_revision AND matched.endpoint_id=candidate.endpoint_id
		WHERE candidate_group.id=$1 ORDER BY candidate.endpoint_id, other.group_id LIMIT 1`, selector.GroupID, selector.GroupPriority, groupRevision).Scan(&deviceID, &firstName, &otherID, &otherName)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, ErrPolicyUnavailable
	}
	return &SelectorConflictError{DeviceID: deviceID, FirstGroupID: selector.GroupID, FirstGroupName: firstName, SecondGroupID: otherID, SecondGroupName: otherName}, nil
}

// ActivateScopedInTx retains browser session authority and publishes in the caller's
// transaction. It never commits; associated ownership records commit together.
func (service *Service) ActivateScopedInTx(ctx context.Context, tx pgx.Tx, scoped ScopedActivationRequest) (ActivationReceipt, error) {
	request := scoped.activation
	if service == nil || service.pool == nil || service.keys == nil || service.appender == nil || ctx == nil || !request.authenticated() || len(request.idempotencyDigest) != sha256.Size || len(request.requestFingerprint) != sha256.Size || len(request.input.canonical) == 0 {
		return ActivationReceipt{}, ErrPolicyUnavailable
	}
	if tx == nil {
		return ActivationReceipt{}, ErrPolicyUnavailable
	}
	queries := policydb.New(tx)
	instanceID, now, err := lockActivationAuthority(ctx, tx, queries, request)
	if err != nil {
		return ActivationReceipt{}, err
	}
	receipt, err := service.publishScopedTx(ctx, tx, queries, instanceID, now, request.ownerUserID, uuid.Nil, request.idempotencyDigest, request.requestFingerprint, scoped.selector, request.input)
	return receipt, recordAgentActivation(ctx, tx, request, receipt, err)
}
