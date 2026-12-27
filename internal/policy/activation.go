// Package policy owns policy authoring, encrypted signing-root custody, and
// authenticated per-device policy delivery.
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
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/policydb"
)

func (service *Service) Activate(ctx context.Context, request ActivationRequest) (ActivationReceipt, error) {
	if service == nil || service.pool == nil || service.keys == nil || service.appender == nil || ctx == nil || !request.authenticated() || len(request.idempotencyDigest) != sha256.Size || len(request.requestFingerprint) != sha256.Size || (len(request.input.canonical) == 0 && !request.input.upgradeSafetyOnly) {
		return ActivationReceipt{}, ErrPolicyUnavailable
	}
	if request.expectedRevision > uint64(math.MaxInt64-1) {
		return ActivationReceipt{}, ErrActivationConflict
	}
	var result ActivationReceipt
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var err error
		result, err = service.ActivateInTx(ctx, tx, request)
		return err
	})
	if err != nil {
		switch {
		case errors.Is(err, ErrActivationForbidden):
			return ActivationReceipt{}, ErrActivationForbidden
		case errors.Is(err, ErrActivationConflict):
			return ActivationReceipt{}, ErrActivationConflict
		case errors.Is(err, ErrActivationInvalid):
			return ActivationReceipt{}, ErrActivationInvalid
		default:
			return ActivationReceipt{}, ErrPolicyUnavailable
		}
	}
	return result, nil
}

// lockSessionOwnerAuthority checks routine browser activation with a live
// administrative session. The serving composition requires startup-bound OIDC.
func lockSessionOwnerAuthority(ctx context.Context, tx pgx.Tx, queries *policydb.Queries, ownerUserID, sessionID uuid.UUID) (uuid.UUID, time.Time, error) {
	instanceRow, err := queries.LockPolicyInstance(ctx)
	if err != nil {
		return uuid.Nil, time.Time{}, ErrPolicyUnavailable
	}
	instanceID, _, err := policyInstance(instanceRow)
	if err != nil {
		return uuid.Nil, time.Time{}, err
	}
	authority, err := queries.LockPolicyOwnerAuthority(ctx, policydb.LockPolicyOwnerAuthorityParams{SessionID: pgconv.UUID(sessionID), UserID: pgconv.UUID(ownerUserID)})
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, time.Time{}, ErrActivationForbidden
	}
	if err != nil || !authority.FreshAt.Valid || !authority.IdleExpiresAt.Valid || !authority.AbsoluteExpiresAt.Valid {
		return uuid.Nil, time.Time{}, ErrPolicyUnavailable
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return uuid.Nil, time.Time{}, ErrPolicyUnavailable
	}
	if !policyTimestampAfter(authority.IdleExpiresAt, now) || !policyTimestampAfter(authority.AbsoluteExpiresAt, now) || authority.FreshAt.InfinityModifier != pgtype.Finite {
		return uuid.Nil, time.Time{}, ErrActivationForbidden
	}
	// Check every assignment and the identity bound to this exact session.
	if err := auth.RequireNativeAdministrativeSession(ctx, tx, ownerUserID, sessionID, now); err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return uuid.Nil, time.Time{}, ErrActivationForbidden
		}
		return uuid.Nil, time.Time{}, ErrPolicyUnavailable
	}
	return instanceID, now, nil
}

// publishFleetTx is the transaction-scoped publish half. It never decides
// authority; callers lock and check it in the same transaction first. A nil
// expected revision publishes over the locked current baseline.
func (service *Service) publishFleetTx(ctx context.Context, tx pgx.Tx, queries *policydb.Queries, instanceID uuid.UUID, now time.Time, ownerUserID, apiTokenID, policyID, sessionID uuid.UUID, idempotencyDigest, requestFingerprint []byte, expected *int64, input AuthoringInput) (ActivationReceipt, error) {
	var result ActivationReceipt
	requireUpgradeProof := func() error {
		if !input.upgradeSafetyOnly {
			return nil
		}
		var err error
		if agent := auth.ReadActor(ctx, ownerUserID.String(), ""); sessionID == uuid.Nil && agent.AgentGrant != nil {
			err = auth.RequireActorAdministrative(ctx, tx, agent, now, auth.StepUp)
		} else {
			err = auth.RequireFreshOIDCAdministrativeSession(ctx, tx, ownerUserID, sessionID, now)
		}
		if err != nil {
			return ErrActivationForbidden
		}
		return nil
	}
	state, err := LockStateForUpdate(ctx, tx)
	if err != nil || state.CurrentBaselineRevision < 0 || state.ActiveSigningEpoch < 0 {
		return ActivationReceipt{}, publishFailure(err)
	}
	if stored, err := queries.GetPolicyActivationReceipt(ctx, idempotencyDigest); err == nil {
		if !bytes.Equal(stored.RequestFingerprint, requestFingerprint) || !stored.PolicyID.Valid || (policyID != uuid.Nil && uuid.UUID(stored.PolicyID.Bytes) != policyID) || stored.Revision <= 0 || !stored.ActivatedByOwnerUserID.Valid || !stored.ActivatedAt.Valid {
			return ActivationReceipt{}, ErrActivationConflict
		}
		if err := requireUpgradeProof(); err != nil {
			return ActivationReceipt{}, err
		}
		result = ActivationReceipt{
			Status: ActivationStatusReplayed, PolicyID: uuid.UUID(stored.PolicyID.Bytes).String(), Revision: uint64(stored.Revision),
			ActivatedAt: stored.ActivatedAt.Time.UTC(), ActivatedByOwnerUserID: uuid.UUID(stored.ActivatedByOwnerUserID.Bytes).String(),
		}
		return result, nil
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return ActivationReceipt{}, publishFailure(err)
	}
	if (expected != nil && state.CurrentBaselineRevision != *expected) || state.CurrentBaselineRevision == math.MaxInt64 {
		return ActivationReceipt{}, ErrActivationConflict
	}
	if input.upgradeSafetyOnly {
		resolved, err := upgradeSafetyAuthoringAtRevision(ctx, queries, state.CurrentBaselineRevision, input.upgradeSafetyIntent)
		if err != nil {
			return ActivationReceipt{}, err
		}
		if err := requireUpgradeProof(); err != nil {
			return ActivationReceipt{}, err
		}
		input = resolved
	}
	root, err := service.activeSigningRoot(ctx, queries, instanceID, state.ActiveSigningEpoch, now)
	if err != nil {
		return ActivationReceipt{}, err
	}
	if root.Epoch == 0 || root.Epoch > math.MaxInt64 {
		return ActivationReceipt{}, ErrPolicyUnavailable
	}
	signingEpoch := int64(root.Epoch)
	privateKey, err := openSigningRoot(ctx, service.keys, instanceID, root)
	if err != nil {
		return ActivationReceipt{}, ErrPolicyUnavailable
	}

	var latestRevision int64
	if err := tx.QueryRow(ctx, `SELECT COALESCE(max(revision),0) FROM policy_baselines`).Scan(&latestRevision); err != nil || latestRevision == math.MaxInt64 {
		return ActivationReceipt{}, publishFailure(err)
	}
	revision := latestRevision + 1
	if revision <= 0 {
		return ActivationReceipt{}, ErrPolicyUnavailable
	}
	if policyID == uuid.Nil {
		policyID, err = uuid.NewRandom()
		if err != nil {
			return ActivationReceipt{}, ErrPolicyUnavailable
		}
	}
	canonical := append([]byte(nil), input.canonical...)
	canonicalDigest := sha256.Sum256(canonical)
	baseline := policydb.PolicyBaseline{
		ID: pgconv.UUID(policyID), Revision: revision, ActivatedByOwnerUserID: pgconv.UUID(ownerUserID),
		ActivatedAt: pgconv.Timestamptz(now.UTC()), SigningEpoch: signingEpoch, CanonicalPayload: canonical,
		CanonicalPayloadDigest: append([]byte(nil), canonicalDigest[:]...),
	}
	if err := queries.InsertPolicyBaseline(ctx, policydb.InsertPolicyBaselineParams(baseline)); err != nil {
		return ActivationReceipt{}, publishFailure(err)
	}
	if err := publishTapTrustTerms(ctx, queries, input, state.CurrentBaselineRevision, revision); err != nil {
		return ActivationReceipt{}, err
	}
	input.upgradeSafetyIntent, err = publishUpgradeSafetyIntent(ctx, tx, input, state.CurrentBaselineRevision, revision)
	if err != nil {
		return ActivationReceipt{}, err
	}
	if err := service.publishVersionCeilings(ctx, tx, input, instanceID, baseline, root, privateKey, now, state.CurrentBaselineRevision); err != nil {
		return ActivationReceipt{}, err
	}
	if contact := input.payload.AdministratorContact; contact != nil {
		if err := queries.InsertPolicyAdministratorContact(ctx, policydb.InsertPolicyAdministratorContactParams{BaselineRevision: revision, Email: contact.Email}); err != nil {
			return ActivationReceipt{}, ErrPolicyUnavailable
		}
	}
	rows, err := queries.AdvancePolicyBaselineRevision(ctx, policydb.AdvancePolicyBaselineRevisionParams{Revision: revision, ExpectedRevision: state.CurrentBaselineRevision})
	if err != nil || rows != 1 {
		return ActivationReceipt{}, publishFailure(err)
	}
	if err := prunePublishedUpgradeRequirements(ctx, tx, queries, revision); err != nil {
		return ActivationReceipt{}, err
	}
	if err := service.preissueFleetPolicies(ctx, tx, queries, instanceID, baseline, policySigner{root: root, key: privateKey}, now); err != nil {
		return ActivationReceipt{}, err
	}
	entry, err := activationAuditEntry(ownerUserID, policyID, apiTokenID)
	if err != nil {
		return ActivationReceipt{}, ErrPolicyUnavailable
	}
	if err := service.appender.Append(ctx, tx, entry); err != nil {
		return ActivationReceipt{}, publishFailure(err)
	}
	if err := queries.InsertPolicyActivationReceipt(ctx, policydb.InsertPolicyActivationReceiptParams{
		IdempotencyDigest: idempotencyDigest, RequestFingerprint: requestFingerprint,
		PolicyID: pgconv.UUID(policyID), Revision: revision, ActivatedByOwnerUserID: pgconv.UUID(ownerUserID), ActivatedAt: pgconv.Timestamptz(now.UTC()),
	}); err != nil {
		return ActivationReceipt{}, publishFailure(err)
	}
	result = ActivationReceipt{
		Status: ActivationStatusActivated, PolicyID: policyID.String(), Revision: uint64(revision), // #nosec G115 -- revision is positive and bounded by the MaxInt64 guard above.
		ActivatedAt: now.UTC(), ActivatedByOwnerUserID: ownerUserID.String(),
	}
	return result, nil
}

// ErrPublishConflict reports a concurrent-write abort (serialisation failure,
// deadlock, lock timeout or unique collision) inside publication. Browser
// activation keeps mapping it to ErrPolicyUnavailable; apply reports a
// retryable conflict.
var ErrPublishConflict = errors.New("policy publication conflicted with a concurrent write")

func publishFailure(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "40001", "40P01", "55P03", "23505":
			return ErrPublishConflict
		}
	}
	return ErrPolicyUnavailable
}

func activationAuditEntry(ownerUserID, policyID, apiTokenID uuid.UUID) (audit.Entry, error) {
	if apiTokenID == uuid.Nil {
		return audit.NewPolicyActivated(ownerUserID.String(), policyID.String())
	}
	return audit.NewPolicyActivatedByAPIToken(ownerUserID.String(), policyID.String(), apiTokenID.String())
}

// ActivateInTx retains browser session authority and publishes in the caller's
// transaction. It never commits; associated ownership records commit together.
func (service *Service) ActivateInTx(ctx context.Context, tx pgx.Tx, request ActivationRequest) (ActivationReceipt, error) {
	if service == nil || service.pool == nil || service.keys == nil || service.appender == nil || ctx == nil || !request.authenticated() || len(request.idempotencyDigest) != sha256.Size || len(request.requestFingerprint) != sha256.Size || (len(request.input.canonical) == 0 && !request.input.upgradeSafetyOnly) {
		return ActivationReceipt{}, ErrPolicyUnavailable
	}
	if request.expectedRevision > uint64(math.MaxInt64-1) {
		return ActivationReceipt{}, ErrActivationConflict
	}
	if tx == nil {
		return ActivationReceipt{}, ErrPolicyUnavailable
	}
	expectedRevision := int64(request.expectedRevision)
	queries := policydb.New(tx)
	instanceID, now, err := lockActivationAuthority(ctx, tx, queries, request)
	if err != nil {
		return ActivationReceipt{}, err
	}
	receipt, err := service.publishFleetTx(ctx, tx, queries, instanceID, now, request.ownerUserID, uuid.Nil, request.policyID, request.sessionID, request.idempotencyDigest, request.requestFingerprint, &expectedRevision, request.input)
	return receipt, recordAgentActivation(ctx, tx, request, receipt, err)
}

// lockActivationAuthority takes the browser session authority, or, for an
// admitted agent grant, the live grant and its issuer.
func lockActivationAuthority(ctx context.Context, tx pgx.Tx, queries *policydb.Queries, request ActivationRequest) (uuid.UUID, time.Time, error) {
	if request.agent == nil {
		return lockSessionOwnerAuthority(ctx, tx, queries, request.ownerUserID, request.sessionID)
	}
	return lockAgentOwnerAuthority(ctx, tx, queries, request.ownerUserID, *request.agent)
}

// lockAgentOwnerAuthority is the agent half of the same authority: the exact
// admitted use is rechecked (revocation, expiry, active Owner or Admin
// holding the route capability and policy.activate), and the issuer still has
// the native credential every activation requires. The instance lock comes
// first, as in the browser half.
func lockAgentOwnerAuthority(ctx context.Context, tx pgx.Tx, queries *policydb.Queries, ownerUserID uuid.UUID, agent auth.Session) (uuid.UUID, time.Time, error) {
	instanceRow, err := queries.LockPolicyInstance(ctx)
	if err != nil {
		return uuid.Nil, time.Time{}, ErrPolicyUnavailable
	}
	instanceID, _, err := policyInstance(instanceRow)
	if err != nil {
		return uuid.Nil, time.Time{}, err
	}
	if agent.AgentGrant == nil || agent.UserID != ownerUserID.String() {
		return uuid.Nil, time.Time{}, ErrActivationForbidden
	}
	if err := auth.RequireAgentGrant(ctx, tx, agent, agent.AgentGrant.Capability, true, authz.PolicyActivate); err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return uuid.Nil, time.Time{}, ErrActivationForbidden
		}
		return uuid.Nil, time.Time{}, ErrPolicyUnavailable
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return uuid.Nil, time.Time{}, ErrPolicyUnavailable
	}
	return instanceID, now, nil
}

// recordAgentActivation links a newly signed revision to the admitted use. A
// replay created nothing, so it links nothing.
func recordAgentActivation(ctx context.Context, tx pgx.Tx, request ActivationRequest, receipt ActivationReceipt, publishErr error) error {
	if publishErr != nil || request.agent == nil || receipt.Status != ActivationStatusActivated {
		return publishErr
	}
	if err := auth.RecordAgentResource(ctx, tx, receipt.PolicyID); err != nil {
		return ErrPolicyUnavailable
	}
	return nil
}
