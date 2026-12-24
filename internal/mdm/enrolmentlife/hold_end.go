package enrolmentlife

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

// HoldEndRequest names the issued profile whose refused identity is waiting
// on a first-enrolment hold that the Owner ends early.
type HoldEndRequest struct {
	IssueRequest
	IssuanceID uuid.UUID
}

// HoldEndReceipt is the immutable outcome of one Owner ending a
// first-enrolment hold early.
type HoldEndReceipt struct {
	HoldEndID          uuid.UUID `json:"holdEndId"`
	EndedByOwnerUserID uuid.UUID `json:"endedByOwnerUserId"`
	EndedAt            time.Time `json:"endedAt"`
	TargetIssuanceID   uuid.UUID `json:"targetIssuanceId"`
	IdentityCount      int       `json:"identityCount"`
	PublicState        string    `json:"publicState"`
}

func (r HoldEndReceipt) Valid() bool {
	return r.HoldEndID != uuid.Nil && r.EndedByOwnerUserID != uuid.Nil && r.TargetIssuanceID != uuid.Nil && !r.EndedAt.IsZero() && r.EndedAt.Location() == time.UTC && r.IdentityCount >= 1 && r.IdentityCount <= 1024 && r.PublicState == "ended"
}

// HoldEndDigests separates the hold-end idempotency and request namespaces
// from issuance, retirement and release.
func HoldEndDigests(key string, issuance uuid.UUID) ([32]byte, [32]byte) {
	domain := "brewmdm.mdm-device-channel-hold-end"
	return sha256.Sum256([]byte(domain + ".idempotency/v1\x00" + key)), sha256.Sum256([]byte(domain + ".request/v1\x00" + issuance.String()))
}

// EndFirstEnrolmentHold ends early the 15-minute hold that refused the target
// issuance's identity on a channel with no enrolment yet (#2884). It revokes the identities whose live associations hold
// the channel: their install never reached TokenUpdate, and the next
// Authenticate from another lineage would supersede them anyway. The refused
// identity, which is not revoked, may then Authenticate. Only the hold the
// Add a device retry time reports qualifies; a hold on an enrolled channel
// is ended by CheckOut, release or retirement, and ADE channels are refused.
// Like release it is routine Owner authority, not step-up (#1550).
func (s *Service) EndFirstEnrolmentHold(ctx context.Context, r HoldEndRequest) (HoldEndReceipt, error) {
	if s == nil || s.config.Pool == nil || s.config.Audit == nil {
		return HoldEndReceipt{}, ErrUnavailable
	}
	if r.IssuanceID == uuid.Nil {
		return HoldEndReceipt{}, ErrConflict
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	tx, err := s.config.Pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return HoldEndReceipt{}, ErrUnavailable
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err = requireLifecycleAuthority(ctx, tx, r.IssueRequest, holdEndAgentOperation); err != nil {
		return HoldEndReceipt{}, err
	}
	if err = lockKey(ctx, tx, "brewmdm.mdm-device-channel-hold-end/v1:", r.IdempotencyDigest); err != nil {
		return HoldEndReceipt{}, ErrUnavailable
	}
	now, err := requireLifecycleAuthority(ctx, tx, r.IssueRequest, holdEndAgentOperation)
	if err != nil {
		return HoldEndReceipt{}, err
	}
	receipt, found, err := readHoldEnd(ctx, tx, r)
	if err != nil || found {
		return receipt, err
	}
	channel, err := refusedFirstEnrolmentChannel(ctx, tx, r.IssuanceID, now)
	if err != nil {
		return HoldEndReceipt{}, ErrUnavailable
	}
	if channel == "" {
		return HoldEndReceipt{}, ErrConflict
	}
	// The same lock prefix Authenticate, TokenUpdate and CheckOut take.
	if _, err = mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{DeviceChannelIDs: []string{channel}}); err != nil {
		return HoldEndReceipt{}, ErrUnavailable
	}
	if now, err = requireLifecycleAuthority(ctx, tx, r.IssueRequest, holdEndAgentOperation); err != nil {
		return HoldEndReceipt{}, err
	}
	reselected, err := refusedFirstEnrolmentChannel(ctx, tx, r.IssuanceID, now)
	if err != nil {
		return HoldEndReceipt{}, ErrUnavailable
	}
	if reselected != channel {
		return HoldEndReceipt{}, ErrConflict
	}
	hold, err := mdmboundary.ReadDeviceChannelHold(ctx, tx, channel)
	if err != nil {
		return HoldEndReceipt{}, ErrUnavailable
	}
	if !hold.Held || hold.Enrolment != uuid.Nil || hold.Until == nil {
		return HoldEndReceipt{}, ErrConflict
	}
	var adeOwned bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_certificate_auth_associations association
    JOIN mdm_issued_profile_identities issued USING(certificate_sha256)
    JOIN mdm_ade_profile_provenance provenance USING(challenge_sha256)
    WHERE association.device_channel_id=$1)`, channel).Scan(&adeOwned); err != nil {
		return HoldEndReceipt{}, ErrUnavailable
	}
	if adeOwned {
		return HoldEndReceipt{}, ErrConflict
	}
	holdEndID, err := uuid.NewRandom()
	if err != nil {
		return HoldEndReceipt{}, ErrUnavailable
	}
	// Revoke exactly the live identities associated with the channel, the
	// ones ReadDeviceChannelHold counts. Their associations stay for the next
	// Authenticate to replace, as it does after the hold lapses.
	result, err := tx.Exec(ctx, `UPDATE mdm_scep_identities identity SET revoked_at=$2
WHERE identity.revoked_at IS NULL AND identity.expires_at>clock_timestamp()
  AND EXISTS(SELECT 1 FROM mdm_certificate_auth_associations association
    WHERE association.device_channel_id=$1 AND association.certificate_sha256=identity.certificate_sha256)`, channel, now)
	if err != nil {
		return HoldEndReceipt{}, ErrUnavailable
	}
	count := int(result.RowsAffected())
	receipt = HoldEndReceipt{HoldEndID: holdEndID, EndedByOwnerUserID: r.OwnerUserID, EndedAt: now, TargetIssuanceID: r.IssuanceID, IdentityCount: count, PublicState: "ended"}
	if !receipt.Valid() {
		return HoldEndReceipt{}, ErrUnavailable
	}
	if after, err := mdmboundary.ReadDeviceChannelHold(ctx, tx, channel); err != nil || after.Held {
		return HoldEndReceipt{}, ErrUnavailable
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_device_channel_hold_end_receipts(id,idempotency_digest,actor_user_id,request_fingerprint,target_issuance_id,device_channel_id,ended_at,identity_count) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, receipt.HoldEndID, r.IdempotencyDigest[:], r.OwnerUserID, r.RequestFingerprint[:], r.IssuanceID, channel, now, count); err != nil {
		return HoldEndReceipt{}, ErrUnavailable
	}
	entry, err := audit.NewMDMEnrolmentFirstHoldEnded(r.OwnerUserID, receipt.HoldEndID, audit.MDMFirstHoldEndData{SchemaVersion: 1, TargetIssuanceID: r.IssuanceID, IdentityCount: count, EndedAt: now})
	if err != nil || s.config.Audit.Append(ctx, tx, entry) != nil {
		return HoldEndReceipt{}, ErrUnavailable
	}
	if _, err = requireLifecycleAuthority(ctx, tx, r.IssueRequest, holdEndAgentOperation); err != nil {
		return HoldEndReceipt{}, err
	}
	if ctx.Err() != nil {
		return HoldEndReceipt{}, ErrUnavailable
	}
	if err = tx.Commit(ctx); err != nil {
		return HoldEndReceipt{}, ErrUnavailable
	}
	return receipt, nil
}

func readHoldEnd(ctx context.Context, tx pgx.Tx, r HoldEndRequest) (HoldEndReceipt, bool, error) {
	var receipt HoldEndReceipt
	var fingerprint []byte
	err := tx.QueryRow(ctx, `SELECT id,actor_user_id,request_fingerprint,target_issuance_id,ended_at,identity_count FROM mdm_device_channel_hold_end_receipts WHERE idempotency_digest=$1`, r.IdempotencyDigest[:]).Scan(&receipt.HoldEndID, &receipt.EndedByOwnerUserID, &fingerprint, &receipt.TargetIssuanceID, &receipt.EndedAt, &receipt.IdentityCount)
	if errors.Is(err, pgx.ErrNoRows) {
		return HoldEndReceipt{}, false, nil
	}
	if err != nil {
		return HoldEndReceipt{}, false, ErrUnavailable
	}
	if receipt.EndedByOwnerUserID != r.OwnerUserID || receipt.TargetIssuanceID != r.IssuanceID || len(fingerprint) != 32 || [32]byte(fingerprint) != r.RequestFingerprint {
		return HoldEndReceipt{}, false, ErrConflict
	}
	receipt.EndedAt = receipt.EndedAt.UTC()
	receipt.PublicState = "ended"
	if !receipt.Valid() {
		return HoldEndReceipt{}, false, ErrUnavailable
	}
	return receipt, true, nil
}
