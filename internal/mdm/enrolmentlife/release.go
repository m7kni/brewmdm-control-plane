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
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
)

// ReleaseRequest names the device-channel enrolment whose channel the Owner
// releases for re-enrolment.
type ReleaseRequest struct {
	IssueRequest
	EnrolmentID uuid.UUID
}

// ReleaseReceipt is the immutable outcome of one Owner channel release.
type ReleaseReceipt struct {
	ReleaseID             uuid.UUID `json:"releaseId"`
	ReleasedByOwnerUserID uuid.UUID `json:"releasedByOwnerUserId"`
	ReleasedAt            time.Time `json:"releasedAt"`
	TargetEnrolmentID     uuid.UUID `json:"targetEnrolmentId"`
	EnrolmentCount        int       `json:"enrolmentCount"`
	PublicState           string    `json:"publicState"`
}

func (r ReleaseReceipt) Valid() bool {
	return r.ReleaseID != uuid.Nil && r.ReleasedByOwnerUserID != uuid.Nil && r.TargetEnrolmentID != uuid.Nil && !r.ReleasedAt.IsZero() && r.ReleasedAt.Location() == time.UTC && r.EnrolmentCount >= 1 && r.EnrolmentCount <= 1024 && r.PublicState == "released"
}

// ReleaseDigests separates the release idempotency and request namespaces
// from issuance and retirement.
func ReleaseDigests(key string, target uuid.UUID) ([32]byte, [32]byte) {
	domain := "brewmdm.mdm-device-channel-release"
	return sha256.Sum256([]byte(domain + ".idempotency/v1\x00" + key)), sha256.Sum256([]byte(domain + ".request/v1\x00" + target.String()))
}

// Release checks out every held (not checked-out) enrolment on the target's
// device channel, disabling it, so
// that a re-enrolment from another profile lineage (a profile removed while
// offline, an erased Mac) may Authenticate. Unlike retirement it writes no
// tombstone and revokes no identity or lineage; the next Authenticate clears
// the queue and associations as usual. ADE channels belong to the ADE
// lifecycle owner and are refused.
func (s *Service) Release(ctx context.Context, r ReleaseRequest) (ReleaseReceipt, error) {
	if s == nil || s.config.Pool == nil || s.config.Audit == nil {
		return ReleaseReceipt{}, ErrUnavailable
	}
	if r.EnrolmentID == uuid.Nil {
		return ReleaseReceipt{}, ErrConflict
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	tx, err := s.config.Pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return ReleaseReceipt{}, ErrUnavailable
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err = requireLifecycleAuthority(ctx, tx, r.IssueRequest, releaseAgentOperation); err != nil {
		return ReleaseReceipt{}, err
	}
	if err = lockKey(ctx, tx, "brewmdm.mdm-device-channel-release/v1:", r.IdempotencyDigest); err != nil {
		return ReleaseReceipt{}, ErrUnavailable
	}
	if _, err = requireLifecycleAuthority(ctx, tx, r.IssueRequest, releaseAgentOperation); err != nil {
		return ReleaseReceipt{}, err
	}
	receipt, found, err := readRelease(ctx, tx, r)
	if err != nil {
		return ReleaseReceipt{}, err
	}
	if found {
		if _, err = requireLifecycleAuthority(ctx, tx, r.IssueRequest, releaseAgentOperation); err != nil {
			return ReleaseReceipt{}, err
		}
		return receipt, nil
	}
	if r.ReceiptOnly {
		return ReleaseReceipt{}, ErrConflict
	}
	channel, err := retirementTarget(ctx, tx, r.EnrolmentID)
	if err != nil {
		return ReleaseReceipt{}, err
	}
	// The same lock prefix Authenticate, TokenUpdate and CheckOut take.
	if err := mdmboundary.LockEnrolmentChange(ctx, tx, channel); err != nil {
		return ReleaseReceipt{}, ErrUnavailable
	}
	scope, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{DeviceChannelIDs: []string{channel}})
	if err != nil {
		return ReleaseReceipt{}, ErrUnavailable
	}
	reselected, err := retirementTarget(ctx, tx, r.EnrolmentID)
	if err != nil {
		return ReleaseReceipt{}, err
	}
	if reselected != channel {
		return ReleaseReceipt{}, ErrConflict
	}
	if err = mdmboundary.RequireActiveDeviceChannel(ctx, tx, channel); err != nil {
		return ReleaseReceipt{}, classifyRetirement(err)
	}
	var adeOwned, targetHeld bool
	var held int
	if err = tx.QueryRow(ctx, `SELECT
  EXISTS(SELECT 1 FROM mdm_certificate_auth_associations association
    JOIN mdm_issued_profile_identities issued USING(certificate_sha256)
    JOIN mdm_ade_profile_provenance provenance USING(challenge_sha256)
    WHERE association.device_channel_id=$1),
  EXISTS(SELECT 1 FROM mdm_enrolments WHERE id=$2 AND device_channel_id=$1 AND NOT checked_out),
  (SELECT count(*) FROM mdm_enrolments WHERE device_channel_id=$1 AND NOT checked_out)`, channel, r.EnrolmentID).Scan(&adeOwned, &targetHeld, &held); err != nil {
		return ReleaseReceipt{}, ErrUnavailable
	}
	if adeOwned || !targetHeld || held < 1 || held > 1024 {
		return ReleaseReceipt{}, ErrConflict
	}
	now, err := requireLifecycleAuthority(ctx, tx, r.IssueRequest, releaseAgentOperation)
	if err != nil {
		return ReleaseReceipt{}, err
	}
	releaseID, err := uuid.NewRandom()
	if err != nil {
		return ReleaseReceipt{}, ErrUnavailable
	}
	receipt = ReleaseReceipt{ReleaseID: releaseID, ReleasedByOwnerUserID: r.OwnerUserID, ReleasedAt: now, TargetEnrolmentID: r.EnrolmentID, EnrolmentCount: held, PublicState: "released"}
	if !receipt.Valid() {
		return ReleaseReceipt{}, ErrUnavailable
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_device_channel_release_receipts(id,idempotency_digest,actor_user_id,request_fingerprint,target_enrolment_id,device_channel_id,released_at,enrolment_count) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, receipt.ReleaseID, r.IdempotencyDigest[:], r.OwnerUserID, r.RequestFingerprint[:], r.EnrolmentID, channel, now, held); err != nil {
		return ReleaseReceipt{}, ErrUnavailable
	}
	result, err := tx.Exec(ctx, `UPDATE mdm_enrolments SET enabled=false,checked_out=true,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL,updated_at=$2 WHERE device_channel_id=$1 AND NOT checked_out`, channel, now)
	if err != nil || result.RowsAffected() != int64(held) {
		return ReleaseReceipt{}, ErrUnavailable
	}
	if err = declarative.InvalidateCheckedOutLayerProfilesTx(ctx, tx, scope, r.EnrolmentID); err != nil {
		return ReleaseReceipt{}, ErrUnavailable
	}
	entry, err := audit.NewMDMEnrolmentChannelReleased(r.OwnerUserID, receipt.ReleaseID, audit.MDMChannelReleaseData{SchemaVersion: 1, TargetEnrolmentID: r.EnrolmentID, EnrolmentCount: held, ReleasedAt: now})
	if err != nil || s.config.Audit.Append(ctx, tx, entry) != nil {
		return ReleaseReceipt{}, ErrUnavailable
	}
	if _, err = requireLifecycleAuthority(ctx, tx, r.IssueRequest, releaseAgentOperation); err != nil {
		return ReleaseReceipt{}, err
	}
	if ctx.Err() != nil {
		return ReleaseReceipt{}, ErrUnavailable
	}
	if err = tx.Commit(ctx); err != nil {
		return ReleaseReceipt{}, ErrUnavailable
	}
	return receipt, nil
}

func readRelease(ctx context.Context, tx pgx.Tx, r ReleaseRequest) (ReleaseReceipt, bool, error) {
	var receipt ReleaseReceipt
	var fingerprint []byte
	err := tx.QueryRow(ctx, `SELECT id,actor_user_id,request_fingerprint,target_enrolment_id,released_at,enrolment_count FROM mdm_device_channel_release_receipts WHERE idempotency_digest=$1`, r.IdempotencyDigest[:]).Scan(&receipt.ReleaseID, &receipt.ReleasedByOwnerUserID, &fingerprint, &receipt.TargetEnrolmentID, &receipt.ReleasedAt, &receipt.EnrolmentCount)
	if errors.Is(err, pgx.ErrNoRows) {
		return receipt, false, nil
	}
	if err != nil {
		return ReleaseReceipt{}, false, ErrUnavailable
	}
	if receipt.ReleasedByOwnerUserID != r.OwnerUserID || receipt.TargetEnrolmentID != r.EnrolmentID || len(fingerprint) != 32 || [32]byte(fingerprint) != r.RequestFingerprint {
		return ReleaseReceipt{}, false, ErrConflict
	}
	receipt.ReleasedAt = receipt.ReleasedAt.UTC()
	receipt.PublicState = "released"
	if !receipt.Valid() {
		return ReleaseReceipt{}, false, ErrUnavailable
	}
	return receipt, true, nil
}
