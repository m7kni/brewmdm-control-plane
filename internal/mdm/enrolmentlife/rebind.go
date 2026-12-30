package enrolmentlife

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

func requireRebindAuthority(ctx context.Context, tx pgx.Tx, r IssueRequest, enrolment uuid.UUID) error {
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return ErrUnavailable
	}
	err = auth.RequireFreshOIDCAdministrativeSession(ctx, tx, r.OwnerUserID, r.SessionID, now)
	if err == nil {
		err = auth.RequireTargetedSessionCapability(ctx, tx, r.OwnerUserID, r.SessionID, now, authz.IdentityManage, true, devicescope.Target{Kind: devicescope.TargetEnrolment, ID: enrolment})
	}
	if errors.Is(err, auth.ErrSessionUnavailable) || errors.Is(err, auth.ErrOwnerSessionUnavailable) || errors.Is(err, auth.ErrOwnerSessionForbidden) {
		return ErrForbidden
	}
	if err != nil {
		return ErrUnavailable
	}
	return nil
}

// ApproveRebind approves one refusal for the exact enrolment the operator saw.
// The immutable request ID is also the replay key. A retry never extends expiry.
func (s *Service) ApproveRebind(ctx context.Context, r IssueRequest, enrolment, id uuid.UUID) error {
	if s == nil || s.config.Pool == nil || s.config.Audit == nil {
		return ErrUnavailable
	}
	if _, agent := auth.AdmittedAgent(ctx); agent || r.SessionID == uuid.Nil || r.OwnerUserID == uuid.Nil {
		return ErrForbidden
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	tx, err := s.config.Pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return ErrUnavailable
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if err = requireRebindAuthority(ctx, tx, r, enrolment); err != nil {
		return err
	}
	var channel string
	var signer []byte
	err = tx.QueryRow(ctx, `SELECT device_channel_id,certificate_sha256 FROM mdm_enrolment_rebind_requests WHERE id=$1 AND enrolment_id=$2`, id, enrolment).Scan(&channel, &signer)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrConflict
	}
	if err != nil {
		return ErrUnavailable
	}
	if err = mdmboundary.LockEnrolmentChange(ctx, tx, channel); err != nil {
		return ErrUnavailable
	}
	if _, err = mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{DeviceChannelIDs: []string{channel}, CertificateSHA256: [][]byte{signer}, RequireIssuedIdentity: true}); err != nil {
		return ErrUnavailable
	}
	target, err := mdmboundary.ReadEnrolmentReturn(ctx, tx, channel, signer)
	if err != nil {
		return ErrUnavailable
	}
	if !target.NeedsApproval || target.Enrolment != enrolment {
		return ErrConflict
	}
	matches, err := mdmboundary.MatchesAttestedUDID(ctx, tx, signer, channel)
	if err != nil {
		return ErrUnavailable
	}
	hold, err := mdmboundary.ReadDeviceChannelHold(ctx, tx, channel)
	if err != nil {
		return ErrUnavailable
	}
	if !matches || hold.Held {
		return ErrConflict
	}
	var approved bool
	err = tx.QueryRow(ctx, `SELECT approved_at IS NOT NULL FROM mdm_enrolment_rebind_requests
 WHERE id=$1 AND enrolment_id=$2 AND device_channel_id=$3 AND certificate_sha256=$4
 AND authentication_generation IS NOT DISTINCT FROM $5::uuid AND retirement_id IS NOT DISTINCT FROM $6::uuid
 AND consumed_at IS NULL AND expires_at=$7 AND expires_at>clock_timestamp() FOR UPDATE`, id, enrolment, channel, signer, target.Generation, target.Retirement, target.ExpiresAt).Scan(&approved)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrConflict
	}
	if err != nil {
		return ErrUnavailable
	}
	if err = requireRebindAuthority(ctx, tx, r, enrolment); err != nil {
		return err
	}
	if approved {
		return nil
	}
	var at time.Time
	err = tx.QueryRow(ctx, `UPDATE mdm_enrolment_rebind_requests SET approved_by=$2,approved_at=clock_timestamp()
 WHERE id=$1 AND approved_at IS NULL AND consumed_at IS NULL AND expires_at>clock_timestamp() RETURNING approved_at`, id, r.OwnerUserID).Scan(&at)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrConflict
	}
	if err != nil {
		return ErrUnavailable
	}
	entry, err := audit.NewMDMRebindRequest(audit.MDMEnrolmentRebindApproved, r.OwnerUserID, enrolment, id, [32]byte{}, at.UTC())
	if err != nil || s.config.Audit.Append(ctx, tx, entry) != nil {
		return ErrUnavailable
	}
	if err = requireRebindAuthority(ctx, tx, r, enrolment); err != nil {
		return err
	}
	if err = tx.Commit(ctx); err != nil {
		return ErrUnavailable
	}
	return nil
}
