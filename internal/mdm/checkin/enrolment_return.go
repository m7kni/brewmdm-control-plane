package checkin

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

// Run after the hold check and before changing the generation. Only refusal
// commits here. Consumption rolls back with any later Authenticate failure.
func authoriseEnrolmentReturn(ctx context.Context, tx pgx.Tx, channel string, certificate [32]byte) error {
	target, err := mdmboundary.ReadEnrolmentReturn(ctx, tx, channel, certificate[:])
	if err != nil || !target.NeedsApproval {
		return err
	}
	var id uuid.UUID
	var at time.Time
	err = tx.QueryRow(ctx, `UPDATE mdm_enrolment_rebind_requests SET consumed_at=clock_timestamp()
 WHERE enrolment_id=$1 AND device_channel_id=$2 AND authentication_generation IS NOT DISTINCT FROM $3::uuid
 AND retirement_id IS NOT DISTINCT FROM $4::uuid AND certificate_sha256=$5 AND expires_at=$6
 AND approved_at IS NOT NULL AND consumed_at IS NULL AND expires_at>clock_timestamp() RETURNING id,consumed_at`, target.Enrolment, channel, target.Generation, target.Retirement, certificate[:], target.ExpiresAt).Scan(&id, &at)
	event := audit.MDMEnrolmentRebindConsumed
	if errors.Is(err, pgx.ErrNoRows) {
		event = audit.MDMEnrolmentRebindRefused
		err = tx.QueryRow(ctx, `INSERT INTO mdm_enrolment_rebind_requests(id,enrolment_id,device_channel_id,authentication_generation,retirement_id,certificate_sha256,refused_at,expires_at)
 VALUES(gen_random_uuid(),$1,$2,$3,$4,$5,clock_timestamp(),$6) ON CONFLICT DO NOTHING RETURNING id,refused_at`, target.Enrolment, channel, target.Generation, target.Retirement, certificate[:], target.ExpiresAt).Scan(&id, &at)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrChannelRebindRefused
		}
	} else {
		certificate = [32]byte{}
	}
	if err != nil {
		return err
	}
	entry, err := audit.NewMDMRebindRequest(event, uuid.Nil, target.Enrolment, id, certificate, at.UTC())
	if err != nil {
		return err
	}
	if err = audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
		return err
	}
	if event == audit.MDMEnrolmentRebindConsumed {
		return nil
	}
	if err = tx.Commit(ctx); err != nil {
		return err
	}
	return ErrChannelRebindRefused
}
