package profiles

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

type FileVaultAnomalies struct {
	DeviceChannelID string   `json:"deviceChannelId"`
	HeldCount       int      `json:"heldCount"`
	AnomalyAuditIDs []string `json:"anomalyAuditIds"`
}

func (service *Service) FileVaultAnomalies(ctx context.Context, session auth.Session, enrolmentID string) (FileVaultAnomalies, error) {
	store, ok := service.store.(*PostgresStore)
	if !ok || !canonicalid.Valid(enrolmentID) {
		return FileVaultAnomalies{}, ErrInvalidDelivery
	}
	result := FileVaultAnomalies{AnomalyAuditIDs: []string{}}
	err := storepkg.WithTx(ctx, store.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := requireCapability(ctx, tx, session, authz.OperationsRead, false); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1 AND user_channel_id IS NULL`, uuid.MustParse(enrolmentID)).Scan(&result.DeviceChannelID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if err = tx.QueryRow(ctx, `SELECT count(*) FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1 AND state='held'`, result.DeviceChannelID).Scan(&result.HeldCount); err != nil {
			return err
		}
		subject := uuid.NewSHA1(uuid.NameSpaceURL, []byte("brewmdm:mdm-device:"+result.DeviceChannelID))
		rows, err := tx.Query(ctx, `SELECT a.id FROM audit_events a WHERE a.subject_id=$1 AND a.event_type='mdm.filevault.escrow-anomaly' AND NOT EXISTS(SELECT 1 FROM audit_events r WHERE r.subject_id=$1 AND r.event_type='mdm.filevault.anomaly-resolved' AND r.data->>'anomalyAuditId'=a.id::text) ORDER BY a.occurred_at,a.id`, subject)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			if err = rows.Scan(&id); err != nil {
				return err
			}
			result.AnomalyAuditIDs = append(result.AnomalyAuditIDs, id.String())
		}
		return rows.Err()
	})
	return result, err
}
