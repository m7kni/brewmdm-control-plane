package filevault

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

var ErrAnomalyNotOpen = errors.New("FileVault anomaly is not open")
var ErrHeldCountChanged = errors.New("FileVault held count changed")

type AnomalyResolution struct {
	HeldCount int `json:"heldCount"`
	OpenCount int `json:"openCount"`
	Shredded  int `json:"shredded"`
}

// ResolveAnomaly re-proves the exact browser session or Owner grant in the
// mutation transaction. Confirmation counts are checked after taking the
// device status lock, not against a stale browser read.
func ResolveAnomaly(ctx context.Context, pool *pgxpool.Pool, device string, anomaly, owner, session uuid.UUID, confirmHeld int, now time.Time) (AnomalyResolution, error) {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return AnomalyResolution{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	delegated := session == uuid.Nil
	if delegated {
		err = auth.RequireAgentOperation(ctx, tx, owner, "", false)
	} else {
		err = auth.RequireFreshNativeAdministrativeSession(ctx, tx, owner, session, now)
	}
	if err != nil {
		return AnomalyResolution{}, err
	}
	result, err := resolveAnomalyTx(ctx, tx, device, anomaly, owner, confirmHeld, now)
	if err != nil {
		return AnomalyResolution{}, err
	}
	if delegated {
		if err := auth.RequireAgentOperation(ctx, tx, owner, "", false); err != nil {
			return AnomalyResolution{}, err
		}
	}
	return result, tx.Commit(ctx)
}

func resolveAnomalyTx(ctx context.Context, tx pgx.Tx, device string, anomaly, owner uuid.UUID, confirmHeld int, now time.Time) (AnomalyResolution, error) {
	var result AnomalyResolution
	if device == "" || anomaly == uuid.Nil || owner == uuid.Nil || confirmHeld < 0 {
		return result, ErrAnomalyNotOpen
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "filevault-prk:"+device); err != nil {
		return result, err
	}
	var current uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT COALESCE(current_escrow_id,'00000000-0000-0000-0000-000000000000'::uuid) FROM mdm_filevault_status WHERE device_channel_id=$1 FOR UPDATE`, device).Scan(&current); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return result, ErrAnomalyNotOpen
		}
		return result, err
	}
	subject := fileVaultDeviceSubject(device)
	var exists bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM audit_events a WHERE a.id=$1 AND a.subject_id=$2 AND a.event_type='mdm.filevault.escrow-anomaly' AND NOT EXISTS(SELECT 1 FROM audit_events r WHERE r.subject_id=$2 AND r.event_type='mdm.filevault.anomaly-resolved' AND r.data->>'anomalyAuditId'=a.id::text))`, anomaly, subject).Scan(&exists)
	if err != nil {
		return result, err
	}
	if !exists {
		return result, ErrAnomalyNotOpen
	}
	err = tx.QueryRow(ctx, `SELECT count(*) FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1 AND state='held'`, device).Scan(&result.HeldCount)
	if err != nil {
		return result, err
	}
	if result.HeldCount != confirmHeld {
		return result, ErrHeldCountChanged
	}
	var event uuid.UUID
	if err = tx.QueryRow(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES('mdm.filevault.anomaly-resolved',$1,$2,$3,$4::jsonb) RETURNING id`, owner, subject, now, fmt.Sprintf(`{"schemaVersion":1,"anomalyAuditId":%q}`, anomaly.String())).Scan(&event); err != nil {
		return result, err
	}
	if err = audit.LinkAgentEvent(ctx, tx, event); err != nil {
		return result, err
	}
	err = tx.QueryRow(ctx, `SELECT count(*) FROM audit_events a WHERE a.subject_id=$1 AND a.event_type='mdm.filevault.escrow-anomaly' AND NOT EXISTS(SELECT 1 FROM audit_events r WHERE r.subject_id=$1 AND r.event_type='mdm.filevault.anomaly-resolved' AND r.data->>'anomalyAuditId'=a.id::text)`, subject).Scan(&result.OpenCount)
	if err != nil {
		return result, err
	}
	if result.OpenCount != 0 {
		return result, nil
	}
	rows, err := tx.Query(ctx, `DELETE FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1 AND state='held' RETURNING prk_generation`, device)
	if err != nil {
		return result, err
	}
	var generations []int64
	for rows.Next() {
		var n int64
		if err = rows.Scan(&n); err != nil {
			break
		}
		generations = append(generations, n)
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return result, err
	}
	for _, n := range generations {
		if err = tx.QueryRow(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES('mdm.filevault.prk-shredded',$1,$2,$3,$4::jsonb) RETURNING id`, owner, subject, now, fmt.Sprintf(`{"schemaVersion":1,"prkGeneration":%d,"reason":"anomaly_resolved"}`, n)).Scan(&event); err != nil {
			return result, err
		}
		if err = audit.LinkAgentEvent(ctx, tx, event); err != nil {
			return result, err
		}
		result.Shredded++
	}
	// Recompute from the surviving enrolment, profile, device facts, custody
	// and capacity latch; neither the pre-resolution status nor a key alone is
	// proof of recoverability.
	verdict, err := ReadVerdict(ctx, tx, device, now)
	if err != nil {
		return result, err
	}
	_, err = tx.Exec(ctx, `UPDATE mdm_filevault_status SET anomaly_open=false,state=$2,updated_at=$3 WHERE device_channel_id=$1`, device, verdict.State, now)
	return result, err
}
