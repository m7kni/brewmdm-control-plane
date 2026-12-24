package maintenance

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
)

// WithADESync declares whether this process composes the scheduled ADE
// device sync. Health reports the ADE domain only when it does: a disabled
// scheduler is not an incomplete or unknown schedule.
func (service *HealthService) WithADESync(enabled bool) *HealthService {
	if service != nil {
		service.adeSyncEnabled = enabled
	}
	return service
}

// ADETokenStored reports whether an Automated Device Enrolment server token is
// configured, by the same row the scheduled sync's health reads. It says nothing
// about the token's expiry, which the credential alarms own.
func ADETokenStored(ctx context.Context, pool *pgxpool.Pool) (bool, error) {
	if ctx == nil || pool == nil {
		return false, ErrUnavailable
	}
	var stored bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mdm_instance_credentials WHERE credential_kind='ade-token' AND server_uuid IS NOT NULL)`).Scan(&stored); err != nil {
		return false, ErrUnavailable
	}
	return stored, nil
}

// adeSyncHealth extends the existing authorised health projection only for the
// currently configured ADE server, never historical servers. Stored identity
// is used only to select display evidence, not as authenticated token custody.
// An enabled scheduler is due from token configuration until its first
// admission; a due time left unadmitted past the registry grace (custody,
// conversion or metadata failure, or a stopped tick) is reported overdue.
func adeSyncHealth(ctx context.Context, tx pgx.Tx, now time.Time) (HealthDomain, bool, error) {
	grace, err := adminapi.ADESyncOverdueGraceV1()
	if err != nil {
		return HealthDomain{}, false, ErrUnavailable
	}
	var configuredAt time.Time
	var next, started, completed *time.Time
	var succeeded *bool
	err = tx.QueryRow(ctx, `SELECT c.updated_at,s.next_due_at,r.started_at,r.completed_at,r.succeeded
 FROM mdm_instance_credentials c
 LEFT JOIN mdm_ade_sync_schedule s ON s.server_id=c.server_uuid
 LEFT JOIN mdm_ade_scheduled_syncs r ON r.id=s.run_id
 WHERE c.credential_kind='ade-token' AND c.server_uuid IS NOT NULL`).Scan(&configuredAt, &next, &started, &completed, &succeeded)
	if errors.Is(err, pgx.ErrNoRows) {
		return HealthDomain{}, false, nil
	}
	if err != nil {
		return HealthDomain{}, false, ErrUnavailable
	}
	due := configuredAt
	if next != nil {
		due = *next
	}
	out := HealthDomain{Domain: "ade_device_sync", ReceiptState: "absent", CursorState: "scheduled", LeaseState: "none", DueState: "scheduled", LastErrorClass: "none", BacklogState: "unknown"}
	switch {
	case !now.Before(due.Add(grace)):
		out.DueState = "overdue"
	case !now.Before(due):
		out.DueState = "due"
	}
	if completed != nil {
		out.ReceiptState = "recorded"
		out.LastCompletedAt = completed
		out.BacklogState = "not-indicated"
		if succeeded != nil && !*succeeded {
			out.LastErrorClass = "task-failed"
			out.LastErrorAt = completed
			out.BacklogState = "possible"
		}
	} else if started != nil {
		// There is no renewable lease here: an admission is consumed before I/O.
		// A missing completion remains visible rather than claiming success.
		out.CursorState = "run-attached"
		if !now.Before(due) {
			out.LastErrorClass = "run-interrupted"
			out.LastErrorAt = started
		}
	}
	return out, true, nil
}
