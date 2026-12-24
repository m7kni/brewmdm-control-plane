package deviceread

import (
	"context"
	"errors"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/timezone"
)

// TimeZoneAtEnrolment is the outcome of the default time zone sent for the
// current enrolment (#4536), never the zone the device uses now.
type TimeZoneAtEnrolment struct {
	TimeZone string `json:"timeZone"`
	// State is pending, accepted, refused or unknown.
	State string `json:"state"`
	// Reason explains a refusal, and is null otherwise.
	Reason *string `json:"reason"`
}

func readTimeZoneAtEnrolment(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (*TimeZoneAtEnrolment, error) {
	var result TimeZoneAtEnrolment
	var status string
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT z.time_zone,
 CASE WHEN q.state IN ('queued','in_flight') AND c.expires_at>statement_timestamp() THEN 'pending'
  WHEN q.state='acknowledged' THEN 'accepted' WHEN q.state='failed' THEN 'refused' ELSE 'unknown' END,
 COALESCE(r.status,''),r.raw_payload
 FROM mdm_enrolment_time_zones z
 JOIN mdm_enrolments e ON e.id=z.enrolment_id
 JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.authentication_generation=z.authentication_generation
 LEFT JOIN mdm_enrolment_queue q ON q.id=z.queue_id
 LEFT JOIN mdm_commands c ON c.id=q.command_id
 LEFT JOIN mdm_command_results r ON r.queue_id=q.id AND r.enrolment_id=q.enrolment_id AND r.command_id=q.command_id
 WHERE z.enrolment_id=$1 AND z.time_zone IS NOT NULL`, enrolment).Scan(&result.TimeZone, &result.State, &status, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	switch {
	case result.State == "accepted" && !command.SettingAccepted(raw, timezone.Item):
		// The device answered the command but not for this setting.
		result.State = "unknown"
	case result.State == "refused":
		reason := command.HistoryFailure(status, raw).Reason
		if !strings.Contains(reason, command.AutomaticTimeRestriction) {
			reason += " The " + command.AutomaticTimeRestriction + " can cause this."
		}
		result.Reason = &reason
	}
	return &result, nil
}
