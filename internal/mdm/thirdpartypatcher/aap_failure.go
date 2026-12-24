package thirdpartypatcher

import (
	"context"
	"maps"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
)

// RolloutFailure is what a Mac answered when it refused an install: a known
// Apple error domain and the code, both nil when the Mac named no error, and a
// sentence of the server's own. The Mac's own text is never shown. At is when
// the server received that answer.
type RolloutFailure struct {
	Domain *string   `json:"domain"`
	Code   *string   `json:"code"`
	Reason string    `json:"reason"`
	At     time.Time `json:"at"`
}

// failureReasons are the rollout reasons that a refused install can stand behind,
// and whether that install was the definition files or App Auto-Patch itself.
var failureReasons = map[string]bool{
	"definitions-install-failed": true, "definitions-attempts-exhausted": true,
	"installer-install-failed": false, "installer-attempts-exhausted": false,
}

// InstallFailureReasons are the rollout reasons that say the last attempt the
// Mac answered failed. Only those in failureReasons can have its error.
func InstallFailureReasons() []string {
	return append(slices.Sorted(maps.Keys(failureReasons)), "installer-not-seen")
}

// showRolloutFailures adds the Mac's last error to each Mac whose rollout reason
// says that an install failed.
func showRolloutFailures(ctx context.Context, tx pgx.Tx, macs []AssignmentMac) error {
	reasons := make(map[string]string, len(macs))
	for _, mac := range macs {
		reasons[mac.EnrolmentID] = mac.RolloutReason
	}
	failures, err := ReadRolloutFailures(ctx, tx, reasons)
	if err != nil {
		return err
	}
	for i := range macs {
		macs[i].RolloutFailure = failures[macs[i].EnrolmentID]
	}
	return nil
}

// ReadRolloutFailures returns the last error of each Mac whose rollout reason
// says that an install failed, keyed by enrolment as reasons is. Only the newest
// assignment's attempts count, and only when the Mac's last answer to them was
// an error.
func ReadRolloutFailures(ctx context.Context, tx pgx.Tx, reasons map[string]string) (map[string]*RolloutFailure, error) {
	var ids []string
	var files []bool
	for id, reason := range reasons {
		if definitions, failed := failureReasons[reason]; failed {
			ids, files = append(ids, id), append(files, definitions)
		}
	}
	failures := make(map[string]*RolloutFailure, len(ids))
	if len(ids) == 0 {
		return failures, nil
	}
	rows, err := tx.Query(ctx, `SELECT e.id::text,answer.status,answer.raw_payload,answer.received_at
 FROM unnest($1::uuid[],$2::boolean[]) AS want(id,files)
 JOIN mdm_enrolments e ON e.id=want.id JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
 JOIN LATERAL (SELECT a.patcher_assignment_id,a.patcher_publication FROM mdm_enterprise_application_deliveries a
  WHERE a.enrolment_id=e.id AND a.patcher_generation=d.authentication_generation AND a.patcher_publication IS NOT NULL
   AND (a.definition_delivery_id IS NOT NULL)=want.files
  ORDER BY a.requested_at DESC,a.id DESC LIMIT 1) latest ON true
 JOIN LATERAL (SELECT q.state,r.status,r.raw_payload,r.received_at FROM mdm_enterprise_application_deliveries a
  JOIN mdm_commands c ON c.command_uuid=a.command_uuid
  JOIN mdm_enrolment_queue q ON q.command_id=c.id AND q.enrolment_id=a.enrolment_id AND q.state IN ('acknowledged','failed')
  JOIN mdm_command_results r ON r.queue_id=q.id AND r.command_id=q.command_id AND r.enrolment_id=q.enrolment_id
  WHERE a.enrolment_id=e.id AND a.patcher_generation=d.authentication_generation
   AND a.patcher_assignment_id=latest.patcher_assignment_id AND a.patcher_publication=latest.patcher_publication
   AND (a.definition_delivery_id IS NOT NULL)=want.files
  ORDER BY a.requested_at DESC,a.id DESC LIMIT 1) answer ON answer.state='failed'`, ids, files)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, status string
		var raw []byte
		var at time.Time
		if err := rows.Scan(&id, &status, &raw, &at); err != nil {
			return nil, err
		}
		failure := command.HistoryFailure(status, raw)
		failures[id] = &RolloutFailure{Domain: failure.Domain, Code: failure.Code, Reason: failure.Reason, At: at.UTC()}
	}
	return failures, rows.Err()
}
