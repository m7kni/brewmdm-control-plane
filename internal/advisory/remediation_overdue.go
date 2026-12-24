package advisory

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
	"github.com/m7kni/brewmdm-control-plane/internal/patchcompliance"
)

// remediationDeadlineCrossed reports whether a finding is overdue now that the
// previous overdue notification did not cover: one that was not open and
// overdue when that notification was raised. Both states are read with the
// deadlines, provider grades and findings of their own time, so a finding made
// overdue by a shorter deadline or a severity upgrade is a new breach although
// its recomputed deadline predates that notification. Findings that stay
// overdue are announced once and remain listed in the patch-compliance report.
func remediationDeadlineCrossed(ctx context.Context, tx pgx.Tx, now time.Time) (bool, error) {
	overdue, err := patchcompliance.LoadOverdue(ctx, tx, now)
	if err != nil || len(overdue.Findings) == 0 {
		return false, err
	}
	var previous *time.Time
	if err := tx.QueryRow(ctx, `SELECT max(created_at) FROM advisory_notification_events WHERE event_type = $1`, string(notification.VulnerabilityRemediationOverdue)).Scan(&previous); err != nil {
		return false, err
	}
	if previous == nil {
		return true, nil
	}
	announced, err := patchcompliance.LoadOverdue(ctx, tx, *previous)
	if err != nil {
		return false, err
	}
	covered := make(map[overdueDetection]bool, len(announced.Findings))
	for _, finding := range announced.Findings {
		covered[detectionOf(finding)] = true
	}
	for _, finding := range overdue.Findings {
		if !covered[detectionOf(finding)] {
			return true, nil
		}
	}
	return false, nil
}

// overdueDetection is one detection of a finding: a finding that resolved and
// was detected again is a different breach.
type overdueDetection struct {
	deviceID   uuid.UUID
	pkg        patchcompliance.Package
	advisoryID string
	detectedAt int64
}

func detectionOf(finding patchcompliance.OverdueFinding) overdueDetection {
	return overdueDetection{deviceID: finding.DeviceID, pkg: finding.Package, advisoryID: finding.AdvisoryID, detectedAt: finding.DetectedAt.UnixMicro()}
}
