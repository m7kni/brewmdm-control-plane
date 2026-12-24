package notification

import (
	"context"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/email/emailtmpl"
	"github.com/m7kni/brewmdm-control-plane/internal/patchcompliance"
)

// remediationOverdueSourceDetails reads the overdue findings as they stood at
// the event's time, with the reading that raised it, however late the delivery
// runs. The message names counts and deadlines only.
func (dispatcher *Dispatcher) remediationOverdueSourceDetails(ctx context.Context, recordID uuid.UUID) (notificationSourceDetails, error) {
	tx, err := dispatcher.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return notificationSourceDetails{}, ErrUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var sourceEvent string
	var raisedAt, completedAt time.Time
	if err := tx.QueryRow(ctx, `SELECT event.event_type, event.created_at, refresh.completed_at
		FROM advisory_notification_events event JOIN advisory_refreshes refresh ON refresh.id = event.refresh_id
		WHERE event.id = $1`, recordID).Scan(&sourceEvent, &raisedAt, &completedAt); err != nil || sourceEvent != string(VulnerabilityRemediationOverdue) {
		return notificationSourceDetails{}, ErrUnavailable
	}
	overdue, err := patchcompliance.LoadOverdue(ctx, tx, raisedAt)
	if err != nil {
		return notificationSourceDetails{}, ErrUnavailable
	}
	counts := map[string]int64{}
	devices := map[uuid.UUID]bool{}
	for _, finding := range overdue.Findings {
		counts[finding.Severity]++
		devices[finding.DeviceID] = true
	}
	// The event is raised only for a breach, so no overdue finding at its time
	// means the transitions behind it have aged out, not that nothing was overdue.
	retained := len(overdue.Findings) > 0
	total, affected := "No longer retained", "No longer retained"
	if retained {
		total, affected = strconv.Itoa(len(overdue.Findings)), strconv.Itoa(len(devices))
	}
	facts := []emailtmpl.Fact{
		{Label: "Refresh completed", Value: emailtmpl.FormatAbsolute(completedAt)},
		{Label: "Overdue findings", Value: total},
		{Label: "Devices with overdue findings", Value: affected},
	}
	for _, severity := range []string{patchcompliance.SeverityCritical, patchcompliance.SeverityHigh, patchcompliance.SeverityMedium, patchcompliance.SeverityLow} {
		days, _ := overdue.Deadlines.Days(severity)
		value := strconv.FormatInt(days, 10) + " days"
		if retained {
			value += ", " + strconv.FormatInt(counts[severity], 10) + " overdue"
		}
		facts = append(facts, emailtmpl.Fact{Label: severityLabel(severity) + " deadline", Value: value})
	}
	return notificationSourceDetails{Facts: facts, Link: consoleLink(dispatcher.publicOrigin, routeReports) + "?type=patch-compliance"}, nil
}

func severityLabel(severity string) string {
	switch severity {
	case patchcompliance.SeverityCritical:
		return "Critical"
	case patchcompliance.SeverityHigh:
		return "High"
	case patchcompliance.SeverityMedium:
		return "Medium"
	default:
		return "Low"
	}
}
