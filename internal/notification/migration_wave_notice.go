package notification

import (
	"context"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/email/emailtmpl"
)

// migrationWaveSourceDetails describes a migration wave event from its notice:
// the counts when it was raised, never a serial number.
func (dispatcher *Dispatcher) migrationWaveSourceDetails(ctx context.Context, eventType EventType, recordID uuid.UUID) (notificationSourceDetails, error) {
	var kind, name string
	var wave uuid.UUID
	var newlyFailed, waiting, moved, failed int
	var raisedAt time.Time
	if err := dispatcher.pool.QueryRow(ctx, `SELECT n.kind,w.id,w.name,n.newly_failed,n.waiting_devices,n.moved_devices,n.failed_devices,n.raised_at
FROM mdm_migration_wave_notices n JOIN mdm_migration_waves w ON w.id=n.wave_id WHERE n.id=$1`, recordID).Scan(&kind, &wave, &name, &newlyFailed, &waiting, &moved, &failed, &raisedAt); err != nil || "mdm.migration-wave."+kind != string(eventType) {
		return notificationSourceDetails{}, ErrUnavailable
	}
	facts := []emailtmpl.Fact{{Label: "Wave", Value: name}}
	if eventType == MigrationWaveDevicesFailed {
		facts = append(facts, emailtmpl.Fact{Label: "Newly failed", Value: strconv.Itoa(newlyFailed)}, emailtmpl.Fact{Label: "Waiting", Value: strconv.Itoa(waiting)})
	}
	facts = append(facts,
		emailtmpl.Fact{Label: "Moved", Value: strconv.Itoa(moved)},
		emailtmpl.Fact{Label: "Failed", Value: strconv.Itoa(failed)},
		emailtmpl.Fact{Label: "Occurred", Value: emailtmpl.FormatAbsolute(raisedAt)})
	return notificationSourceDetails{Facts: facts, Link: consoleLink(dispatcher.publicOrigin, routeMigrationWave, wave.String())}, nil
}
