package command

import (
	"bytes"
	"context"
	"errors"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// LostModeErrorCode is Apple's answer to any other command while a device is in
// Lost Mode. Such a command is parked with a lost-mode alarm rather than failed
// or retried; an operator re-queues it after Lost Mode is disabled.
const LostModeErrorCode = 12078

// LostModeParkReason is the queue park_reason and alarm_kind for a 12078 park.
const LostModeParkReason = "lost-mode"

// Location retention bounds. The schema CHECK on mdm_device_locations holds the
// same bounds; configuration refuses anything outside them.
const (
	MinimumLocationRetention = time.Hour
	MaximumLocationRetention = 7 * 24 * time.Hour
	DefaultLocationRetention = MaximumLocationRetention
)

// locationKeys are DeviceLocation response keys that carry the fix. They are
// removed from every durable result copy and kept only in mdm_device_locations.
var locationKeys = []string{"Latitude", "Longitude", "HorizontalAccuracy", "VerticalAccuracy", "Altitude", "Speed", "Course", "Timestamp"}

// LocationFix is one DeviceLocation answer, held only inside the result
// transaction until it is written to its retention-bounded row.
type LocationFix struct {
	Latitude, Longitude                                           float64
	HorizontalAccuracy, VerticalAccuracy, Altitude, Speed, Course *float64
	ReportedAt                                                    *time.Time
}

// WithLocationRetention sets how long an acknowledged DeviceLocation fix is
// retained. A value outside the documented bounds is refused at configuration
// load; here it falls back to the default so a fix is never kept longer.
func (queue *PostgresQueue) WithLocationRetention(retention time.Duration) *PostgresQueue {
	if retention < MinimumLocationRetention || retention > MaximumLocationRetention {
		retention = DefaultLocationRetention
	}
	queue.locationRetention = retention
	return queue
}

// WithLocationRetentionSource makes each acknowledged DeviceLocation read its
// retention from source, the Owner's runtime setting, so a change applies to
// the next fix without a restart. A value outside the bounds falls back to the
// default, so a fix is never kept longer. The source reads through tx, the
// result transaction, so it never takes a second pool connection.
func (queue *PostgresQueue) WithLocationRetentionSource(source func(context.Context, pgx.Tx) time.Duration) *PostgresQueue {
	queue.locationRetentionSource = source
	return queue
}

func (queue *PostgresQueue) retention(ctx context.Context, tx pgx.Tx) time.Duration {
	retention := queue.locationRetention
	if queue.locationRetentionSource != nil {
		retention = queue.locationRetentionSource(ctx, tx)
	}
	if retention < MinimumLocationRetention || retention > MaximumLocationRetention {
		return DefaultLocationRetention
	}
	return retention
}

// RedactAndExtractLocationResult removes every coordinate key from a
// DeviceLocation result before any durable copy is written, and returns the fix
// only when Latitude and Longitude are present, finite and in range.
func RedactAndExtractLocationResult(raw []byte) ([]byte, *LocationFix) {
	if len(raw) == 0 || len(raw) > maximumResultsBytes {
		return unparseableResult(raw), nil
	}
	parsed, _, err := parseResultPlist(raw)
	if err != nil {
		return unparseableResult(raw), nil
	}
	fix := extractLocationFix(parsed)
	for _, key := range locationKeys {
		delete(parsed, key)
	}
	redacted := redactParsedResult(raw, parsed)
	for _, key := range locationKeys {
		if bytes.Contains(redacted, []byte("<key>"+key+"</key>")) {
			return unparseableResult(raw), fix
		}
	}
	return redacted, fix
}

func extractLocationFix(parsed map[string]any) *LocationFix {
	latitude, okLatitude := plistReal(parsed["Latitude"])
	longitude, okLongitude := plistReal(parsed["Longitude"])
	if !okLatitude || !okLongitude || latitude < -90 || latitude > 90 || longitude < -180 || longitude > 180 {
		return nil
	}
	fix := &LocationFix{Latitude: latitude, Longitude: longitude}
	optional := func(key string) *float64 {
		if value, ok := plistReal(parsed[key]); ok {
			return &value
		}
		return nil
	}
	fix.HorizontalAccuracy, fix.VerticalAccuracy = optional("HorizontalAccuracy"), optional("VerticalAccuracy")
	fix.Altitude, fix.Speed, fix.Course = optional("Altitude"), optional("Speed"), optional("Course")
	if value, ok := parsed["Timestamp"].(time.Time); ok && !value.IsZero() {
		reported := value.UTC()
		fix.ReportedAt = &reported
	}
	return fix
}

func plistReal(value any) (float64, bool) {
	var number float64
	switch typed := value.(type) {
	case float64:
		number = typed
	case int64:
		number = float64(typed)
	case uint64:
		number = float64(typed)
	default:
		return 0, false
	}
	if math.IsNaN(number) || math.IsInf(number, 0) {
		return 0, false
	}
	return number, true
}

// recordLocationFix replaces the enrolment's retained fix inside the result
// transaction. Only the last fix is kept, and it expires after the configured
// retention.
func recordLocationFix(ctx context.Context, tx pgx.Tx, enrolmentID, commandID pgtype.UUID, fix *LocationFix, now time.Time, retention time.Duration) error {
	if fix == nil {
		return nil
	}
	if _, err := tx.Exec(ctx, `DELETE FROM mdm_device_locations WHERE enrolment_id=$1`, enrolmentID); err != nil {
		return err
	}
	var reported any
	if fix.ReportedAt != nil {
		reported = *fix.ReportedAt
	}
	_, err := tx.Exec(ctx, `INSERT INTO mdm_device_locations(enrolment_id,command_id,latitude,longitude,horizontal_accuracy,vertical_accuracy,altitude,speed,course,reported_at,received_at,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
		enrolmentID, commandID, fix.Latitude, fix.Longitude, fix.HorizontalAccuracy, fix.VerticalAccuracy, fix.Altitude, fix.Speed, fix.Course, reported, now, now.Add(retention))
	return err
}

// lostModeRefusal reports whether an Error result carries 12078 anywhere in its
// ErrorChain.
func lostModeRefusal(status string, redacted []byte) bool {
	if status != "Error" || len(redacted) == 0 {
		return false
	}
	parsed, _, err := parseResultPlist(redacted)
	if err != nil {
		return false
	}
	chain, ok := parsed["ErrorChain"].([]any)
	if !ok {
		return false
	}
	for _, item := range chain {
		entry, ok := item.(map[string]any)
		if !ok {
			continue
		}
		switch code := entry["ErrorCode"].(type) {
		case uint64:
			if code == LostModeErrorCode {
				return true
			}
		case int64:
			if code == LostModeErrorCode {
				return true
			}
		}
	}
	return false
}

var errLostModePark = errors.New("lost-mode park did not transition the queue row")

// parkLostModeRefusal parks the refused command with its alarm in the result
// transaction. It never writes failed and never re-queues the command.
func parkLostModeRefusal(ctx context.Context, tx pgx.Tx, queueID pgtype.UUID, now time.Time) error {
	tag, err := tx.Exec(ctx, `UPDATE mdm_enrolment_queue AS q SET state='parked',parked_at=$2,park_reason=$3,updated_at=$2 FROM mdm_commands AS c WHERE q.id=$1 AND c.id=q.command_id AND q.state IN ('queued','in_flight') AND c.expires_at>$2`, queueID, now, LostModeParkReason)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		// A late duplicate for a row that already left the queue changes nothing.
		return nil
	}
	if tag.RowsAffected() != 1 {
		return errLostModePark
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_command_queue_alarms(queue_id,alarm_kind) VALUES($1,$2) ON CONFLICT (queue_id,alarm_kind) DO NOTHING`, queueID, LostModeParkReason); err != nil {
		return err
	}
	return recordCatalogueDeliveryFailureByQueueID(ctx, tx, fromPGUUID(queueID))
}
