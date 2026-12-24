package outbox

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"time"
)

//go:embed notification-limits.v1.json
var notificationLimitsJSON []byte

// NotificationLimits are the delivery bounds for notification sinks.
// notification-limits.v1.json is their only source.
type NotificationLimits struct {
	// MaximumAttempts is how many times one delivery is tried before it is
	// dead-lettered.
	MaximumAttempts int
	// RetryBase is the delay after the first failed attempt; each further
	// failure doubles it up to RetryMaximum.
	RetryBase    time.Duration
	RetryMaximum time.Duration
	// PauseAfterFailedDeliveries and PauseAfter pause a sink only after
	// sustained failure: this many deliveries in a row dead-lettered, the first
	// at least PauseAfter ago. An owner resumes it.
	PauseAfterFailedDeliveries int
	PauseAfter                 time.Duration
	// FleetDeliveriesPerMinute is how many deliveries routine events may be
	// admitted in one minute, across every sink. AlarmReservePerMinute is kept
	// above it for alarms, and SecurityReservePerMinute above both for security
	// events, so a lower class never uses a higher class's reserve.
	FleetDeliveriesPerMinute int
	AlarmReservePerMinute    int
	SecurityReservePerMinute int
}

// NotificationLimitsV1 reads the embedded limits file strictly.
func NotificationLimitsV1() (NotificationLimits, error) {
	return parseNotificationLimits(notificationLimitsJSON)
}

func parseNotificationLimits(raw []byte) (NotificationLimits, error) {
	var file struct {
		MaximumAttempts            int `json:"maximumAttempts"`
		RetryBaseSeconds           int `json:"retryBaseSeconds"`
		RetryMaximumSeconds        int `json:"retryMaximumSeconds"`
		PauseAfterFailedDeliveries int `json:"pauseAfterFailedDeliveries"`
		PauseAfterSeconds          int `json:"pauseAfterSeconds"`
		FleetDeliveriesPerMinute   int `json:"fleetDeliveriesPerMinute"`
		AlarmReservePerMinute      int `json:"alarmReservePerMinute"`
		SecurityReservePerMinute   int `json:"securityReservePerMinute"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&file); err != nil || decoder.More() {
		return NotificationLimits{}, errors.New("invalid notification limits")
	}
	if file.MaximumAttempts < 1 || file.RetryBaseSeconds < 1 || file.RetryMaximumSeconds < file.RetryBaseSeconds || file.PauseAfterFailedDeliveries < 1 || file.PauseAfterSeconds < 1 {
		return NotificationLimits{}, errors.New("invalid notification limits")
	}
	if file.FleetDeliveriesPerMinute < 1 || file.AlarmReservePerMinute < 1 || file.SecurityReservePerMinute < 1 {
		return NotificationLimits{}, errors.New("invalid notification limits")
	}
	return NotificationLimits{
		MaximumAttempts:            file.MaximumAttempts,
		RetryBase:                  time.Duration(file.RetryBaseSeconds) * time.Second,
		RetryMaximum:               time.Duration(file.RetryMaximumSeconds) * time.Second,
		PauseAfterFailedDeliveries: file.PauseAfterFailedDeliveries,
		PauseAfter:                 time.Duration(file.PauseAfterSeconds) * time.Second,
		FleetDeliveriesPerMinute:   file.FleetDeliveriesPerMinute,
		AlarmReservePerMinute:      file.AlarmReservePerMinute,
		SecurityReservePerMinute:   file.SecurityReservePerMinute,
	}, nil
}

// RetryDelay is the wait before attempt number attempts+1: base, 2x base, 4x
// base and so on, capped at RetryMaximum.
func (limits NotificationLimits) RetryDelay(attempts int) time.Duration {
	delay := limits.RetryBase
	for step := 1; step < attempts; step++ {
		delay *= 2
		if delay >= limits.RetryMaximum {
			return limits.RetryMaximum
		}
	}
	if delay > limits.RetryMaximum {
		return limits.RetryMaximum
	}
	return delay
}

// mustNotificationLimits panics only if the embedded file is invalid, which
// TestNotificationLimitsParse prevents from shipping.
func mustNotificationLimits() NotificationLimits {
	limits, err := NotificationLimitsV1()
	if err != nil {
		panic(err)
	}
	return limits
}
