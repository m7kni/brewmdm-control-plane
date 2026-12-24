package outbox

import (
	"strings"
	"testing"
	"time"
)

func TestNotificationLimitsParse(t *testing.T) {
	limits, err := NotificationLimitsV1()
	if err != nil || limits.MaximumAttempts < 2 || limits.PauseAfterFailedDeliveries < 1 || limits.PauseAfter < time.Minute {
		t.Fatalf("limits=%+v err=%v", limits, err)
	}
	for _, bad := range []string{`{}`, `{"maximumAttempts":1,"retryBaseSeconds":5,"retryMaximumSeconds":1,"pauseAfterFailedDeliveries":1,"pauseAfterSeconds":1}`, `{"maximumAttempts":1,"retryBaseSeconds":1,"retryMaximumSeconds":1,"pauseAfterFailedDeliveries":1,"pauseAfterSeconds":1,"extra":1}`} {
		if _, err := parseNotificationLimits([]byte(bad)); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}

// Each rejected document differs from the valid one in a single field.
func TestNotificationLimitsRequireEveryDeliveryBound(t *testing.T) {
	const valid = `{"maximumAttempts":1,"retryBaseSeconds":1,"retryMaximumSeconds":1,"pauseAfterFailedDeliveries":1,"pauseAfterSeconds":1,"fleetDeliveriesPerMinute":1,"alarmReservePerMinute":2,"securityReservePerMinute":3}`
	limits, err := parseNotificationLimits([]byte(valid))
	if err != nil || limits.FleetDeliveriesPerMinute != 1 || limits.AlarmReservePerMinute != 2 || limits.SecurityReservePerMinute != 3 {
		t.Fatalf("limits=%+v err=%v", limits, err)
	}
	for _, change := range [][2]string{
		{`"fleetDeliveriesPerMinute":1,`, ""},
		{`"alarmReservePerMinute":2`, `"alarmReservePerMinute":0`},
		{`"securityReservePerMinute":3`, `"securityReservePerMinute":-1`},
		{`"securityReservePerMinute":3`, `"securityReservePerMinute":3,"extra":1`},
	} {
		bad := strings.Replace(valid, change[0], change[1], 1)
		if _, err := parseNotificationLimits([]byte(bad)); bad == valid || err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}

func TestNotificationRetryDelayIncreasesAndIsCapped(t *testing.T) {
	limits := NotificationLimits{RetryBase: 5 * time.Second, RetryMaximum: 30 * time.Second}
	want := []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second, 30 * time.Second, 30 * time.Second}
	for index, expected := range want {
		if got := limits.RetryDelay(index + 1); got != expected {
			t.Fatalf("attempt %d delay=%v want %v", index+1, got, expected)
		}
	}
}
