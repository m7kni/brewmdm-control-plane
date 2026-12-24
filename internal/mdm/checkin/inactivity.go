package checkin

import "time"

// InactivityThreshold is the documented device-death threshold. CheckOut is
// best effort, so a device is considered inactive only after seven days with
// no authenticated MDM contact. APNs 410 starts this timer; it is never an
// unenrolment signal.
const InactivityThreshold = 7 * 24 * time.Hour

func InactiveSince(lastSeen, now time.Time) bool {
	if lastSeen.IsZero() || now.Before(lastSeen) {
		return false
	}
	return now.Sub(lastSeen) > InactivityThreshold
}
