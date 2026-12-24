package audit

// UrgentEvent reports whether the audit wake-up raises a security alert. Other
// events retain their place in the queue. Notification tests check the mapping.
func UrgentEvent(eventType string) bool {
	switch FoundationEventName(eventType) {
	case SensitiveRevealBurst, OIDCEmergencySignedIn, OIDCEmergencyElevated, OIDCEmergencyDenied:
		return true
	default:
		return false
	}
}
