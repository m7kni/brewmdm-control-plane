package device

// AllowsDeviceErasureTarget checks the exact typed name and that the target no
// longer holds device authority. Any revoked endpoint qualifies, retired or
// not: established device management deletes the record of any device that is
// no longer managed, whatever path ended its management. A caller must read the
// target under lock and independently check session authority, open
// pre-authorised recovery and transactional data guards.
func AllowsDeviceErasureTarget(storedName, confirmation, status string) bool {
	return confirmation != "" && confirmation == storedName && status == "revoked"
}
