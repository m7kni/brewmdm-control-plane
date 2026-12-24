package activationlock

import "time"

// SetEnrolmentLockClockForTest moves the clock that paces a failed device.
func (s *Service) SetEnrolmentLockClockForTest(now func() time.Time) { s.enrolmentLocks.now = now }
