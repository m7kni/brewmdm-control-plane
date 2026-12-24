package applebusiness

// useShareClock routes the timer that ends the detail queue's reserved share
// of a pass through clock.
func useShareClock(s *Sync, clock *shareClock) { s.afterFunc = clock.afterFunc }

// pendingDetail returns the pending detail queue in serving order.
func pendingDetail(s *Sync) ([]OrgDeviceID, bool) { return s.detail.head(s.detail.len(), nil), true }
