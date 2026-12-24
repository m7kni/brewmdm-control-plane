package applebusiness

import "testing"

// raiseActivityCeiling raises the activity ceiling, and the page size the
// fixture listing needs, for one test.
func raiseActivityCeiling(t *testing.T, ceiling int) {
	t.Helper()
	saved := *limits
	limits.ActivityMaxDevices, limits.PageItems, limits.DetailReadsPerPass = ceiling, ceiling, 0
	t.Cleanup(func() { *limits = saved })
}
