package thirdpartypatcher

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// AppAutoPatchSettings are the choices an Owner or Admin makes for patching.
// An absent choice writes no key. App Auto-Patch then keeps its own default
// and the preferences keep the bytes that were reviewed before.
// Names, types and defaults are those of the 4.1.0 reference:
// https://appautopatch.app/reference/preferences/
type AppAutoPatchSettings struct {
	// DeferralMinutes is the longest deferral a user can choose.
	DeferralMinutes *int `json:"deferralMinutes,omitempty"`
	// DeadlineDays is the days into a patch cycle after which updates install.
	DeadlineDays *int `json:"deadlineDays,omitempty"`
	// Notifications turns the update and background pass notices on or off.
	Notifications *bool `json:"notifications,omitempty"`
	// UpdateWithoutLogin lets App Auto-Patch's helper schedule closed app updates.
	UpdateWithoutLogin bool `json:"updateWithoutLogin,omitempty"`
}

// appAutoPatchDeferral is the upstream DeferralTimerDefault, and
// appAutoPatchDeferralMenu the lengths its dialog offers by default.
const appAutoPatchDeferral = 60

var appAutoPatchDeferralMenu = []int{60, 120, 240}

// appAutoPatchCycleDays makes a cycle weekly while a deadline is set. Upstream
// has no day deadline in its default one-day cycle, and moves one that falls
// after the cycle to its last day, so the limit is one day less than a cycle.
const appAutoPatchCycleDays = 7

func (s AppAutoPatchSettings) check(limits Limits) []Issue {
	var issues []Issue
	refuse := func(field, message string) {
		issues = append(issues, Issue{Code: "out-of-range", Severity: SeverityInvalid, Field: field, Message: message})
	}
	if s.DeferralMinutes != nil && (*s.DeferralMinutes < 1 || *s.DeferralMinutes > limits.DeferralMinutes) {
		refuse("settings.deferralMinutes", fmt.Sprintf("The longest deferral must be from 1 to %d minutes.", limits.DeferralMinutes))
	}
	if s.DeadlineDays != nil && (*s.DeadlineDays < 1 || *s.DeadlineDays > limits.DeadlineDays) {
		refuse("settings.deadlineDays", fmt.Sprintf("The deadline must be from 1 to %d days into the weekly patch cycle.", limits.DeadlineDays))
	}
	return issues
}

// write adds the managed keys. A length the menu offers is always one the
// dialog can preselect, so the default never exceeds the longest deferral.
func (s AppAutoPatchSettings) write(values map[string]any) {
	if s.DeferralMinutes != nil {
		longest := *s.DeferralMinutes
		var menu []string
		for _, minutes := range append(slices.DeleteFunc(slices.Clone(appAutoPatchDeferralMenu), func(m int) bool { return m >= longest }), longest) {
			menu = append(menu, strconv.Itoa(minutes))
		}
		values["DeferralTimerMenu"] = strings.Join(menu, ",")
		values["DeferralTimerDefault"] = int64(min(appAutoPatchDeferral, longest))
	}
	if s.DeadlineDays != nil {
		values["DeadlineDaysHard"] = int64(*s.DeadlineDays)
		values["DaysUntilReset"] = int64(appAutoPatchCycleDays)
	}
	if s.Notifications != nil {
		values["UpdatesAvailableNotificationsEnabled"] = *s.Notifications
		values["BackgroundPatchClosedAppsNotifyOnCompletion"] = *s.Notifications
	}
}
