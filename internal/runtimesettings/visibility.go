package runtimesettings

import (
	_ "embed"
	"encoding/json"
)

//go:embed enrolment-inactivity-limits.v1.json
var enrolmentInactivityLimitsJSON []byte

type inactivityLimits struct {
	MaximumDays int64 `json:"maximumDays"`
	LabelDays   int64 `json:"labelDays"`
}

var enrolmentInactivityLimits = func() inactivityLimits {
	var limits inactivityLimits
	if err := json.Unmarshal(enrolmentInactivityLimitsJSON, &limits); err != nil || limits.LabelDays < 1 || limits.LabelDays > limits.MaximumDays {
		panic("invalid MDM enrolment inactivity limits")
	}
	return limits
}()

// HideInactiveMDMAfterDays is a Devices list preference; zero keeps all rows visible.
var HideInactiveMDMAfterDays = Integer(Shipped, Metadata{
	Key:         "mdm.inventory.hideInactiveAfterDays",
	Group:       groupInventory,
	GroupLabel:  "Device inventory",
	Label:       "Hide inactive MDM devices after (days)",
	Description: "Hide devices from the default Devices list after this many days without an MDM check-in. Set to 0 to show all devices. Hidden devices stay enrolled and reappear when they check in.",
	Scope:       "The default Devices list; Dashboard and Compliance counts still include hidden devices within their scope",
	Applies:     "On the next Devices refresh",
}, "", 0, enrolmentInactivityLimits.MaximumDays, 0)

// MDMInactivityLabelDays is the label threshold when hiding is off.
func MDMInactivityLabelDays() int64 { return enrolmentInactivityLimits.LabelDays }
