package runtimesettings

import (
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/timezone"
)

// ADEDefaultTimeZone is sent once to each supervised iPhone and iPad that
// enrols automatically (#4536). Empty sends nothing.
var ADEDefaultTimeZone = registerADEDefaultTimeZone()

func registerADEDefaultTimeZone() Setting[string] {
	limits, err := adminapi.MDMSettingsLimitsV1()
	if err != nil {
		panic(err)
	}
	// #nosec G115 -- the strict limits reader caps values below MaxInt.
	return OptionalText(Shipped, Metadata{
		Key:         "mdm.ade.defaultTimeZone",
		Group:       groupADE,
		GroupLabel:  "Automated Device Enrolment",
		Label:       "Default time zone for iPhones and iPads",
		Description: "An IANA name, for example Europe/London. Sent once to each iPhone and iPad after it enrols. Leave blank to send nothing. A device that skips Location Services in Setup Assistant otherwise keeps its factory time zone.",
		Effect:      "Turns off automatic time zone on the device. The person using it can turn it back on. A device with a restriction that forces automatic date and time refuses it, and its record says so.",
		Scope:       "Supervised iPhones and iPads in Automated Device Enrolment with issued Settings permission. Macs are not affected.",
		Applies:     "At each new enrolment, including one after an erase. Devices already enrolled do not change; use Set time zone on the device.",
	}, int(limits.TimeZoneASCIIBytes), timezone.Valid)
}
