package runtimesettings

import (
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/devicename"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
)

// ADEDeviceNameTemplate is the display-name rule for eligible ADE devices.
// An empty rule leaves device names alone.
var ADEDeviceNameTemplate = registerADEDeviceName()

func registerADEDeviceName() Setting[string] {
	limits, err := adminapi.MDMSettingsLimitsV1()
	if err != nil {
		panic(err)
	}
	// #nosec G115 -- the strict limits reader caps values below MaxInt.
	return OptionalText(Shipped, Metadata{
		Key:         secrettarget.NameTemplateKey,
		Group:       groupADE,
		GroupLabel:  "Automated Device Enrolment",
		Label:       "Device name template",
		Description: "Use {{SERIAL}}, {{MODEL}}, {{ASSET_TAG}} and {{ASSIGNED_USER}}, for example Lab-{{SERIAL}}. Leave blank to keep the device’s own name.",
		Effect:      "The server skips a name with missing values or an invalid result. On supported Macs it also sets the hostname when the name, with spaces replaced by hyphens, is a valid DNS label. A later inventory reply can undo a manual rename.",
		Scope:       "ADE Macs and supervised ADE iPhones and iPads with issued Settings permission",
		Applies:     "When the device next reports its name in MDM inventory.",
	}, int(limits.DeviceNameUTF8Bytes), devicename.ValidTemplate)
}
