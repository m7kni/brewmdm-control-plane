package iosdestructive

import (
	"errors"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

const (
	CodeSupervisionRequired            Code = "supervision_required"
	CodeReturnToServiceOSUnsupported   Code = "return_to_service_os_unsupported"
	CodeReturnToServiceOSUnproven      Code = "return_to_service_os_unproven"
	CodeReturnToServiceADERequired     Code = "return_to_service_ade_required"
	CodeReturnToServiceWiFiUnavailable Code = "return_to_service_wifi_unavailable"
)

// CheckReturnToServiceTarget checks the target and issued erase right for the
// operator's EraseDevice intent. This proves neither a usable ADE assignment
// nor an authorised successor or network profile.
func CheckReturnToServiceTarget(target schema.Target, rights *int64) error {
	switch {
	case target.OS != "iOS" || target.Platform != "ios" || (target.ModelFamily != "iPhone" && target.ModelFamily != "iPad"):
		return refuse(CodeUnsupportedPlatform)
	case target.Enrollment == "user":
		return refuse(CodeUserEnrollment)
	case target.SharedIPad:
		return refuse(CodeSharedIPad)
	case target.Channel != "device" || target.Scope != "system":
		return refuse(CodeUserChannel)
	case schema.ValidateTarget(target) != nil:
		return refuse(CodeInvalidTarget)
	case !target.SupervisionKnown || !target.Supervised:
		return refuse(CodeSupervisionRequired)
	case schema.ValidateKey(schema.FamilyCommand, CommandEraseDevice, "ReturnToService", target) != nil:
		return refuse(CodeReturnToServiceOSUnsupported)
	case rights == nil || RequireIssuedAccessRight(CommandEraseDevice, target, *rights) != nil:
		return refuse(CodeAccessRightMissing)
	default:
		return nil
	}
}

// MaterialiseADEReturn builds only the ADE erase offer. The caller proves the
// issued erase right and exact stored handoff in the signed delivery transaction.
// It never copies a predecessor bootstrap token or includes an MDM profile.
func MaterialiseADEReturn(target schema.Target, commandUUID uuid.UUID, preserveDataPlan, disallowProximitySetup bool, wifi []byte) (Materialised, error) {
	if !target.ADE {
		return Materialised{}, refuse(CodeInvalidRequest)
	}
	return materialiseReturn(target, commandUUID, preserveDataPlan, disallowProximitySetup, wifi, nil)
}

// MaterialiseProfileReturn carries the freshly issued MDM profile, never escrow or retry options.
func MaterialiseProfileReturn(target schema.Target, commandUUID uuid.UUID, preserveDataPlan, disallowProximitySetup bool, wifi, profile []byte) (Materialised, error) {
	if len(profile) == 0 {
		return Materialised{}, refuse(CodeInvalidRequest)
	}
	return materialiseReturn(target, commandUUID, preserveDataPlan, disallowProximitySetup, wifi, profile)
}

func materialiseReturn(target schema.Target, commandUUID uuid.UUID, preserveDataPlan, disallowProximitySetup bool, wifi, profile []byte) (Materialised, error) {
	if commandUUID == uuid.Nil || len(wifi) == 0 || !target.SupervisionKnown || !target.Supervised || target.SharedIPad {
		return Materialised{}, refuse(CodeInvalidRequest)
	}
	if err := Eligible(CommandEraseDevice, target); err != nil {
		return Materialised{}, err
	}
	for _, key := range []string{"ReturnToService", "ReturnToService.Enabled", "ReturnToService.WiFiProfileData"} {
		if err := validKey(CommandEraseDevice, key, target); err != nil {
			return Materialised{}, err
		}
	}
	rts := map[string]any{"Enabled": true, "WiFiProfileData": wifi}
	if profile != nil {
		if err := validKey(CommandEraseDevice, "ReturnToService.MDMProfileData", target); err != nil {
			return Materialised{}, err
		}
		rts["MDMProfileData"] = profile
	}
	fields := map[string]any{"RequestType": CommandEraseDevice, "ReturnToService": rts}
	for key, include := range map[string]bool{"PreserveDataPlan": preserveDataPlan, "DisallowProximitySetup": disallowProximitySetup} {
		if include {
			if err := validKey(CommandEraseDevice, key, target); err != nil {
				return Materialised{}, err
			}
			fields[key] = true
		}
	}
	raw, err := marshalCommand(commandUUID, fields)
	if err != nil {
		return Materialised{}, err
	}
	return Materialised{body: &raw}, nil
}

// ReturnToServiceRefusalMessage translates only known RTS refusals. Never
// expose the request, database error, or a raw plist parsing error.
func ReturnToServiceRefusalMessage(err error) string {
	var refusal *Refusal
	if !errors.As(err, &refusal) {
		return ""
	}
	switch refusal.Code {
	case CodeUnsupportedPlatform:
		return "Only an iPhone or iPad is supported for Return to Service."
	case CodeUserEnrollment:
		return "User Enrollment does not permit Return to Service."
	case CodeSharedIPad:
		return "Shared iPad does not permit Return to Service."
	case CodeUserChannel:
		return "Only the device channel can use Return to Service."
	case CodeInvalidTarget:
		return "The device target or OS version is not known."
	case CodeSupervisionRequired:
		return "Return to Service requires confirmed supervision."
	case CodeReturnToServiceOSUnsupported:
		return "The reported OS version does not support Return to Service."
	case CodeReturnToServiceOSUnproven:
		return "Return to Service requires a current OS version observation."
	case CodeAccessRightMissing:
		return "Issued access rights do not permit erase."
	case CodeReturnToServiceADERequired:
		return "The device is not enrolled through Automated Device Enrollment."
	case CodeReturnToServiceWiFiUnavailable:
		return "Select an available stored Wi-Fi profile with one Wi-Fi payload, no other payloads and no template variables."
	case CodeReturnToServiceGated:
		return "Return to Service cannot be queued without an authorised re-enrolment path."
	default:
		return ""
	}
}
