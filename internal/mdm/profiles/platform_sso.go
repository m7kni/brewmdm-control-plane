package profiles

import "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"

// Apple's 27.3 profile describes these conditions in prose. Shared device
// keys can only be set on the device channel, never in a user's profile.
func validPlatformSSO(platform plistValue, target schema.Target) bool {
	if target.OS != "macOS" || target.Scope != "system" || target.Channel != "device" || !schema.Apple27_3OrLater(target) {
		return true
	}
	fields := platform.dict
	method, _ := stringField(platform, "AuthenticationMethod")
	mode, _ := stringField(platform, "NewUserAuthorizationMode")
	needsShared := method == "OpenID" || mode == "Temporary" ||
		fields["EnableCreateUserAtLogin"].kind == "true" ||
		fields["EnableRegistrationDuringSetup"].kind == "true" ||
		fields["EnableAuthorization"].kind == "true"
	for _, option := range fields["NewUserAuthenticationMethods"].array {
		if option.kind == "string" && option.text == "OpenID" {
			needsShared = true
		}
	}
	for _, key := range []string{"FileVaultPolicy", "LoginPolicy", "UnlockPolicy"} {
		for _, policy := range fields[key].array {
			switch policy.text {
			case "RequireTouchID", "RequireTouchIDOrWatch":
				needsShared = true
			case "AllowOpenIDForTouchIDFallback":
				// Fallback restricts the method but does not require shared keys.
			default:
				continue
			}
			if method != "Password" && method != "UserSecureEnclaveKey" {
				return false
			}
		}
	}
	return !needsShared || fields["UseSharedDeviceKeys"].kind == "true"
}
