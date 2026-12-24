package profiles

import (
	"bytes"
	"errors"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

func TestValidatorPlatformSSOSharedDeviceKeys(t *testing.T) {
	validator := fixtureValidator(t)
	check := func(t *testing.T, target schema.Target, fields map[string]any, allowed bool) {
		t.Helper()
		raw := singlePayloadProfile(t, "com.apple.extensiblesso", map[string]any{"PlatformSSO": fields})
		got, err := validator.Validate(raw, target)
		if allowed {
			if err != nil || !bytes.Equal(got.Raw, raw) {
				t.Fatalf("expected unchanged profile for %+v, got %v", target, err)
			}
		} else if !errors.Is(err, ErrInvalidProfile) || got.Raw != nil {
			t.Fatalf("expected refusal for %+v, got %v", target, err)
		}
	}
	release := fixtureTarget()
	release.OSVersion = "27.3"
	for _, tc := range []struct {
		key   string
		value any
	}{
		{"AuthenticationMethod", "OpenID"},
		{"NewUserAuthenticationMethods", []string{"Password", "OpenID"}},
		{"NewUserAuthorizationMode", "Temporary"},
		{"EnableCreateUserAtLogin", true},
		{"EnableRegistrationDuringSetup", true},
		{"EnableAuthorization", true},
		{"FileVaultPolicy", []string{"RequireTouchID"}},
		{"LoginPolicy", []string{"RequireTouchIDOrWatch"}},
		{"UnlockPolicy", []string{"RequireTouchID"}},
	} {
		t.Run(tc.key, func(t *testing.T) {
			fields := map[string]any{"AuthenticationMethod": "Password"}
			fields[tc.key] = tc.value
			older := release
			older.OSVersion = "27.2"
			check(t, older, fields, true)
			check(t, release, fields, false)
			fields["UseSharedDeviceKeys"] = false
			check(t, release, fields, false)
			fields["UseSharedDeviceKeys"] = "true"
			check(t, release, fields, false)
			fields["UseSharedDeviceKeys"] = true
			check(t, release, fields, true)
		})
	}
	user := release
	user.Scope, user.Channel = "user", "user"
	check(t, user, map[string]any{"AuthenticationMethod": "OpenID"}, true)
	check(t, user, map[string]any{"AuthenticationMethod": "OpenID", "UseSharedDeviceKeys": true}, false)
	check(t, release, map[string]any{
		"AuthenticationMethod": "Password", "NewUserAuthenticationMethods": []string{"SmartCard"},
		"NewUserAuthorizationMode": "Standard", "UseSharedDeviceKeys": false,
		"LoginPolicy": []string{"AllowOpenIDForTouchIDFallback"},
	}, true)
	check(t, release, map[string]any{
		"AuthenticationMethod": "SmartCard", "UseSharedDeviceKeys": true,
		"UnlockPolicy": []string{"RequireTouchID"},
	}, false)
	later := release
	later.OSVersion = "28.0"
	check(t, later, map[string]any{"NewUserAuthorizationMode": "Temporary"}, false)
}
