package profiles

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/micromdm/plist"
)

// generatedProfilePayloadTypes is the closed set a typed refusal may name as its
// payload type: the profile payload types Apple's generated schema defines.
func generatedProfilePayloadTypes() map[string]bool {
	set := map[string]bool{}
	for _, item := range schema.Items {
		if item.Family == schema.FamilyProfile {
			set[item.Name] = true
		}
	}
	return set
}

// refusalPayloadTypes reads every payload type a refusal would hand to the HTTP
// writer, which echoes it as `payloadType` in the 400 body.
func refusalPayloadTypes(err error) []string {
	var found []string
	var supervised *ErrSupervisedKey
	if errors.As(err, &supervised) {
		found = append(found, supervised.Payload)
	}
	var refusedKey *ErrRefusedKey
	if errors.As(err, &refusedKey) {
		found = append(found, refusedKey.Payload)
	}
	var refusedPayload *ErrRefusedPayloadType
	if errors.As(err, &refusedPayload) {
		found = append(found, refusedPayload.PayloadType)
	}
	return found
}

// hostilePayloadTypes are payload types a hand-built profile can carry: unknown
// Apple-namespace names (including case variants the namespace check accepts),
// third-party vendors, very long names, and control, bidirectional and
// invisible characters. A refusal must never echo any of them.
func hostilePayloadTypes() map[string]string {
	return map[string]string{
		"unknown apple type":            "com.apple.NoSuchPayloadEver",
		"bare apple namespace":          "com.apple",
		"upper-case namespace":          "COM.APPLE.MCX",
		"mixed-case generated type":     "Com.Apple.applicationaccess",
		"very long apple type":          "com.apple." + strings.Repeat("a", 5000),
		"apple bidi override":           "com.apple.x\u202eexe.fdp",
		"apple bidi isolate":            "com.apple.\u2066x\u2069",
		"apple zero width":              "com.apple.x\u200b",
		"apple escape control":          "com.apple.x\x1b[31m",
		"apple newline":                 "com.apple.x\nsecond line",
		"apple NUL":                     "com.apple.x\x00",
		"apple non-ASCII":               "com.apple.\u0430pplicationaccess",
		"vendor type":                   "com.vendor.Thing",
		"very long vendor type":         "com.vendor." + strings.Repeat("v", 5000),
		"vendor bidi override":          "com.vendor.x\u202eexe.fdp",
		"vendor control":                "org.example.x\x1b\x07",
		"vendor markup":                 `org.example."<b>x</b>"`,
		"vendor leading space":          " com.vendor.Thing",
		"almost FileVault enable":       "com.apple.MCX.FileVault2\u200b",
		"almost FileVault escrow":       "com.apple.security.FDERecoveryKeyEscrow ",
		"FileVault redirect, upper":     "COM.APPLE.SECURITY.FDERECOVERYREDIRECT",
		"generated type, extra suffix":  "com.apple.applicationaccess.extra",
		"generated type, extra prefix":  "x.com.apple.applicationaccess",
		"generated type, trailing dot":  "com.apple.applicationaccess.",
		"generated PPPC, trailing byte": "com.apple.TCC.configuration-profile-policy\x00",
	}
}

func hostileKeySets() []map[string]any {
	return []map[string]any{
		{"allowAppInstallation": false},
		{"NoSuchKeyAnywhere": true, "allowAirDrop": false},
		{"Services.\u202eTeam": true},
		{strings.Repeat("k", 4000): 1},
	}
}

func refusalTargets() map[string]schema.Target {
	return map[string]schema.Target{
		"supervised mac":          {OS: "macOS", OSVersion: "26.4", Platform: "macos", ModelFamily: "Mac", Channel: "device", Enrollment: "supervised", Scope: "system", SupervisionKnown: true, Supervised: true},
		"profile-enrolled iPhone": {OS: "iOS", OSVersion: "26.0", Platform: "ios", ModelFamily: "iPhone", Channel: "device", Enrollment: "device", Scope: "system", SupervisionKnown: true},
		"iOS 27 supervised":       {OS: "iOS", OSVersion: "27.0", Platform: "ios", ModelFamily: "iPhone", Channel: "device", Enrollment: "supervised", Scope: "system", SupervisionKnown: true, Supervised: true},
		"user enrolment mac":      {OS: "macOS", OSVersion: "26.4", Platform: "macos", ModelFamily: "Mac", Channel: "user", Enrollment: "user", Scope: "user", SupervisionKnown: true},
	}
}

func profileWithPayloadTypes(t *testing.T, payloadTypes []string, keys map[string]any) []byte {
	t.Helper()
	content := make([]any, 0, len(payloadTypes))
	for index, payloadType := range payloadTypes {
		payload := map[string]any{"PayloadType": payloadType, "PayloadVersion": 1, "PayloadIdentifier": fmt.Sprintf("com.example.refused.%d", index), "PayloadUUID": fmt.Sprintf("bbbbbbbb-bbbb-4bbb-8bbb-%012d", index)}
		for key, value := range keys {
			payload[key] = value
		}
		content = append(content, payload)
	}
	raw, err := plist.Marshal(map[string]any{
		"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": "com.example.profile", "PayloadUUID": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
		"PayloadContent": content,
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// rawControlCharacterProfile carries a payload type with a literal ESC byte,
// which the plist marshaller would escape, so the parser's own rejection of it
// is exercised too.
func rawControlCharacterProfile(t *testing.T) []byte {
	t.Helper()
	raw := profileWithPayloadTypes(t, []string{"com.apple.CONTROLMARK"}, map[string]any{"allowAppInstallation": false})
	return []byte(strings.Replace(string(raw), "CONTROLMARK", "x\x1b[31m\x00y", 1))
}

// BMC-0435: the payload type a typed refusal echoes is bounded because it is
// always the name of a generated profile payload type. An unknown Apple-namespace
// type is refused as a plain invalid profile (the schema's "unknown" verdict
// carries no typed cause), and a third-party type never reaches the raw-key
// tables. Hostile payload types therefore cannot reach the refusal bodies.
func TestValidatorNeverNamesAHostilePayloadTypeInATypedRefusal(t *testing.T) {
	validator := fixtureValidator(t)
	generated := generatedProfilePayloadTypes()
	profilesToTry := map[string][]byte{"literal control bytes": rawControlCharacterProfile(t)}
	for typeName, payloadType := range hostilePayloadTypes() {
		for index, keys := range hostileKeySets() {
			profilesToTry[fmt.Sprintf("%s/keys %d", typeName, index)] = profileWithPayloadTypes(t, []string{payloadType}, keys)
			// Beside a generated payload that is refused for a key, the hostile
			// type must still not be the one a refusal names.
			profilesToTry[fmt.Sprintf("%s/beside generated/keys %d", typeName, index)] = profileWithPayloadTypes(t, []string{"com.apple.applicationaccess", payloadType}, keys)
			profilesToTry[fmt.Sprintf("%s/before generated/keys %d", typeName, index)] = profileWithPayloadTypes(t, []string{payloadType, "com.apple.applicationaccess"}, keys)
		}
	}
	for targetName, target := range refusalTargets() {
		for profileName, raw := range profilesToTry {
			_, err := validator.Validate(raw, target)
			if err != nil && !errors.Is(err, ErrInvalidProfile) {
				t.Fatalf("%s / %s: error %v does not match ErrInvalidProfile", targetName, profileName, err)
			}
			for _, payloadType := range refusalPayloadTypes(err) {
				if !generated[payloadType] {
					t.Errorf("%s / %s: refusal names payload type %q, which is not a generated profile payload type", targetName, profileName, payloadType)
				}
			}
		}
	}
}

// The assertion above must be able to observe a typed refusal at all: a hostile
// key under a generated payload type is named, with the generated type.
func TestValidatorTypedRefusalsDoNameGeneratedPayloadTypes(t *testing.T) {
	validator := fixtureValidator(t)
	generated := generatedProfilePayloadTypes()
	targets := refusalTargets()
	cases := []struct {
		name    string
		raw     []byte
		target  schema.Target
		payload string
	}{
		{"unknown key", singlePayloadProfile(t, "com.apple.MCX", map[string]any{"Services.\u202eTeam": 1}), targets["supervised mac"], "com.apple.MCX"},
		{"supervised key", iosRestrictionsProfile(t, map[string]any{"allowAppInstallation": false}), targets["profile-enrolled iPhone"], "com.apple.applicationaccess"},
		{"platform key", singlePayloadProfile(t, "com.apple.wifi.managed", map[string]any{"CaptiveBypass": true}), targets["supervised mac"], "com.apple.wifi.managed"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			_, err := validator.Validate(test.raw, test.target)
			named := refusalPayloadTypes(err)
			if len(named) != 1 || named[0] != test.payload || !generated[named[0]] {
				t.Fatalf("error = %v, refusal payload types %q, want exactly %q", err, named, test.payload)
			}
		})
	}
}

// The raw-upload FileVault refusal echoes the payload type it found, so it is
// limited to the three types the service switch names. A hostile type, alone or
// beside a FileVault payload, never becomes the echoed type.
func TestServiceFileVaultPayloadRefusalNamesOnlyTheThreeRefusedTypes(t *testing.T) {
	refused := map[string]bool{"com.apple.security.FDERecoveryKeyEscrow": true, "com.apple.security.FDERecoveryRedirect": true, "com.apple.MCX.FileVault2": true}
	generated := generatedProfilePayloadTypes()
	// Positive control: the FileVault refusal must actually fire for each of the
	// three types, or the checks below pass without ever seeing it.
	for refusedType := range refused {
		t.Run("positive control/"+refusedType, func(t *testing.T) {
			store := &profileStoreStub{target: fixtureTarget()}
			service, err := NewService(store, fixtureValidator(t))
			if err != nil {
				t.Fatal(err)
			}
			raw := profileWithPayloadTypes(t, []string{refusedType}, nil)
			_, err = service.Upload(context.Background(), profileSession(), "11111111-1111-4111-8111-111111111111", raw, "0123456789abcdef")
			var refusedPayload *ErrRefusedPayloadType
			if !errors.As(err, &refusedPayload) {
				t.Fatalf("upload of a %s payload returned %v, want ErrRefusedPayloadType", refusedType, err)
			}
			if refusedPayload.PayloadType != refusedType {
				t.Fatalf("FileVault refusal names %q, want %q", refusedPayload.PayloadType, refusedType)
			}
		})
	}
	for typeName, hostile := range hostilePayloadTypes() {
		for index, others := range [][]string{nil, {"com.apple.MCX.FileVault2"}, {"com.apple.security.FDERecoveryRedirect"}} {
			t.Run(fmt.Sprintf("%s/%d", typeName, index), func(t *testing.T) {
				store := &profileStoreStub{target: fixtureTarget()}
				service, err := NewService(store, fixtureValidator(t))
				if err != nil {
					t.Fatal(err)
				}
				raw := profileWithPayloadTypes(t, append([]string{hostile}, others...), map[string]any{"allowAppInstallation": false})
				_, err = service.Upload(context.Background(), profileSession(), "11111111-1111-4111-8111-111111111111", raw, "0123456789abcdef")
				var refusedPayload *ErrRefusedPayloadType
				if errors.As(err, &refusedPayload) && !refused[refusedPayload.PayloadType] {
					t.Errorf("FileVault refusal names %q, want one of the three refused types", refusedPayload.PayloadType)
				}
				for _, payloadType := range refusalPayloadTypes(err) {
					if !generated[payloadType] {
						t.Errorf("upload refusal names payload type %q, which is not a generated profile payload type", payloadType)
					}
				}
			})
		}
	}
}

// The echoed value is drawn from the generated set, so that set is itself the
// bound: every name is short and made only of letters, digits, dot, hyphen and
// underscore. A regenerated schema that adds a name outside this shape fails
// here, which is the prompt to bound payloadType in the writer and the schema.
func TestGeneratedProfilePayloadTypeNamesAreShortAndPlain(t *testing.T) {
	const longestAllowed = 128
	shape := regexp.MustCompile(`^[A-Za-z0-9._][A-Za-z0-9._-]*$`)
	names := generatedProfilePayloadTypes()
	if len(names) < 100 {
		t.Fatalf("only %d generated profile payload types: the generated set did not load", len(names))
	}
	for name := range names {
		if len(name) > longestAllowed || !shape.MatchString(name) {
			t.Errorf("generated profile payload type %q is outside the bounded shape (<= %d characters, [A-Za-z0-9._-])", name, longestAllowed)
		}
	}
}
