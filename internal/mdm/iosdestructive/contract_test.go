package iosdestructive

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/micromdm/plist"
)

var updateGolden = flag.Bool("update-ios-destructive-golden", false, "rewrite iOS destructive command golden files")

var fixedCommandUUID = uuid.MustParse("8f1c4b52-3d0e-4c6a-9f47-2b7d1e5a9c30")

// Sentinels stand in for secret material. Every leak test searches for them.
const (
	sentinelUnlock    = "SENTINEL-UNLOCK-TOKEN-7f3a"
	sentinelWiFi      = "SENTINEL-WIFI-PSK-91c2"
	sentinelProfile   = "SENTINEL-MDM-PROFILE-CHALLENGE-44de"
	sentinelBootstrap = "SENTINEL-BOOTSTRAP-TOKEN-b605"
)

func iPhone(version string) schema.Target {
	return schema.Target{OS: "iOS", OSVersion: version, Channel: "device", Enrollment: "supervised", Scope: "system", Platform: "ios", ModelFamily: "iPhone", SupervisionKnown: true, Supervised: true, ADE: true}
}

func unsupervisedIPhone() schema.Target {
	return schema.Target{OS: "iOS", OSVersion: "27.0", Channel: "device", Enrollment: "device", Scope: "system", Platform: "ios", ModelFamily: "iPhone", SupervisionKnown: true}
}

func userEnrollmentIPhone() schema.Target {
	return schema.Target{OS: "iOS", OSVersion: "27.0", Channel: "device", Enrollment: "user", Scope: "system", Platform: "ios", ModelFamily: "iPhone", SupervisionKnown: true}
}

func sharedIPad() schema.Target {
	return schema.Target{OS: "iOS", OSVersion: "27.0", Channel: "device", Enrollment: "supervised", Scope: "system", Platform: "ios", ModelFamily: "iPad", SupervisionKnown: true, Supervised: true, SharedIPad: true}
}

func mac() schema.Target {
	return schema.Target{OS: "macOS", OSVersion: "27.0", Channel: "device", Enrollment: "supervised", Scope: "system", Platform: "macos", ModelFamily: "Mac", SupervisionKnown: true, Supervised: true}
}

func wantRefusal(t *testing.T, err error, code Code) {
	t.Helper()
	var refusal *Refusal
	if !errors.As(err, &refusal) || refusal.Code != code {
		t.Fatalf("got %v, want refusal %s", err, code)
	}
	if !errors.Is(err, &Refusal{Code: code}) {
		t.Fatalf("refusal %v does not match errors.Is(%s)", err, code)
	}
}

func decodeCommand(t *testing.T, raw []byte) (string, map[string]any) {
	t.Helper()
	var envelope struct {
		CommandUUID string
		Command     map[string]any
	}
	if err := plist.Unmarshal(raw, &envelope); err != nil {
		t.Fatal(err)
	}
	return envelope.CommandUUID, envelope.Command
}

func keys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// assertSchemaKeys proves each emitted key is a key Apple documents for the
// command and that the pinned generated schema admits it for this target.
func assertSchemaKeys(t *testing.T, requestType string, command map[string]any, target schema.Target) {
	t.Helper()
	if command["RequestType"] != requestType {
		t.Fatalf("RequestType = %v, want %s", command["RequestType"], requestType)
	}
	for key := range command {
		if key == "RequestType" {
			continue
		}
		if !slices.Contains(AppleDocumentedKeys[requestType], key) {
			t.Fatalf("%s emitted undocumented key %s", requestType, key)
		}
		if err := schema.ValidateKey(schema.FamilyCommand, requestType, key, target); err != nil {
			t.Fatalf("%s key %s refused by the generated schema: %v", requestType, key, err)
		}
	}
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	if *updateGolden {
		if err := os.WriteFile(filepath.Join("testdata", "golden", name), got, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := fs.ReadFile(os.DirFS(filepath.Join("testdata", "golden")), name)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s differs from golden:\n%s\nwant:\n%s", name, got, want)
	}
}

// The pinned generated schema must agree with the Apple documentation quoted
// in the design: PIN and ObliterationBehavior are macOS-only, the two Erase
// booleans and ReturnToService are iOS, and the right and enrolment gates hold.
func TestGeneratedSchemaMatchesQuotedAppleContract(t *testing.T) {
	target := iPhone("27.0")
	for _, key := range []string{"PIN", "ObliterationBehavior"} {
		if err := schema.ValidateKey(schema.FamilyCommand, CommandEraseDevice, key, target); err == nil {
			t.Fatalf("EraseDevice.%s must be unavailable on iOS", key)
		}
	}
	if err := schema.ValidateKey(schema.FamilyCommand, CommandDeviceLock, "PIN", target); err == nil {
		t.Fatal("DeviceLock.PIN must be unavailable on iOS")
	}
	for key, floor := range map[string]string{"PreserveDataPlan": "11.0", "DisallowProximitySetup": "11.3", "ReturnToService": "17.0", "ReturnToService.Enabled": "17.0", "ReturnToService.WiFiProfileData": "17.0", "ReturnToService.MDMProfileData": "17.0", "ReturnToService.BootstrapToken": "26.0", "ReturnToService.ShouldRetryEnrollment": "27.0"} {
		if err := schema.ValidateKey(schema.FamilyCommand, CommandEraseDevice, key, iPhone(floor)); err != nil {
			t.Fatalf("EraseDevice.%s at iOS %s: %v", key, floor, err)
		}
	}
	if err := schema.ValidateKey(schema.FamilyCommand, CommandEraseDevice, "ReturnToService.BootstrapToken", iPhone("25.0")); err == nil {
		t.Fatal("BootstrapToken must need iOS 26")
	}
	if err := schema.ValidateKey(schema.FamilyCommand, CommandEraseDevice, "ReturnToService.ShouldRetryEnrollment", iPhone("26.4")); err == nil {
		t.Fatal("ShouldRetryEnrollment must need iOS 27")
	}
	for command, right := range map[string]string{CommandDeviceLock: "AllowPasscodeRemovalAndLock", CommandEraseDevice: "AllowDeviceErase", CommandClearPasscode: "AllowPasscodeRemovalAndLock"} {
		got, err := schema.RequiredAccessRight(command, target)
		if err != nil || got != right {
			t.Fatalf("%s right = %q, %v; want %s", command, got, err, right)
		}
	}
	if err := schema.Validate(schema.FamilyCommand, CommandClearPasscode, userEnrollmentIPhone()); !errors.Is(err, schema.ErrUserEnrollmentForbidden) {
		t.Fatalf("ClearPasscode on User Enrollment: %v", err)
	}
	if err := schema.Validate(schema.FamilyCommand, CommandClearPasscode, sharedIPad()); err == nil {
		t.Fatal("ClearPasscode must forbid Shared iPad")
	}
	if err := schema.Validate(schema.FamilyCommand, CommandDeviceLock, userEnrollmentIPhone()); err != nil {
		t.Fatalf("DeviceLock is allowed on User Enrollment: %v", err)
	}
}

func TestEligibilityRefusals(t *testing.T) {
	userChannel := iPhone("27.0")
	userChannel.Channel, userChannel.Scope = "user", "user"
	for _, tc := range []struct {
		name    string
		command string
		target  schema.Target
		code    Code
	}{
		{"mac lock", CommandDeviceLock, mac(), CodeUnsupportedPlatform},
		{"mac erase", CommandEraseDevice, mac(), CodeUnsupportedPlatform},
		{"mac clear passcode", CommandClearPasscode, mac(), CodeUnsupportedPlatform},
		{"missing discriminator", CommandEraseDevice, schema.Target{OS: "iOS", OSVersion: "27.0", Channel: "device", Enrollment: "device", Scope: "system"}, CodeUnsupportedPlatform},
		{"unknown OS version", CommandEraseDevice, iPhone(""), CodeInvalidTarget},
		{"user channel lock", CommandDeviceLock, userChannel, CodeUserChannel},
		{"user channel erase", CommandEraseDevice, userChannel, CodeUserChannel},
		{"user enrolment erase", CommandEraseDevice, userEnrollmentIPhone(), CodeUserEnrollment},
		{"user enrolment clear passcode", CommandClearPasscode, userEnrollmentIPhone(), CodeUserEnrollment},
		{"shared iPad clear passcode", CommandClearPasscode, sharedIPad(), CodeSharedIPad},
		{"unknown command", "RestartDevice", iPhone("27.0"), CodeInvalidRequest},
	} {
		t.Run(tc.name, func(t *testing.T) { wantRefusal(t, Eligible(tc.command, tc.target), tc.code) })
	}
	for _, tc := range []struct {
		name    string
		command string
		target  schema.Target
	}{
		{"supervised lock", CommandDeviceLock, iPhone("27.0")},
		{"user enrolment lock", CommandDeviceLock, userEnrollmentIPhone()},
		{"unsupervised erase", CommandEraseDevice, unsupervisedIPhone()},
		{"unsupervised clear passcode", CommandClearPasscode, unsupervisedIPhone()},
		{"shared iPad erase", CommandEraseDevice, sharedIPad()},
		{"shared iPad lock", CommandDeviceLock, sharedIPad()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := Eligible(tc.command, tc.target); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestIssuedAccessRight(t *testing.T) {
	target := iPhone("27.0")
	const all = int64(8191)
	if err := RequireIssuedAccessRight(CommandEraseDevice, target, all); err != nil {
		t.Fatal(err)
	}
	wantRefusal(t, RequireIssuedAccessRight(CommandEraseDevice, target, all&^8), CodeAccessRightMissing)
	wantRefusal(t, RequireIssuedAccessRight(CommandDeviceLock, target, all&^4), CodeAccessRightMissing)
	wantRefusal(t, RequireIssuedAccessRight(CommandClearPasscode, target, all&^4), CodeAccessRightMissing)
	wantRefusal(t, RequireIssuedAccessRight(CommandClearPasscode, target, -1), CodeAccessRightMissing)
}

func TestDeviceLockGolden(t *testing.T) {
	raw, audit, err := BuildDeviceLock(iPhone("27.0"), fixedCommandUUID, LockRequest{Message: "Return to the IT desk", PhoneNumber: "+44 20 7946 0000"})
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "device-lock-message-phone.plist", raw)
	commandUUID, command := decodeCommand(t, raw)
	if commandUUID != fixedCommandUUID.String() {
		t.Fatalf("CommandUUID = %s", commandUUID)
	}
	assertSchemaKeys(t, CommandDeviceLock, command, iPhone("27.0"))
	if got := keys(command); !slices.Equal(got, []string{"Message", "PhoneNumber", "RequestType"}) {
		t.Fatalf("keys = %v", got)
	}
	if audit != (AuditOptions{Command: CommandDeviceLock, MessageIncluded: true, PhoneNumberIncluded: true}) {
		t.Fatalf("audit = %+v", audit)
	}

	raw, _, err = BuildDeviceLock(userEnrollmentIPhone(), fixedCommandUUID, LockRequest{})
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "device-lock-bare.plist", raw)
	_, command = decodeCommand(t, raw)
	if got := keys(command); !slices.Equal(got, []string{"RequestType"}) {
		t.Fatalf("keys = %v", got)
	}
}

func TestDeviceLockRefusals(t *testing.T) {
	long := strings.Repeat("a", MaximumFieldLength+1)
	for name, r := range map[string]LockRequest{"control character": {Message: "line\nbreak"}, "too long": {Message: long}, "padded": {PhoneNumber: " 123"}, "invalid UTF-8": {Message: "\xff"}} {
		t.Run(name, func(t *testing.T) {
			_, _, err := BuildDeviceLock(iPhone("27.0"), fixedCommandUUID, r)
			wantRefusal(t, err, CodeInvalidRequest)
		})
	}
	// Apple: Message and PhoneNumber do not apply to a Shared iPad. The text is
	// refused rather than silently dropped; a bare Lock is still allowed.
	_, _, err := BuildDeviceLock(sharedIPad(), fixedCommandUUID, LockRequest{Message: "hello"})
	wantRefusal(t, err, CodeOptionUnavailable)
	if _, _, err = BuildDeviceLock(sharedIPad(), fixedCommandUUID, LockRequest{}); err != nil {
		t.Fatal(err)
	}
	_, _, err = BuildDeviceLock(iPhone("27.0"), uuid.Nil, LockRequest{})
	wantRefusal(t, err, CodeInvalidRequest)
}

func TestEraseDeviceGolden(t *testing.T) {
	for _, tc := range []struct {
		file    string
		target  schema.Target
		request EraseRequest
		keys    []string
		audit   AuditOptions
	}{
		{"erase-bare.plist", iPhone("27.0"), EraseRequest{}, []string{"RequestType"}, AuditOptions{Command: CommandEraseDevice, ReturnToService: ReturnToServiceNotRequested}},
		{"erase-preserve-data-plan-disallow-proximity.plist", iPhone("27.0"), EraseRequest{PreserveDataPlan: true, DisallowProximitySetup: true}, []string{"DisallowProximitySetup", "PreserveDataPlan", "RequestType"}, AuditOptions{Command: CommandEraseDevice, PreserveDataPlan: true, DisallowProximitySetup: true, ReturnToService: ReturnToServiceNotRequested}},
		{"erase-shared-ipad-preserve-data-plan.plist", sharedIPad(), EraseRequest{PreserveDataPlan: true}, []string{"PreserveDataPlan", "RequestType"}, AuditOptions{Command: CommandEraseDevice, PreserveDataPlan: true, ReturnToService: ReturnToServiceNotRequested}},
		{"erase-unsupervised.plist", unsupervisedIPhone(), EraseRequest{DisallowProximitySetup: true}, []string{"DisallowProximitySetup", "RequestType"}, AuditOptions{Command: CommandEraseDevice, DisallowProximitySetup: true, ReturnToService: ReturnToServiceNotRequested}},
	} {
		t.Run(tc.file, func(t *testing.T) {
			raw, audit, err := BuildEraseDevice(tc.target, fixedCommandUUID, tc.request)
			if err != nil {
				t.Fatal(err)
			}
			golden(t, tc.file, raw)
			_, command := decodeCommand(t, raw)
			assertSchemaKeys(t, CommandEraseDevice, command, tc.target)
			if got := keys(command); !slices.Equal(got, tc.keys) {
				t.Fatalf("keys = %v, want %v", got, tc.keys)
			}
			for _, forbidden := range []string{"PIN", "ObliterationBehavior", "ReturnToService"} {
				if _, ok := command[forbidden]; ok {
					t.Fatalf("iOS Erase emitted %s", forbidden)
				}
			}
			if audit != tc.audit {
				t.Fatalf("audit = %+v, want %+v", audit, tc.audit)
			}
		})
	}
}

func TestEraseDeviceRefusals(t *testing.T) {
	_, _, err := BuildEraseDevice(sharedIPad(), fixedCommandUUID, EraseRequest{DisallowProximitySetup: true})
	wantRefusal(t, err, CodeOptionUnavailable)
	_, _, err = BuildEraseDevice(iPhone("11.2"), fixedCommandUUID, EraseRequest{DisallowProximitySetup: true})
	wantRefusal(t, err, CodeOptionUnavailable)
	_, _, err = BuildEraseDevice(iPhone("10.3"), fixedCommandUUID, EraseRequest{PreserveDataPlan: true})
	wantRefusal(t, err, CodeOptionUnavailable)
	// Apple: before iOS 14, DisallowProximitySetup must not be combined.
	_, _, err = BuildEraseDevice(iPhone("13.7"), fixedCommandUUID, EraseRequest{PreserveDataPlan: true, DisallowProximitySetup: true})
	wantRefusal(t, err, CodeOptionUnavailable)
	if _, _, err = BuildEraseDevice(iPhone("14.0"), fixedCommandUUID, EraseRequest{PreserveDataPlan: true, DisallowProximitySetup: true}); err != nil {
		t.Fatal(err)
	}
	_, _, err = BuildEraseDevice(userEnrollmentIPhone(), fixedCommandUUID, EraseRequest{})
	wantRefusal(t, err, CodeUserEnrollment)
	_, _, err = BuildEraseDevice(mac(), fixedCommandUUID, EraseRequest{})
	wantRefusal(t, err, CodeUnsupportedPlatform)
}

func rtsMaterial() *ReturnToServiceMaterial {
	return &ReturnToServiceMaterial{WiFiProfileData: []byte(sentinelWiFi), MDMProfileData: []byte(sentinelProfile), BootstrapToken: []byte(sentinelBootstrap), ShouldRetryEnrollment: true}
}

// The RTS gate: every Return to Service request is refused on every target,
// supervised ADE iOS 27 included, until BMC-0133.01's ADE writer and the
// reviewed owner-plan authoring exist. The refusal carries no material.
func TestReturnToServiceIsGatedOnEveryTarget(t *testing.T) {
	if ReturnToServiceEnabled {
		t.Fatal("Return to Service must stay disabled until BMC-0133.01 AC3 is satisfied")
	}
	for name, target := range map[string]schema.Target{"supervised ADE iOS 27": iPhone("27.0"), "unsupervised": unsupervisedIPhone(), "shared iPad": sharedIPad()} {
		t.Run(name, func(t *testing.T) {
			raw, audit, err := BuildEraseDevice(target, fixedCommandUUID, EraseRequest{PreserveDataPlan: true, ReturnToService: rtsMaterial()})
			wantRefusal(t, err, CodeReturnToServiceGated)
			if raw != nil {
				t.Fatal("a gated Erase produced command bytes")
			}
			assertNoSentinel(t, "error", err.Error())
			encoded, _ := json.Marshal(audit)
			assertNoSentinel(t, "audit", string(encoded))
		})
	}
	// An empty material struct is still a request for Return to Service.
	_, _, err := BuildEraseDevice(iPhone("27.0"), fixedCommandUUID, EraseRequest{ReturnToService: &ReturnToServiceMaterial{}})
	wantRefusal(t, err, CodeReturnToServiceGated)
}

func TestClearPasscodeMaterialisation(t *testing.T) {
	target := unsupervisedIPhone()
	token := []byte(sentinelUnlock)
	materialised, audit, err := MaterialiseClearPasscode(target, fixedCommandUUID, token)
	if err != nil {
		t.Fatal(err)
	}
	defer materialised.Destroy()
	if audit != (AuditOptions{Command: CommandClearPasscode, UnlockTokenSource: UnlockTokenFromEscrow}) {
		t.Fatalf("audit = %+v", audit)
	}
	raw := materialised.Bytes()
	_, command := decodeCommand(t, raw)
	assertSchemaKeys(t, CommandClearPasscode, command, target)
	if got := keys(command); !slices.Equal(got, []string{"RequestType", "UnlockToken"}) {
		t.Fatalf("keys = %v", got)
	}
	if got, ok := command["UnlockToken"].([]byte); !ok || !bytes.Equal(got, token) {
		t.Fatalf("UnlockToken = %T %v; want the escrowed bytes as plist data", command["UnlockToken"], command["UnlockToken"])
	}
	// The plaintext body is only reachable through Bytes; every other surface is
	// redacted, and Destroy zeroes the retained copy.
	materialised.Destroy()
	if b := materialised.Bytes(); b != nil {
		t.Fatal("Bytes after Destroy returned material")
	}
	clear(raw)

	for name, bad := range map[string][]byte{"missing token": nil, "empty token": {}, "oversized token": make([]byte, MaximumUnlockTokenLength+1)} {
		t.Run(name, func(t *testing.T) {
			_, _, err := MaterialiseClearPasscode(target, fixedCommandUUID, bad)
			wantRefusal(t, err, CodeUnlockTokenUnavailable)
		})
	}
	_, _, err = MaterialiseClearPasscode(userEnrollmentIPhone(), fixedCommandUUID, token)
	wantRefusal(t, err, CodeUserEnrollment)
	_, _, err = MaterialiseClearPasscode(sharedIPad(), fixedCommandUUID, token)
	wantRefusal(t, err, CodeSharedIPad)
	if !bytes.Equal(token, []byte(sentinelUnlock)) {
		t.Fatal("materialisation mutated the caller's token")
	}
}

func assertNoSentinel(t *testing.T, surface, text string) {
	t.Helper()
	for _, sentinel := range []string{sentinelUnlock, sentinelWiFi, sentinelProfile, sentinelBootstrap} {
		// A []byte secret can surface as text, base64 (JSON, plist data), hex
		// or Go's decimal byte-slice form; any of them is a leak.
		raw := []byte(sentinel)
		decimal := make([]string, len(raw))
		for i, b := range raw {
			decimal[i] = strconv.Itoa(int(b))
		}
		for _, form := range []string{sentinel, base64.StdEncoding.EncodeToString(raw)[:20], hex.EncodeToString(raw), strings.Join(decimal, " ")} {
			if strings.Contains(text, form) {
				t.Fatalf("%s leaked secret sentinel %s as %q: %s", surface, sentinel, form, text)
			}
		}
	}
}

// Secret-bearing values must not reach structured logs, fmt verbs, JSON or
// audit, whichever way a caller hands them to a logger.
func TestSecretMaterialNeverReachesLogsOrAudit(t *testing.T) {
	materialised, audit, err := MaterialiseClearPasscode(iPhone("27.0"), fixedCommandUUID, []byte(sentinelUnlock))
	if err != nil {
		t.Fatal(err)
	}
	defer materialised.Destroy()
	rts := rtsMaterial()
	var logs bytes.Buffer
	for _, handler := range []slog.Handler{slog.NewJSONHandler(&logs, nil), slog.NewTextHandler(&logs, nil)} {
		logger := slog.New(handler)
		logger.Info("clear passcode", "command", materialised, "audit", audit)
		logger.Info("rts", "material", rts, "pointer", *rts)
		logger.Info("any", slog.Any("command", materialised), slog.Any("material", rts))
	}
	assertNoSentinel(t, "structured log", logs.String())
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x"} {
		assertNoSentinel(t, "fmt "+verb, fmt.Sprintf(verb, materialised))
		assertNoSentinel(t, "fmt "+verb, fmt.Sprintf(verb, rts))
		assertNoSentinel(t, "fmt "+verb, fmt.Sprintf(verb, *rts))
	}
	for name, value := range map[string]any{"materialised": materialised, "rts": rts, "audit": audit} {
		encoded, err := json.Marshal(value)
		if name != "audit" {
			if err == nil {
				t.Fatalf("%s must refuse JSON encoding, got %s", name, encoded)
			}
			assertNoSentinel(t, name+" JSON error", err.Error())
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		assertNoSentinel(t, "audit JSON", string(encoded))
	}
}
