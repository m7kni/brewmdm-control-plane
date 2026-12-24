package destructive

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/iosdestructive"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/micromdm/plist"
)

var fixedUUID = uuid.MustParse("0b6f3c1e-9f5a-4e2b-8c7d-1a2b3c4d5e6f")

func appleSilicon(v bool) *bool { return &v }

func macTarget() MacTarget {
	return MacTarget{Target: schema.Target{OS: "macOS", OSVersion: "27.0", Channel: "device", Enrollment: "device", Scope: "system", Platform: "macos", ModelFamily: "Mac", SupervisionKnown: true}, AppleSilicon: appleSilicon(true)}
}

func decodeCommand(t *testing.T, raw []byte) (string, map[string]any) {
	t.Helper()
	var payload struct {
		CommandUUID string
		Command     map[string]any
	}
	if err := plist.Unmarshal(raw, &payload); err != nil {
		t.Fatal(err)
	}
	return payload.CommandUUID, payload.Command
}

func TestConfirmationPhraseIsVerbAndFullEnrolmentUUID(t *testing.T) {
	for command, want := range map[string]string{
		CommandDeviceLock:    "LOCK 0b6f3c1e-9f5a-4e2b-8c7d-1a2b3c4d5e6f",
		CommandEraseDevice:   "ERASE 0b6f3c1e-9f5a-4e2b-8c7d-1a2b3c4d5e6f",
		CommandClearPasscode: "CLEAR PASSCODE 0b6f3c1e-9f5a-4e2b-8c7d-1a2b3c4d5e6f",
		"RestartDevice":      "",
	} {
		if got := ConfirmationPhrase(command, fixedUUID); got != want {
			t.Fatalf("%s phrase=%q want %q", command, got, want)
		}
	}
}

func TestValidRequestIsClosedPerCommand(t *testing.T) {
	ok := func(r Request) Request { r.Confirmation = "x"; return r }
	for name, tc := range map[string]struct {
		r    Request
		want bool
	}{
		"lock":                   {ok(Request{Command: CommandDeviceLock}), true},
		"lock pin":               {ok(Request{Command: CommandDeviceLock, PIN: "012345"}), true},
		"lock short pin":         {ok(Request{Command: CommandDeviceLock, PIN: "01234"}), false},
		"lock alpha pin":         {ok(Request{Command: CommandDeviceLock, PIN: "01234a"}), false},
		"lock unicode digit pin": {ok(Request{Command: CommandDeviceLock, PIN: "01234٥"}), false},
		"lock padded message":    {ok(Request{Command: CommandDeviceLock, Message: " x"}), false},
		"lock control message":   {ok(Request{Command: CommandDeviceLock, Message: "a\nb"}), false},
		"lock long message":      {ok(Request{Command: CommandDeviceLock, Message: strings.Repeat("m", MaximumFieldLength+1)}), false},
		"lock erase option":      {ok(Request{Command: CommandDeviceLock, PreserveDataPlan: true}), false},
		"erase options":          {ok(Request{Command: CommandEraseDevice, PreserveDataPlan: true, DisallowProximitySetup: true}), true},
		"erase pin":              {ok(Request{Command: CommandEraseDevice, PIN: "012345"}), false},
		"erase message":          {ok(Request{Command: CommandEraseDevice, Message: "x"}), false},
		"clear passcode":         {ok(Request{Command: CommandClearPasscode}), true},
		"clear passcode option":  {ok(Request{Command: CommandClearPasscode, DisallowProximitySetup: true}), false},
		"unknown":                {ok(Request{Command: "RestartDevice"}), false},
		"missing confirmation":   {Request{Command: CommandEraseDevice}, false},
		"oversize confirmation":  {Request{Command: CommandEraseDevice, Confirmation: strings.Repeat("E", 65)}, false},
	} {
		if got := ValidRequest(tc.r); got != tc.want {
			t.Fatalf("%s ValidRequest=%v want %v", name, got, tc.want)
		}
	}
}

func TestRequestNeverFormatsItsSecrets(t *testing.T) {
	r := Request{Command: CommandDeviceLock, PIN: "482913", Message: "message-value"}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
		if out := fmt.Sprintf(verb, r); strings.Contains(out, "482913") || strings.Contains(out, "message-value") {
			t.Fatalf("%s rendered a secret: %s", verb, out)
		}
	}
}

// Structural goldens of the exact Mac bodies: the queued Lock body has no PIN,
// the delivered one has exactly the operator's PIN, and Erase always carries
// DoNotObliterate and nothing else.
func TestMacBodies(t *testing.T) {
	lock, err := BuildMacDeviceLock(macTarget(), fixedUUID, Request{Command: CommandDeviceLock, Message: "Return to IT", PhoneNumber: "+44 20 0000 0000", PIN: "482913"})
	if err != nil {
		t.Fatal(err)
	}
	commandUUID, queued := decodeCommand(t, lock.Queued)
	_, delivered := decodeCommand(t, lock.Delivered)
	if commandUUID != fixedUUID.String() ||
		fmt.Sprint(queued) != fmt.Sprint(map[string]any{"RequestType": "DeviceLock", "Message": "Return to IT", "PhoneNumber": "+44 20 0000 0000"}) ||
		fmt.Sprint(delivered) != fmt.Sprint(map[string]any{"RequestType": "DeviceLock", "Message": "Return to IT", "PhoneNumber": "+44 20 0000 0000", "PIN": "482913"}) ||
		lock.Options != (MacOptions{MessageIncluded: true, PhoneNumberIncluded: true, PINIncluded: true}) {
		t.Fatalf("lock queued=%v delivered=%v options=%+v", queued, delivered, lock.Options)
	}
	erase, err := BuildMacEraseDevice(macTarget(), fixedUUID, Request{Command: CommandEraseDevice})
	if err != nil {
		t.Fatal(err)
	}
	_, body := decodeCommand(t, erase.Queued)
	if fmt.Sprint(body) != fmt.Sprint(map[string]any{"RequestType": "EraseDevice", "ObliterationBehavior": "DoNotObliterate"}) || string(erase.Queued) != string(erase.Delivered) || erase.Options.Obliteration != MacObliterationBehavior || erase.Options.PINIncluded {
		t.Fatalf("erase=%v options=%+v", body, erase.Options)
	}
}

func TestMacEligibility(t *testing.T) {
	code := func(err error) iosdestructive.Code {
		var refusal *iosdestructive.Refusal
		if !errors.As(err, &refusal) {
			return ""
		}
		return refusal.Code
	}
	with := func(edit func(*MacTarget)) MacTarget { m := macTarget(); edit(&m); return m }
	for name, tc := range map[string]struct {
		command string
		target  MacTarget
		want    iosdestructive.Code
	}{
		"lock":              {CommandDeviceLock, macTarget(), ""},
		"erase":             {CommandEraseDevice, macTarget(), ""},
		"clear passcode":    {CommandClearPasscode, macTarget(), iosdestructive.CodeUnsupportedPlatform},
		"macOS 26":          {CommandEraseDevice, with(func(m *MacTarget) { m.Target.OSVersion = "26.9" }), iosdestructive.CodeUnsupportedPlatform},
		"unknown silicon":   {CommandEraseDevice, with(func(m *MacTarget) { m.AppleSilicon = nil }), iosdestructive.CodeUnsupportedPlatform},
		"intel":             {CommandEraseDevice, with(func(m *MacTarget) { m.AppleSilicon = appleSilicon(false) }), iosdestructive.CodeUnsupportedPlatform},
		"user enrollment":   {CommandDeviceLock, with(func(m *MacTarget) { m.Target.Enrollment = "user" }), iosdestructive.CodeUserEnrollment},
		"user channel":      {CommandDeviceLock, with(func(m *MacTarget) { m.Target.Channel, m.Target.Scope = "user", "user" }), iosdestructive.CodeUserChannel},
		"iPhone":            {CommandDeviceLock, with(func(m *MacTarget) { m.Target.OS, m.Target.Platform, m.Target.ModelFamily = "iOS", "ios", "iPhone" }), iosdestructive.CodeUnsupportedPlatform},
		"no discriminator":  {CommandDeviceLock, with(func(m *MacTarget) { m.Target.Platform = "" }), iosdestructive.CodeUnsupportedPlatform},
		"malformed version": {CommandDeviceLock, with(func(m *MacTarget) { m.Target.OSVersion = "twenty-seven" }), iosdestructive.CodeInvalidTarget},
	} {
		if got := code(MacEligible(tc.command, tc.target)); got != tc.want {
			t.Fatalf("%s code=%q want %q", name, got, tc.want)
		}
	}
	if code(RequireMacIssuedAccessRight(CommandEraseDevice, macTarget(), 8191&^8)) != iosdestructive.CodeAccessRightMissing ||
		code(RequireMacIssuedAccessRight(CommandDeviceLock, macTarget(), 8191&^4)) != iosdestructive.CodeAccessRightMissing ||
		RequireMacIssuedAccessRight(CommandDeviceLock, macTarget(), 4) != nil || RequireMacIssuedAccessRight(CommandEraseDevice, macTarget(), 8) != nil {
		t.Fatal("issued access right bits 4 (Lock) and 8 (Erase) are not enforced")
	}
	if _, err := BuildMacDeviceLock(macTarget(), fixedUUID, Request{Command: CommandDeviceLock}); code(err) != iosdestructive.CodeInvalidRequest {
		t.Fatalf("Mac Lock without PIN err=%v", err)
	}
	if _, err := BuildMacEraseDevice(macTarget(), fixedUUID, Request{Command: CommandEraseDevice, DisallowProximitySetup: true}); code(err) != iosdestructive.CodeOptionUnavailable {
		t.Fatalf("Mac Erase with an iOS option err=%v", err)
	}
}

func TestClearPasscodePlaceholderCarriesNoToken(t *testing.T) {
	raw, err := ClearPasscodePlaceholder(fixedUUID)
	if err != nil {
		t.Fatal(err)
	}
	commandUUID, body := decodeCommand(t, raw)
	if commandUUID != fixedUUID.String() || fmt.Sprint(body) != fmt.Sprint(map[string]any{"RequestType": "ClearPasscode"}) {
		t.Fatalf("placeholder=%v", body)
	}
}
