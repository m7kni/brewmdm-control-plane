package command

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/micromdm/plist"
)

const deviceText = "synthetic-private-device-text"

func settingsReply(t *testing.T, items ...map[string]any) []byte {
	t.Helper()
	raw, err := plist.Marshal(map[string]any{"CommandUUID": "fixture", "Status": "Acknowledged", "Settings": items, "Echo": deviceText})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func settingResult(item, status string, chain ...map[string]any) map[string]any {
	result := map[string]any{"Item": item, "Status": status}
	if len(chain) != 0 {
		result["ErrorChain"] = chain
	}
	return result
}

func deviceErrorEntry(domain string, code int) map[string]any {
	return map[string]any{"ErrorDomain": domain, "ErrorCode": code, "LocalizedDescription": deviceText, "USEnglishDescription": deviceText}
}

func TestHistoryFailureExplainsRefusedSettings(t *testing.T) {
	restricted := deviceErrorEntry("DMCSettingsErrorDomain", 28003)
	for _, tc := range []struct {
		name                 string
		items                []map[string]any
		domain, code, reason string
	}{
		{
			"restricted time zone", []map[string]any{settingResult("TimeZone", "Error", restricted)}, "DMCSettingsErrorDomain", "28003",
			`The device rejected the change to the time zone. A restriction on the device blocks it. The likely cause is the "force automatic date and time" restriction.`,
		},
		{
			"another code on the time zone", []map[string]any{settingResult("TimeZone", "Error", deviceErrorEntry("DMCSettingsErrorDomain", 28001))}, "DMCSettingsErrorDomain", "28001",
			"The device rejected the change to the time zone.",
		},
		{
			"one of two", []map[string]any{settingResult("DeviceName", "Acknowledged"), settingResult("HostName", "Error", restricted)}, "DMCSettingsErrorDomain", "28003",
			"The device rejected the change to the host name. A restriction on the device blocks it. The device accepted the other settings in the command.",
		},
		{
			"both, one without a code", []map[string]any{settingResult("DeviceName", "CommandFormatError"), settingResult("HostName", "Error", restricted)}, "DMCSettingsErrorDomain", "28003",
			"The device rejected the change to the device name. The device rejected the change to the host name. A restriction on the device blocks it.",
		},
		{
			"no error chain", []map[string]any{settingResult("ApplicationAttributes", "Error")}, "", "",
			"The device rejected the change to the app attributes.",
		},
		{
			"device text in the item and domain", []map[string]any{settingResult(deviceText, "Error", deviceErrorEntry(deviceText, 7))}, "", "7",
			"The device rejected the change to a setting.",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := settingsReply(t, tc.items...)
			if got := settledStatus("Settings", "Acknowledged", raw); got != "Error" {
				t.Fatalf("settled status = %s, want Error", got)
			}
			got := HistoryFailure("Acknowledged", raw)
			text := func(value *string) string {
				if value == nil {
					return ""
				}
				return *value
			}
			if text(got.Domain) != tc.domain || text(got.Code) != tc.code || got.Reason != tc.reason {
				t.Fatalf("domain=%q code=%q reason=%q", text(got.Domain), text(got.Code), got.Reason)
			}
		})
	}
}

func TestSettledStatusFollowsOnlyAReportedRefusal(t *testing.T) {
	refused := settingsReply(t, settingResult("DeviceName", "Error"))
	for _, tc := range []struct {
		name, request, status string
		raw                   []byte
		want                  string
	}{
		{"accepted item", "Settings", "Acknowledged", settingsReply(t, settingResult("DeviceName", "Acknowledged")), "Acknowledged"},
		{"no items", "Settings", "Acknowledged", settingsReply(t), "Acknowledged"},
		{"no body", "Settings", "Acknowledged", nil, "Acknowledged"},
		{"unreadable body", "Settings", "Acknowledged", []byte("not a plist"), "Acknowledged"},
		{"deferred", "Settings", "NotNow", refused, "NotNow"},
		{"another command", "DeviceInformation", "Acknowledged", refused, "Acknowledged"},
		{"refused item", "Settings", "Acknowledged", refused, "Error"},
	} {
		if got := settledStatus(tc.request, tc.status, tc.raw); got != tc.want {
			t.Errorf("%s: settled status = %s, want %s", tc.name, got, tc.want)
		}
	}
}

func TestMachineFailsARefusedSetting(t *testing.T) {
	now := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	machine, enrolment := NewMachine(func() time.Time { return now }), uuid.New()
	if err := machine.Enqueue(QueueCommand{EnrolmentID: enrolment, UUID: "setting", RequestType: "Settings", Raw: []byte("body"), ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := machine.ReportAndNext(enrolment, Result{CommandUUID: "setting", Status: "Acknowledged", Raw: settingsReply(t, settingResult("DeviceName", "Error"))}); err != nil {
		t.Fatal(err)
	}
	if got, _ := machine.Command("setting"); got.State != StateFailed {
		t.Fatalf("state = %s, want failed", got.State)
	}
}

func TestAppConfigurationResultKeepsOnlyTheRefusal(t *testing.T) {
	refused := settingResult("ApplicationConfiguration", "Error", deviceErrorEntry("DMCSettingsErrorDomain", 28003))
	refused["Identifier"], refused["Configuration"] = "com.example.app", map[string]any{"Key": deviceText}
	stored := redactAppConfigurationResult(settingsReply(t, refused))
	if bytes.Contains(stored, []byte(deviceText)) || bytes.Contains(stored, []byte("com.example.app")) {
		t.Fatalf("stored result kept device text: %s", stored)
	}
	got := HistoryFailure("Acknowledged", stored)
	if got.Code == nil || *got.Code != "28003" || got.Domain == nil || *got.Domain != "DMCSettingsErrorDomain" ||
		got.Reason != "The device rejected the change to the app configuration. A restriction on the device blocks it." {
		t.Fatalf("stored refusal explains %+v", got)
	}
	marker := []byte("BREWMDM-REDACTED:ApplicationConfiguration")
	for _, raw := range [][]byte{nil, []byte(deviceText), settingsReply(t, settingResult("ApplicationConfiguration", "Acknowledged"))} {
		if got := redactAppConfigurationResult(raw); !bytes.Equal(got, marker) {
			t.Fatalf("stored result = %s, want the marker", got)
		}
	}
}

// A Mac can echo the signed package URL anywhere in its reply, so a hosted
// install keeps its error code and one of Apple's known domains, and nothing
// else that the Mac wrote. A URL signature is 43 letters and digits, so it can
// have the shape of a domain.
func TestHostedInstallResultKeepsOnlyTheError(t *testing.T) {
	chain := func(domain any) []any {
		return []any{map[string]any{"ErrorCode": -67050, "ErrorDomain": domain, "LocalizedDescription": deviceText, "USEnglishDescription": deviceText}}
	}
	encode := func(reply map[string]any) []byte {
		raw, err := plist.Marshal(reply)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	signature := strings.Repeat("Ab9", 14) + "Z"
	for _, tc := range []struct{ domain, want string }{
		{"NSOSStatusErrorDomain", "NSOSStatusErrorDomain"}, {"MCMDMErrorDomain", "MCMDMErrorDomain"}, {"ASDErrorDomain", "ASDErrorDomain"},
		{signature + "ErrorDomain", "other"}, {signature, "other"}, {"other", "other"}, {"", "other"},
		{deviceText, "other"}, {"https://example.test/" + deviceText + "/ErrorDomain", "other"},
	} {
		stored := redactHostedInstallResult(encode(map[string]any{
			"Status": "Error", "CommandUUID": deviceText, deviceText: "unknown key", "ErrorChain": chain(tc.domain),
		}))
		// A reply stored before the list still holds the domain as it came.
		earlier := encode(map[string]any{"BrewMDMRedacted": []string{"hosted-install.reply"}, "ErrorChain": chain(tc.domain)})
		for _, text := range []string{deviceText, "example.test", signature} {
			if bytes.Contains(stored, []byte(text)) {
				t.Errorf("domain %q: the stored result kept device text", tc.domain)
			}
		}
		for when, raw := range map[string][]byte{"stored now": stored, "stored earlier": earlier} {
			got := HistoryFailure("Error", raw)
			if got.Code == nil || *got.Code != "-67050" || got.Domain == nil || *got.Domain != tc.want {
				t.Errorf("domain %q, %s: the error does not read as %s -67050: %+v", tc.domain, when, tc.want, got)
			}
		}
	}
	unnamed := redactHostedInstallResult(encode(map[string]any{"ErrorChain": []any{map[string]any{"ErrorCode": 7}}}))
	if got := HistoryFailure("Error", unnamed); got.Code == nil || *got.Code != "7" || got.Domain != nil {
		t.Errorf("an error with no domain reads as %+v", got)
	}
	for _, raw := range [][]byte{nil, []byte(deviceText), bytes.Repeat([]byte("x"), maximumResultsBytes+1)} {
		stored := redactHostedInstallResult(raw)
		if bytes.Contains(stored, []byte(deviceText)) || HistoryFailure("Error", stored).Code != nil {
			t.Errorf("an unreadable reply stored %s", stored)
		}
	}
}
