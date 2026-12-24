package command

import (
	"regexp"
	"strconv"
	"strings"
)

// Failure is what an operator may see of a failed command: the device's error
// domain and numeric code, when it gave them, and a sentence of our own.
type Failure struct {
	Domain *string
	Code   *string
	Reason string
}

// HistoryFailure projects only the device's error domain, its numeric code and
// a fixed reason. Device-supplied descriptions can echo secrets from a command
// and must not become operator-facing text, even after result redaction. A
// domain is shown only when it is shaped like one of Apple's, and for a hosted
// install only when it is one of those listed.
func HistoryFailure(status string, raw []byte) Failure {
	failure := Failure{Reason: "The device rejected the command. No safe error detail was reported."}
	if status == "CommandFormatError" {
		failure.Reason = "The device rejected the command format."
	}
	if len(raw) == 0 || len(raw) > maximumResultsBytes {
		return failure
	}
	parsed, _, err := parseResultPlist(raw)
	if err != nil {
		return failure
	}
	if refused, accepted := refusedSettings(parsed); len(refused) != 0 {
		return settingsFailure(refused, accepted)
	}
	detail := firstDeviceError(parsed["ErrorChain"])
	if isHostedInstallReply(parsed) {
		detail = detail.hosted()
	}
	failure.Domain, failure.Code = detail.domain, detail.code
	if detail.is("MCMDMErrorDomain", LostModeErrorCode) {
		failure.Reason = "The device is in Lost Mode."
	}
	return failure
}

// deviceError is the first entry of an ErrorChain that carries a numeric code.
// named is the domain exactly as the device gave it: never show or store it.
type deviceError struct{ domain, code, named *string }

func (e deviceError) is(domain string, code int) bool {
	return e.domain != nil && *e.domain == domain && e.code != nil && *e.code == strconv.Itoa(code)
}

// errorDomainShape admits Apple's NSError domains, such as MCMDMErrorDomain. A
// device could put any text in the field, so nothing else is shown or kept.
var errorDomainShape = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9.]{0,63}ErrorDomain$`)

func firstDeviceError(value any) deviceError {
	chain, _ := value.([]any)
	for _, item := range chain {
		entry, _ := item.(map[string]any)
		var number string
		switch code := entry["ErrorCode"].(type) {
		case int64:
			number = strconv.FormatInt(code, 10)
		case uint64:
			number = strconv.FormatUint(code, 10)
		default:
			continue
		}
		detail := deviceError{code: &number}
		if domain, ok := entry["ErrorDomain"].(string); ok {
			detail.named = &domain
			if errorDomainShape.MatchString(domain) {
				detail.domain = &domain
			}
		}
		return detail
	}
	return deviceError{}
}

// AutomaticTimeRestriction names the restriction that makes a device refuse a
// time zone, as an operator reads it.
const AutomaticTimeRestriction = `"force automatic date and time" restriction`

// SettingAccepted reports whether a Settings reply says the device applied one
// item. The status of the command does not answer that.
func SettingAccepted(raw []byte, item string) bool {
	if len(raw) == 0 || len(raw) > maximumResultsBytes {
		return false
	}
	parsed, _, err := parseResultPlist(raw)
	if err != nil {
		return false
	}
	accepted := false
	items, _ := parsed["Settings"].([]any)
	for _, value := range items {
		result, _ := value.(map[string]any)
		if result["Item"] != item {
			continue
		}
		if result["Status"] != "Acknowledged" {
			return false
		}
		accepted = true
	}
	return accepted
}

// The error a device gives for a setting that a restriction blocks.
const (
	settingsErrorDomain        = "DMCSettingsErrorDomain"
	settingRestrictedErrorCode = 28003
)

// settingNames are the Settings items the server sends, as an operator reads
// them. A refused item outside this list is not named: its text is the device's.
var settingNames = map[string]string{
	"AppAnalytics":              "app analytics",
	"ApplicationAttributes":     "the app attributes",
	"ApplicationConfiguration":  "the app configuration",
	"Bluetooth":                 "Bluetooth",
	"DataRoaming":               "data roaming",
	"DeviceName":                "the device name",
	"DiagnosticSubmission":      "diagnostic submission",
	"HostName":                  "the host name",
	"MDMOptions":                "the Activation Lock option",
	"PersonalHotspot":           "Personal Hotspot",
	"SharedDeviceConfiguration": "the shared device configuration",
	"TimeZone":                  "the time zone",
	"Wallpaper":                 "the wallpaper",
}

// refusedSetting is one Settings item the device did not apply. item is empty
// when the device named one the server does not send.
type refusedSetting struct {
	item   string
	status string
	deviceError
}

// refusedSettings reads the per-item results of a Settings reply. Apple reports
// each item separately: the status of the command says only that the device
// processed it. Each item is listed once, and accepted reports whether the
// device applied any other.
func refusedSettings(parsed map[string]any) (refused []refusedSetting, accepted bool) {
	items, _ := parsed["Settings"].([]any)
	seen := map[string]bool{}
	for _, value := range items {
		result, _ := value.(map[string]any)
		status, _ := result["Status"].(string)
		switch status {
		case "Acknowledged":
			accepted = true
		case "Error", "CommandFormatError":
			item, _ := result["Item"].(string)
			if _, known := settingNames[item]; !known {
				item = ""
			}
			if !seen[item] {
				seen[item] = true
				refused = append(refused, refusedSetting{item: item, status: status, deviceError: firstDeviceError(result["ErrorChain"])})
			}
		}
	}
	return refused, accepted
}

func settingsFailure(refused []refusedSetting, accepted bool) Failure {
	var failure Failure
	var sentences []string
	for _, setting := range refused {
		if failure.Code == nil {
			failure.Domain, failure.Code = setting.domain, setting.code
		}
		name := settingNames[setting.item]
		if name == "" {
			name = "a setting"
		}
		sentences = append(sentences, "The device rejected the change to "+name+".")
		if setting.is(settingsErrorDomain, settingRestrictedErrorCode) {
			sentences = append(sentences, "A restriction on the device blocks it.")
			if setting.item == "TimeZone" {
				sentences = append(sentences, "The likely cause is the "+AutomaticTimeRestriction+".")
			}
		}
	}
	if accepted {
		sentences = append(sentences, "The device accepted the other settings in the command.")
	}
	failure.Reason = strings.Join(sentences, " ")
	return failure
}

// settledStatus is the status a device's answer settles its command with. It is
// the reported one, except that a Settings command whose item was refused is an
// Error although the device acknowledged the command. Everything that acts on a
// Settings result follows from this.
func settledStatus(requestType, status string, raw []byte) string {
	if requestType != "Settings" || status != "Acknowledged" || len(raw) == 0 || len(raw) > maximumResultsBytes {
		return status
	}
	parsed, _, err := parseResultPlist(raw)
	if err != nil {
		return status
	}
	if refused, _ := refusedSettings(parsed); len(refused) != 0 {
		return "Error"
	}
	return status
}
