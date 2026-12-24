package adminapi

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"math"
	"strings"
	"sync"
)

//go:embed mdm-settings-limits.v1.json
var mdmSettingsLimitsJSON []byte

type MDMSettingsLimits struct {
	IdempotencyKeyMinimumASCIIBytes uint64 `json:"idempotencyKeyMinimumAsciiBytes"`
	IdempotencyKeyMaximumASCIIBytes uint64 `json:"idempotencyKeyMaximumAsciiBytes"`
	ReceiptBytes                    uint64 `json:"receiptBytes"`
	// ProfileUploadBytes bounds one raw configuration profile, on upload and in
	// the console before it is sent.
	ProfileUploadBytes uint64 `json:"profileUploadBytes"`
	// DeviceNameUTF8Bytes bounds the Settings DeviceName value.
	DeviceNameUTF8Bytes uint64 `json:"deviceNameUtf8Bytes"`
	// HostNameLabelASCIIBytes bounds the single DNS label used by ADE naming.
	HostNameLabelASCIIBytes uint64 `json:"hostNameLabelAsciiBytes"`
	// TimeZoneASCIIBytes bounds the IANA time zone name.
	TimeZoneASCIIBytes uint64 `json:"timeZoneAsciiBytes"`
	// WallpaperImageBytes bounds the decoded PNG or JPEG wallpaper image.
	WallpaperImageBytes uint64 `json:"wallpaperImageBytes"`
	// WallpaperImageDimensionPixels bounds each side of the PNG or JPEG.
	WallpaperImageDimensionPixels uint64 `json:"wallpaperImageDimensionPixels"`
	// ESIMServerURLASCIIBytes bounds the RefreshCellularPlans carrier URL.
	ESIMServerURLASCIIBytes uint64 `json:"esimServerUrlAsciiBytes"`
	// ConfirmationASCIIBytes bounds a typed confirmation phrase.
	ConfirmationASCIIBytes uint64 `json:"confirmationAsciiBytes"`
	// UserNameUTF8Bytes bounds the Shared iPad DeleteUser user name.
	UserNameUTF8Bytes uint64 `json:"userNameUtf8Bytes"`
	// SharedDeviceIntegerMaximum bounds every integer of the Shared iPad
	// SharedDeviceConfiguration item (a 32-bit signed integer on the device).
	SharedDeviceIntegerMaximum uint64 `json:"sharedDeviceIntegerMaximum"`
	// SharedDeviceSessionTimeoutMinimumSeconds is Apple's minimum user and
	// temporary session timeout; 0 removes the timeout.
	SharedDeviceSessionTimeoutMinimumSeconds uint64 `json:"sharedDeviceSessionTimeoutMinimumSeconds"`
	// SharedDeviceAutoLockMinimumSeconds is Apple's minimum AutoLockTime.
	SharedDeviceAutoLockMinimumSeconds uint64 `json:"sharedDeviceAutoLockMinimumSeconds"`
	// SharedDevicePasscodeGracePeriodMaximumSeconds is Apple's maximum
	// PasscodeLockGracePeriod.
	SharedDevicePasscodeGracePeriodMaximumSeconds uint64 `json:"sharedDevicePasscodeGracePeriodMaximumSeconds"`
	// ManagedAppleAccountDomainCount bounds the Shared iPad sign-in domains.
	ManagedAppleAccountDomainCount uint64 `json:"managedAppleAccountDomainCount"`
	// ManagedAppleAccountDomainASCIIBytes bounds one sign-in domain name.
	ManagedAppleAccountDomainASCIIBytes uint64 `json:"managedAppleAccountDomainAsciiBytes"`
}

func MDMSettingsLimitsV1() (MDMSettingsLimits, error) {
	return parseMDMSettingsLimits(mdmSettingsLimitsJSON)
}

var mdmSettingsLimitsOnce = sync.OnceValues(MDMSettingsLimitsV1)

// MDMIdempotencyKeyLengthOK reports whether n lies inside the owner MDM routes'
// Idempotency-Key bounds. A limits file that does not parse admits nothing.
func MDMIdempotencyKeyLengthOK(n int) bool {
	limits, err := mdmSettingsLimitsOnce()
	return err == nil && n >= 0 && uint64(n) >= limits.IdempotencyKeyMinimumASCIIBytes && uint64(n) <= limits.IdempotencyKeyMaximumASCIIBytes
}

// MDMIdempotencyKeyOK reports whether key is inside those bounds and holds only
// printable ASCII without spaces.
func MDMIdempotencyKeyOK(key string) bool {
	return MDMIdempotencyKeyLengthOK(len(key)) && !strings.ContainsFunc(key, func(c rune) bool { return c < '!' || c > '~' })
}

// MDMIdempotencyKeyLongEnough checks the minimum alone, for routes that bound
// the maximum elsewhere.
func MDMIdempotencyKeyLongEnough(n int) bool {
	limits, err := mdmSettingsLimitsOnce()
	return err == nil && n >= 0 && uint64(n) >= limits.IdempotencyKeyMinimumASCIIBytes
}

// MustMDMSettingsLimitsV1 is for route tables built once at start-up from the
// embedded file, which its test parses.
func MustMDMSettingsLimitsV1() MDMSettingsLimits {
	limits, err := mdmSettingsLimitsOnce()
	if err != nil {
		panic("invalid MDM Settings limits")
	}
	return limits
}

func parseMDMSettingsLimits(raw []byte) (MDMSettingsLimits, error) {
	invalid := errors.New("invalid MDM Settings limits")
	var out MDMSettingsLimits
	fields := map[string]*uint64{"idempotencyKeyMinimumAsciiBytes": &out.IdempotencyKeyMinimumASCIIBytes, "idempotencyKeyMaximumAsciiBytes": &out.IdempotencyKeyMaximumASCIIBytes, "receiptBytes": &out.ReceiptBytes, "profileUploadBytes": &out.ProfileUploadBytes,
		"deviceNameUtf8Bytes": &out.DeviceNameUTF8Bytes, "hostNameLabelAsciiBytes": &out.HostNameLabelASCIIBytes, "timeZoneAsciiBytes": &out.TimeZoneASCIIBytes, "wallpaperImageBytes": &out.WallpaperImageBytes,
		"wallpaperImageDimensionPixels": &out.WallpaperImageDimensionPixels,
		"esimServerUrlAsciiBytes":       &out.ESIMServerURLASCIIBytes, "confirmationAsciiBytes": &out.ConfirmationASCIIBytes,
		"userNameUtf8Bytes": &out.UserNameUTF8Bytes, "sharedDeviceIntegerMaximum": &out.SharedDeviceIntegerMaximum,
		"sharedDeviceSessionTimeoutMinimumSeconds": &out.SharedDeviceSessionTimeoutMinimumSeconds, "sharedDeviceAutoLockMinimumSeconds": &out.SharedDeviceAutoLockMinimumSeconds,
		"sharedDevicePasscodeGracePeriodMaximumSeconds": &out.SharedDevicePasscodeGracePeriodMaximumSeconds,
		"managedAppleAccountDomainCount":                &out.ManagedAppleAccountDomainCount, "managedAppleAccountDomainAsciiBytes": &out.ManagedAppleAccountDomainASCIIBytes}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return out, invalid
	}
	seen := map[string]bool{}
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok || seen[key] {
			return MDMSettingsLimits{}, invalid
		}
		seen[key] = true
		var number uint64
		if decoder.Decode(&number) != nil {
			return MDMSettingsLimits{}, invalid
		}
		if key == "formatVersion" {
			if number != 1 {
				return MDMSettingsLimits{}, invalid
			}
			continue
		}
		field, ok := fields[key]
		if !ok || number == 0 || number > math.MaxInt64 || number >= uint64(^uint(0)>>1) {
			return MDMSettingsLimits{}, invalid
		}
		*field = number
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') || !seen["formatVersion"] || len(seen) != len(fields)+1 {
		return MDMSettingsLimits{}, invalid
	}
	if _, err := decoder.Token(); err != io.EOF {
		return MDMSettingsLimits{}, invalid
	}
	// The wallpaper bound also sizes the route's request body, so keep it
	// well inside an int on every platform.
	// Every Shared iPad integer, and each of its minimums, fits in the
	// device's 32-bit signed integer.
	if out.IdempotencyKeyMinimumASCIIBytes > out.IdempotencyKeyMaximumASCIIBytes || out.WallpaperImageBytes > 16<<20 || out.ProfileUploadBytes > 16<<20 ||
		out.SharedDeviceIntegerMaximum > math.MaxInt32 || out.SharedDeviceSessionTimeoutMinimumSeconds > out.SharedDeviceIntegerMaximum ||
		out.SharedDeviceAutoLockMinimumSeconds > out.SharedDeviceIntegerMaximum || out.SharedDevicePasscodeGracePeriodMaximumSeconds > out.SharedDeviceIntegerMaximum {
		return MDMSettingsLimits{}, invalid
	}
	return out, nil
}
