package adminapi

import (
	"bytes"
	"math"
	"testing"
)

func TestMDMSettingsLimitsStrictReader(t *testing.T) {
	if _, err := MDMSettingsLimitsV1(); err != nil {
		t.Fatal(err)
	}
	for _, raw := range [][]byte{
		bytes.Replace(mdmSettingsLimitsJSON, []byte(`"formatVersion": 1`), []byte(`"formatVersion": 2`), 1),
		bytes.Replace(mdmSettingsLimitsJSON, []byte(`"receiptBytes"`), []byte(`"unknown"`), 1),
		bytes.Replace(mdmSettingsLimitsJSON, []byte(`"receiptBytes": 4096`), []byte(`"receiptBytes": 0`), 1),
		bytes.Replace(mdmSettingsLimitsJSON, []byte(`"profileUploadBytes": 1048576`), []byte(`"profileUploadBytes": 16777217`), 1),
		bytes.Replace(mdmSettingsLimitsJSON, []byte(`,
  "profileUploadBytes": 1048576`), nil, 1),
		bytes.Replace(mdmSettingsLimitsJSON, []byte(`"receiptBytes": 4096`), []byte(`"receiptBytes": null`), 1),
		bytes.Replace(mdmSettingsLimitsJSON, []byte(`"receiptBytes": 4096`), []byte(`"receiptBytes": 1.5`), 1),
		bytes.Replace(mdmSettingsLimitsJSON, []byte(`"formatVersion": 1`), []byte(`"formatVersion": 1,"formatVersion": 1`), 1),
		bytes.Replace(mdmSettingsLimitsJSON, []byte(`"idempotencyKeyMinimumAsciiBytes": 16`), []byte(`"idempotencyKeyMinimumAsciiBytes": 999`), 1),
		append(append([]byte{}, mdmSettingsLimitsJSON...), []byte(`{}`)...),
		bytes.Replace(mdmSettingsLimitsJSON, []byte(`"wallpaperImageBytes": 2097152`), []byte(`"wallpaperImageBytes": 16777217`), 1),
		bytes.Replace(mdmSettingsLimitsJSON, []byte(`,
  "confirmationAsciiBytes": 64`), nil, 1),
		bytes.Replace(mdmSettingsLimitsJSON, []byte(`"deviceNameUtf8Bytes": 255`), []byte(`"deviceNameUtf8Bytes": 0`), 1),
		bytes.Replace(mdmSettingsLimitsJSON, []byte(`"sharedDeviceIntegerMaximum": 2147483647`), []byte(`"sharedDeviceIntegerMaximum": 2147483648`), 1),
		bytes.Replace(mdmSettingsLimitsJSON, []byte(`"sharedDeviceAutoLockMinimumSeconds": 120`), []byte(`"sharedDeviceAutoLockMinimumSeconds": 2147483648`), 1),
		bytes.Replace(mdmSettingsLimitsJSON, []byte(`,
  "managedAppleAccountDomainAsciiBytes": 253`), nil, 1),
	} {
		if _, err := parseMDMSettingsLimits(raw); err == nil {
			t.Fatalf("invalid limits admitted: %s", raw)
		}
	}
}

func TestMDMProfileUploadAndIdempotencyBoundsAreRead(t *testing.T) {
	limits, err := MDMSettingsLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	if limits.ProfileUploadBytes != 1<<20 {
		t.Fatalf("profile upload bound = %d", limits.ProfileUploadBytes)
	}
	lo, hi := limits.IdempotencyKeyMinimumASCIIBytes, limits.IdempotencyKeyMaximumASCIIBytes
	if lo > math.MaxInt32 {
		t.Fatalf("idempotency key minimum out of range: %d", lo)
	}
	if hi > math.MaxInt32 {
		t.Fatalf("idempotency key maximum out of range: %d", hi)
	}
	lower, upper := int(lo), int(hi) //nolint:gosec // both bounded by math.MaxInt32 above.
	for n, want := range map[int]bool{lower - 1: false, lower: true, upper: true, upper + 1: false, -1: false} {
		if got := MDMIdempotencyKeyLengthOK(n); got != want {
			t.Fatalf("length %d: got %v, want %v", n, got, want)
		}
	}
	if MDMIdempotencyKeyLongEnough(lower-1) || !MDMIdempotencyKeyLongEnough(upper+1) {
		t.Fatal("minimum-only check ignores the minimum or applies the maximum")
	}
}
