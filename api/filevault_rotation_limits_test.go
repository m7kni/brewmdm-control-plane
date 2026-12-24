package adminapi

import (
	"bytes"
	"testing"
)

func TestFileVaultRotationLimitsStrictReader(t *testing.T) {
	limits, err := FileVaultRotationLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	if limits.IntervalMonthsMinimum != 1 || limits.IntervalMonthsMaximum != 12 || limits.RetryHours != 24 || limits.OverdueDays != 7 || limits.SweepDevices != 64 {
		t.Fatalf("limits = %+v", limits)
	}
	admin, err := LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range [][]byte{
		bytes.Replace(fileVaultRotationLimitsJSON, []byte(`"formatVersion": 1`), []byte(`"formatVersion": 2`), 1),
		bytes.Replace(fileVaultRotationLimitsJSON, []byte(`"overdueDays"`), []byte(`"unknown"`), 1),
		bytes.Replace(fileVaultRotationLimitsJSON, []byte(`"overdueDays": 7`), []byte(`"overdueDays": 0`), 1),
		bytes.Replace(fileVaultRotationLimitsJSON, []byte(`"overdueDays": 7`), []byte(`"overdueDays": null`), 1),
		bytes.Replace(fileVaultRotationLimitsJSON, []byte(`"overdueDays": 7`), []byte(`"overdueDays": 1.5`), 1),
		bytes.Replace(fileVaultRotationLimitsJSON, []byte(`"formatVersion": 1`), []byte(`"formatVersion": 1,"formatVersion": 1`), 1),
		// The interval bounds have one source, the Owner API limits.
		bytes.Replace(fileVaultRotationLimitsJSON, []byte(`"formatVersion": 1`), []byte(`"formatVersion": 1,"intervalMonthsMinimum": 1`), 1),
		// The overdue grace must cover a retry spacing.
		bytes.Replace(fileVaultRotationLimitsJSON, []byte(`"retryHours": 24`), []byte(`"retryHours": 200`), 1),
		bytes.Replace(fileVaultRotationLimitsJSON, []byte(`"overdueDays": 7`), []byte(`"overdueDays": 28`), 1),
		bytes.Replace(fileVaultRotationLimitsJSON, []byte(`"sweepDevices": 64`), []byte(`"sweepDevices": 257`), 1),
		bytes.Replace(fileVaultRotationLimitsJSON, []byte(`"sweepDevices": 64`), []byte(`"sweepDevices": 65537`), 1),
		bytes.Replace(fileVaultRotationLimitsJSON, []byte(`"obsoleteAlarmRetentionDays"`), []byte(`"unknownRetention"`), 1),
		bytes.Replace(fileVaultRotationLimitsJSON, []byte(`"obsoleteAlarmRetentionDays": 30`), []byte(`"obsoleteAlarmRetentionDays": 0`), 1),
		bytes.Replace(fileVaultRotationLimitsJSON, []byte(`"alarmRetentionRows": 1000`), []byte(`"alarmRetentionRows": 65537`), 1),
		bytes.Replace(fileVaultRotationLimitsJSON, []byte(`"alarmRetentionRows": 1000`), []byte(`"alarmRetentionRows": 0`), 1),
		append(append([]byte{}, fileVaultRotationLimitsJSON...), []byte(`{}`)...),
	} {
		if _, err := parseFileVaultRotationLimits(raw, admin); err == nil {
			t.Fatalf("invalid limits admitted: %s", raw)
		}
	}
	// The cadence must still fit the Owner interval bounds it is read with.
	short := admin
	short.FileVaultRotationIntervalMinimumMonths, short.FileVaultRotationIntervalMaximumMonths = 0, 12
	if _, err := parseFileVaultRotationLimits(fileVaultRotationLimitsJSON, short); err == nil {
		t.Fatal("a zero minimum interval was admitted")
	}
}
