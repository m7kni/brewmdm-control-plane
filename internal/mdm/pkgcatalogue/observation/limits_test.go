package observation

import (
	"bytes"
	"testing"
	"time"
)

func TestPackageCatalogueLimitsStrictReader(t *testing.T) {
	limits, err := LimitsV1()
	if err != nil || limits.PackageBytes <= 0 || limits.AssignmentAttempts != 3 || limits.InventoryFreshness != 24*time.Hour || limits.ReconcileEnrolments != 100 || limits.VersionComponents != 16 || limits.VersionComponentDigits != 9 || limits.ObservedVersionBytes != 255 || limits.LiveAssignmentsPerItem != 100 || limits.SelfServiceDeviceSubmissions != 200 || limits.SelfServiceDeviceWindow != 24*time.Hour || limits.HostedURLLifetime != 30*time.Minute {
		t.Fatalf("limits = %+v, %v", limits, err)
	}
	for _, raw := range [][]byte{
		bytes.Replace(limitsJSON, []byte(`"formatVersion": 1`), []byte(`"formatVersion": 2`), 1),
		bytes.Replace(limitsJSON, []byte(`"packageBytes"`), []byte(`"unknown"`), 1),
		bytes.Replace(limitsJSON, []byte(`"packageBytes": 8589934592`), []byte(`"packageBytes": 0`), 1),
		bytes.Replace(limitsJSON, []byte(`"packageBytes": 8589934592`), []byte(`"packageBytes": 1.5`), 1),
		bytes.Replace(limitsJSON, []byte(`"packageBytes": 8589934592`), []byte(`"packageBytes": 99999999999999`), 1),
		bytes.Replace(limitsJSON, []byte(`"formatVersion": 1`), []byte(`"formatVersion": 1, "formatVersion": 1`), 1),
		append(bytes.Clone(limitsJSON), []byte(`{}`)...),
		bytes.Replace(limitsJSON, []byte(`,
  "assignmentAttempts": 3`), nil, 1),
		bytes.Replace(limitsJSON, []byte(`"assignmentAttempts": 3`), []byte(`"assignmentAttempts": 0`), 1),
		bytes.Replace(limitsJSON, []byte(`"inventoryFreshnessSeconds": 86400`), []byte(`"inventoryFreshnessSeconds": 59`), 1),
		bytes.Replace(limitsJSON, []byte(`"reconcileEnrolments": 100`), []byte(`"reconcileEnrolments": 1001`), 1),
		bytes.Replace(limitsJSON, []byte(`"versionComponentDigits": 9`), []byte(`"versionComponentDigits": 19`), 1),
		bytes.Replace(limitsJSON, []byte(`"versionComponents": 16`), []byte(`"versionComponents": 0`), 1),
		bytes.Replace(limitsJSON, []byte(`"observedVersionBytes": 255`), []byte(`"observedVersionBytes": 256`), 1),
		bytes.Replace(limitsJSON, []byte(`"liveAssignmentsPerItem": 100`), []byte(`"liveAssignmentsPerItem": 0`), 1),
		bytes.Replace(limitsJSON, []byte(`"selfServiceDeviceSubmissions": 200`), []byte(`"selfServiceDeviceSubmissions": 0`), 1),
		bytes.Replace(limitsJSON, []byte(`"selfServiceDeviceWindowSeconds": 86400`), []byte(`"selfServiceDeviceWindowSeconds": 59`), 1),
		bytes.Replace(limitsJSON, []byte(`"hostedUrlLifetimeSeconds": 1800`), []byte(`"hostedUrlLifetimeSeconds": 59`), 1),
		bytes.Replace(limitsJSON, []byte(`"hostedUrlLifetimeSeconds": 1800`), []byte(`"hostedUrlLifetimeSeconds": 1801`), 1),
		bytes.Replace(limitsJSON, []byte(`,
  "hostedUrlLifetimeSeconds": 1800`), nil, 1),
	} {
		if _, err := parseLimits(raw); err == nil {
			t.Fatalf("invalid limits admitted: %s", raw)
		}
	}
}

// The first reviewed vendor ZIP (a public Amazon WorkSpaces download of
// 258689123 bytes, measured on 2026-12-12) must fit the outer ZIP bound.
func TestZIPBoundAdmitsTheMeasuredVendorArchive(t *testing.T) {
	limits, err := LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	const measured = 258689123
	if limits.ZIPBytes < measured {
		t.Fatalf("ZIPBytes = %d, below the measured vendor archive of %d bytes", limits.ZIPBytes, measured)
	}
}
