package main

import (
	"bytes"
	"maps"
	"testing"
)

// An operator who copies before saving a bucket is told what to do first, and
// the command changes nothing.
func TestCopyPackagesAsksForASavedBucketFirst(t *testing.T) {
	_, _, _ = commandTelemetryCollector(t)
	h := startLedgerSchemaHarness(t)
	values := servingEnvironment("https://issuer.example.test")
	values["BREWMDM_DEPLOYMENT_ENVIRONMENT"] = "development"
	values["BREWMDM_MDM_DEVICE_ORIGIN"] = splitDeviceOrigin
	for key, value := range values {
		t.Setenv(key, value)
	}
	useRecoveryFixtureDatabase(t, h)

	before := recoveryRowDigests(t, h)
	var stdout bytes.Buffer
	err := run(t.Context(), []string{"copy-packages-to-bucket"}, &stdout)
	const want = "save a package bucket in Settings before copying packages to it"
	if err == nil || err.Error() != want {
		t.Errorf("copy without a saved bucket: got %v, want %q", err, want)
	}
	if stdout.Len() != 0 {
		t.Errorf("a refused copy printed %q", stdout.String())
	}
	if !maps.Equal(before, recoveryRowDigests(t, h)) {
		t.Error("a refused copy changed stored rows")
	}
}
