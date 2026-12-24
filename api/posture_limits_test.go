package adminapi

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"
)

func TestPostureLimitsCarryTheOwnerBounds(t *testing.T) {
	limits, err := PostureLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	// The owner decision: facts older than 24 hours are stale and a device
	// offline for more than 7 days is non-compliant.
	if limits.FactMaxAge != 24*time.Hour || limits.OfflineNonCompliant != 7*24*time.Hour {
		t.Fatalf("posture freshness bounds = %v / %v", limits.FactMaxAge, limits.OfflineNonCompliant)
	}
	// The owner decision (2026-11-29): both are the shipped defaults, and an
	// administrator may edit each between an hour and 30 days, and between a day
	// and 120 days.
	if limits.FactMaxAgeMinimum != time.Hour || limits.FactMaxAgeMaximum != 30*24*time.Hour || limits.OfflineNonCompliantMinimum != 24*time.Hour || limits.OfflineNonCompliantMaximum != 120*24*time.Hour {
		t.Fatalf("posture period bounds = %+v", limits)
	}
	// The owner decision (2026-10-30): a per-device exception runs at most 90 days.
	if limits.ExceptionMaximum != 90*24*time.Hour {
		t.Fatalf("posture exception maximum = %v", limits.ExceptionMaximum)
	}
	// The iOS update delay is bounded like the macOS enforce-latest delay, and
	// a catalogue snapshot is only a reference while at least a daily poll
	// fresh.
	if limits.IOSUpdateDelayMaximumDays != 90 || limits.MacOSUpdateDelayMaximumDays != 90 || limits.CatalogueMaxAge < 24*time.Hour {
		t.Fatalf("posture iOS bounds = %d days / %v", limits.IOSUpdateDelayMaximumDays, limits.CatalogueMaxAge)
	}
	if limits.CheckPolicyNameMaxChars != 80 || limits.CheckPolicyChecks != 64 || limits.CheckPolicyGroups != 64 || limits.CheckPolicies != 200 || limits.CheckPolicyRetiredListed == 0 || limits.CheckPolicyHistory == 0 {
		t.Fatalf("check policy bounds = %+v", limits)
	}
	if limits.FleetDevices == 0 || limits.ExceptionHistory == 0 || limits.OperationTimeout <= 0 || limits.NotificationSweep <= 0 {
		t.Fatalf("posture limits = %+v", limits)
	}
}

func TestPostureLimitsRejectAmbiguousOrUnsafeAuthority(t *testing.T) {
	changed := func(mutate func(map[string]json.RawMessage)) []byte {
		t.Helper()
		fields := map[string]json.RawMessage{}
		if err := json.Unmarshal(postureLimitsJSON, &fields); err != nil {
			t.Fatal(err)
		}
		mutate(fields)
		raw, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	for name, raw := range map[string][]byte{
		"duplicate":                  bytes.Replace(postureLimitsJSON, []byte(`"formatVersion": 1`), []byte(`"formatVersion": 1, "formatVersion": 1`), 1),
		"missing":                    changed(func(fields map[string]json.RawMessage) { delete(fields, "factMaxAgeSeconds") }),
		"unknown":                    changed(func(fields map[string]json.RawMessage) { fields["graceSeconds"] = json.RawMessage(`1`) }),
		"version":                    changed(func(fields map[string]json.RawMessage) { fields["formatVersion"] = json.RawMessage(`2`) }),
		"zero fact age":              changed(func(fields map[string]json.RawMessage) { fields["factMaxAgeSeconds"] = json.RawMessage(`0`) }),
		"zero exception":             changed(func(fields map[string]json.RawMessage) { fields["exceptionMaximumSeconds"] = json.RawMessage(`0`) }),
		"zero history":               changed(func(fields map[string]json.RawMessage) { fields["exceptionHistory"] = json.RawMessage(`0`) }),
		"zero sweep":                 changed(func(fields map[string]json.RawMessage) { fields["notificationSweepSeconds"] = json.RawMessage(`0`) }),
		"no sweep":                   changed(func(fields map[string]json.RawMessage) { delete(fields, "notificationSweepSeconds") }),
		"no iOS delay maximum":       changed(func(fields map[string]json.RawMessage) { delete(fields, "iosUpdateDelayMaximumDays") }),
		"zero iOS delay maximum":     changed(func(fields map[string]json.RawMessage) { fields["iosUpdateDelayMaximumDays"] = json.RawMessage(`0`) }),
		"no macOS delay maximum":     changed(func(fields map[string]json.RawMessage) { delete(fields, "macosUpdateDelayMaximumDays") }),
		"zero macOS delay maximum":   changed(func(fields map[string]json.RawMessage) { fields["macosUpdateDelayMaximumDays"] = json.RawMessage(`0`) }),
		"no catalogue age":           changed(func(fields map[string]json.RawMessage) { delete(fields, "catalogueMaxAgeSeconds") }),
		"catalogue age under a poll": changed(func(fields map[string]json.RawMessage) { fields["catalogueMaxAgeSeconds"] = json.RawMessage(`3600`) }),
		"zero devices":               changed(func(fields map[string]json.RawMessage) { fields["fleetDevices"] = json.RawMessage(`0`) }),
		"no policy limit":            changed(func(fields map[string]json.RawMessage) { delete(fields, "checkPolicies") }),
		"zero policy limit":          changed(func(fields map[string]json.RawMessage) { fields["checkPolicies"] = json.RawMessage(`0`) }),
		"zero policy name":           changed(func(fields map[string]json.RawMessage) { fields["checkPolicyNameMaxChars"] = json.RawMessage(`0`) }),
		"huge policy checks":         changed(func(fields map[string]json.RawMessage) { fields["checkPolicyChecks"] = json.RawMessage(`4294967296`) }),
		"negative":                   changed(func(fields map[string]json.RawMessage) { fields["fleetDevices"] = json.RawMessage(`-1`) }),
		"overflow": changed(func(fields map[string]json.RawMessage) {
			fields["exceptionMaximumSeconds"] = json.RawMessage(`18446744073709551615`)
		}),
		"offline < stale":        changed(func(fields map[string]json.RawMessage) { fields["offlineNonCompliantSeconds"] = json.RawMessage(`60`) }),
		"no evidence minimum":    changed(func(fields map[string]json.RawMessage) { delete(fields, "factMaxAgeMinimumSeconds") }),
		"zero evidence minimum":  changed(func(fields map[string]json.RawMessage) { fields["factMaxAgeMinimumSeconds"] = json.RawMessage(`0`) }),
		"evidence below minimum": changed(func(fields map[string]json.RawMessage) { fields["factMaxAgeMinimumSeconds"] = json.RawMessage(`86401`) }),
		"evidence above maximum": changed(func(fields map[string]json.RawMessage) { fields["factMaxAgeMaximumSeconds"] = json.RawMessage(`86399`) }),
		"offline below minimum": changed(func(fields map[string]json.RawMessage) {
			fields["offlineNonCompliantMinimumSeconds"] = json.RawMessage(`604801`)
		}),
		"offline above maximum": changed(func(fields map[string]json.RawMessage) {
			fields["offlineNonCompliantMaximumSeconds"] = json.RawMessage(`604799`)
		}),
		"offline minimum < stale's": changed(func(fields map[string]json.RawMessage) {
			fields["offlineNonCompliantMinimumSeconds"] = json.RawMessage(`3599`)
		}),
		"offline maximum < stale's": changed(func(fields map[string]json.RawMessage) {
			fields["offlineNonCompliantMaximumSeconds"] = json.RawMessage(`2591999`)
		}),
		"trailing":      append(append([]byte(nil), postureLimitsJSON...), []byte(`{}`)...),
		"not an object": []byte(`[]`),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parsePostureLimits(raw); err == nil {
				t.Fatal("unsafe posture limits were accepted")
			}
		})
	}
}
