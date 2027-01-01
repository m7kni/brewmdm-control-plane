package adminapi

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestCohortLimitsRejectAmbiguousOrUnsafeAuthority(t *testing.T) {
	if _, err := CohortLimitsV1(); err != nil {
		t.Fatal(err)
	}
	changed := func(mutate func(map[string]json.RawMessage)) []byte {
		t.Helper()
		fields := map[string]json.RawMessage{}
		if err := json.Unmarshal(cohortLimitsJSON, &fields); err != nil {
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
		"duplicate": bytes.Replace(cohortLimitsJSON, []byte(`"formatVersion": 1`), []byte(`"formatVersion": 1, "formatVersion": 1`), 1),
		"missing":   changed(func(fields map[string]json.RawMessage) { delete(fields, "formatVersion") }),
		"zero":      changed(func(fields map[string]json.RawMessage) { fields["requestBytes"] = json.RawMessage(`0`) }),
		"overflow": changed(func(fields map[string]json.RawMessage) {
			fields["previewTtlSeconds"] = json.RawMessage(`18446744073709551615`)
		}),
		"operation timeout zero": changed(func(fields map[string]json.RawMessage) { fields["operationTimeoutSeconds"] = json.RawMessage(`0`) }),
		"lock duration overflow": changed(func(fields map[string]json.RawMessage) {
			fields["lockTimeoutMilliseconds"] = json.RawMessage(`18446744073709551615`)
		}),
		"missing priority bound": changed(func(fields map[string]json.RawMessage) {
			delete(fields, "groupLayerPriorityMinimum")
		}),
		"null priority bound": changed(func(fields map[string]json.RawMessage) {
			fields["groupLayerPriorityMinimum"] = json.RawMessage(`null`)
		}),
		"priority bound outside storage width": changed(func(fields map[string]json.RawMessage) {
			fields["groupLayerPriorityMaximum"] = json.RawMessage(`2147483648`)
		}),
		"reversed priority bounds": changed(func(fields map[string]json.RawMessage) {
			fields["groupLayerPriorityMinimum"] = json.RawMessage(`1`)
			fields["groupLayerPriorityMaximum"] = json.RawMessage(`-1`)
		}),
		"reversed waits": changed(func(fields map[string]json.RawMessage) {
			fields["rolloutWaitMinutesMaximum"] = json.RawMessage(`0`)
		}),
		"wait duration overflow": changed(func(fields map[string]json.RawMessage) {
			fields["rolloutWaitMinutesMaximum"] = json.RawMessage(`2147483647`)
		}),
		"negative failure tolerance": changed(func(fields map[string]json.RawMessage) {
			fields["rolloutFailurePercentMinimum"] = json.RawMessage(`-1`)
		}),
		"all devices may fail": changed(func(fields map[string]json.RawMessage) {
			fields["rolloutFailurePercentMaximum"] = json.RawMessage(`100`)
		}),
		"cleanup zero": changed(func(fields map[string]json.RawMessage) { fields["cleanupItems"] = json.RawMessage(`0`) }),
		"trailing":     append(append([]byte(nil), cohortLimitsJSON...), []byte(`{}`)...),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseCohortLimits(raw); err == nil {
				t.Fatal("unsafe bounds accepted")
			}
		})
	}
}
