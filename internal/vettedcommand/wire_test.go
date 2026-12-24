package vettedcommand

import (
	"encoding/json"
	"reflect"
	"sort"
	"testing"
)

// The console reads these exact keys. Before they were tagged the server sent
// Go field names, so the saved-check list, its counts and its schedule list
// all read as missing.
func TestCheckWireKeysAreWhatTheConsoleReads(t *testing.T) {
	t.Parallel()
	status := uint64(0)
	raw, err := json.Marshal(Check{
		Runs:   []Run{{Results: []Result{{ExitStatus: &status}}}},
		Groups: []GroupTarget{{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var check map[string]json.RawMessage
	if err := json.Unmarshal(raw, &check); err != nil {
		t.Fatal(err)
	}
	keys := func(values map[string]json.RawMessage) []string {
		out := make([]string, 0, len(values))
		for key := range values {
			out = append(out, key)
		}
		sort.Strings(out)
		return out
	}
	if got, want := keys(check), []string{"createdAt", "description", "groups", "id", "name", "runs", "scheduleIds", "subcommand", "target"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("check keys = %v, want %v", got, want)
	}
	var runs []map[string]json.RawMessage
	if err := json.Unmarshal(check["runs"], &runs); err != nil {
		t.Fatal(err)
	}
	if got, want := keys(runs[0]), []string{"actorUserId", "checkId", "commandInvocationId", "createdAt", "id", "results", "scheduleId", "trigger"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("run keys = %v, want %v", got, want)
	}
	var results []map[string]json.RawMessage
	if err := json.Unmarshal(runs[0]["results"], &results); err != nil {
		t.Fatal(err)
	}
	if got, want := keys(results[0]), []string{"change", "endpointId", "exitStatus", "outcome"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("result keys = %v, want %v", got, want)
	}
	var groups []map[string]json.RawMessage
	if err := json.Unmarshal(check["groups"], &groups); err != nil {
		t.Fatal(err)
	}
	if got, want := keys(groups[0]), []string{"groupId", "revision"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("group keys = %v, want %v", got, want)
	}
}
