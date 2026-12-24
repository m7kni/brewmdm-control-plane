package devicemessage

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestPendingUpdatesKeepOnlyWhatTheDeviceStillOwes(t *testing.T) {
	t.Parallel()
	enforce := func(version, build, deadline string) json.RawMessage {
		document := map[string]string{"TargetOSVersion": version, "TargetLocalDateTime": deadline}
		if build != "" {
			document["TargetBuildVersion"] = build
		}
		raw, err := json.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	const early, late = "2026-12-01T18:00:00", "2026-12-08T18:00:00"
	build := "26B100"
	for _, test := range []struct {
		name           string
		payloads       []json.RawMessage
		version, build string
		state          string
		want           []OSUpdate
	}{
		{name: "none", version: "27.0", state: OSUpdatesKnown, want: []OSUpdate{}},
		{name: "behind", payloads: []json.RawMessage{enforce("27.1", "", early)}, version: "27.0", state: OSUpdatesKnown, want: []OSUpdate{{TargetOSVersion: "27.1", DeadlineLocal: early}}},
		{name: "at the target", payloads: []json.RawMessage{enforce("27.1.0", "", early)}, version: "27.1", state: OSUpdatesKnown, want: []OSUpdate{}},
		{name: "past the target", payloads: []json.RawMessage{enforce("27.9", build, early)}, version: "27.10", state: OSUpdatesKnown, want: []OSUpdate{}},
		{name: "another build of the target", payloads: []json.RawMessage{enforce("27.1", build, early)}, version: "27.1", build: "26B99", state: OSUpdatesKnown, want: []OSUpdate{{TargetOSVersion: "27.1", TargetBuildVersion: &build, DeadlineLocal: early}}},
		{name: "the target build", payloads: []json.RawMessage{enforce("27.1", build, early)}, version: "27.1", build: build, state: OSUpdatesKnown, want: []OSUpdate{}},
		{name: "no reported version", payloads: []json.RawMessage{enforce("27.1", "", early)}, state: OSUpdatesKnown, want: []OSUpdate{{TargetOSVersion: "27.1", DeadlineLocal: early}}},
		{name: "the soonest of one target first", payloads: []json.RawMessage{enforce("28.0", "", late), enforce("27.1", "", late), enforce("27.1.0", "", early)}, version: "27.0", state: OSUpdatesKnown,
			want: []OSUpdate{{TargetOSVersion: "27.1.0", DeadlineLocal: early}, {TargetOSVersion: "28.0", DeadlineLocal: late}}},
		{name: "one unreadable", payloads: []json.RawMessage{json.RawMessage(`{"TargetOSVersion":"later"}`), enforce("27.1", "", early)}, version: "27.0", state: OSUpdatesUnknown, want: []OSUpdate{{TargetOSVersion: "27.1", DeadlineLocal: early}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			state, updates := pendingUpdates(test.payloads, test.version, test.build)
			if state != test.state || !reflect.DeepEqual(updates, test.want) {
				t.Fatalf("pending = %s %+v, want %s %+v", state, updates, test.state, test.want)
			}
		})
	}
}
