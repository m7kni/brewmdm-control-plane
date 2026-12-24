package audit

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestVersionLockGroupLockAuditIsClosed(t *testing.T) {
	at := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	digest, previous := bytes.Repeat([]byte{0xaa}, 32), bytes.Repeat([]byte{0xbb}, 32)
	base := VersionLockGroupLock{Event: VersionLockGroupLockSet, Actor: uuid.New(), Session: uuid.New(), Group: uuid.New(), Lock: uuid.New(), Revision: 2, GroupRevision: 5, ManifestDigest: digest, PreviousManifestDigest: previous, At: at}
	entry, err := NewVersionLockGroupLock(base)
	if err != nil {
		t.Fatal(err)
	}
	record, err := entry.(versionLockGroupLockEntry).record()
	if err != nil {
		t.Fatal(err)
	}
	var data map[string]any
	if err := json.Unmarshal(record.data, &data); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"schemaVersion": float64(1), "groupId": base.Group.String(), "groupLockId": base.Lock.String(), "groupLockRevision": float64(2), "groupRevision": float64(5),
		"manifestDigest": "aa" + string(bytes.Repeat([]byte("a"), 62)), "previousManifestDigest": "bb" + string(bytes.Repeat([]byte("b"), 62)), "sessionId": base.Session.String()}
	if len(data) != len(want) || record.eventType != "version-lock.group-lock.set" || record.subject.Bytes != base.Group || record.actor.Bytes != base.Actor {
		t.Fatalf("record = %+v data = %v", record, data)
	}
	for key, value := range want {
		if data[key] != value {
			t.Errorf("%s = %v, want %v", key, data[key], value)
		}
	}
	for name, change := range map[string]func(*VersionLockGroupLock){
		"no actor":              func(f *VersionLockGroupLock) { f.Actor = uuid.Nil },
		"session and agent":     func(f *VersionLockGroupLock) { f.AgentCredential = uuid.New() },
		"neither session":       func(f *VersionLockGroupLock) { f.Session = uuid.Nil },
		"no group":              func(f *VersionLockGroupLock) { f.Group = uuid.Nil },
		"no lock row":           func(f *VersionLockGroupLock) { f.Lock = uuid.Nil },
		"zero revision":         func(f *VersionLockGroupLock) { f.Revision = 0 },
		"short digest":          func(f *VersionLockGroupLock) { f.ManifestDigest = digest[:31] },
		"short previous":        func(f *VersionLockGroupLock) { f.PreviousManifestDigest = previous[:31] },
		"withdrawal with prior": func(f *VersionLockGroupLock) { f.Event = VersionLockGroupLockWithdrawn },
		"unknown event":         func(f *VersionLockGroupLock) { f.Event = "version-lock.group-lock.other" },
	} {
		fact := base
		change(&fact)
		if _, err := NewVersionLockGroupLock(fact); err == nil {
			t.Errorf("%s was admitted", name)
		}
	}
	agent := base
	agent.Session, agent.AgentCredential, agent.Event, agent.PreviousManifestDigest = uuid.Nil, uuid.New(), VersionLockGroupLockWithdrawn, nil
	entry, err = NewVersionLockGroupLock(agent)
	if err != nil {
		t.Fatal(err)
	}
	record, err = entry.(versionLockGroupLockEntry).record()
	data = nil // json.Unmarshal merges into a non-nil map: drop the first record's keys
	if err != nil || json.Unmarshal(record.data, &data) != nil {
		t.Fatal(err)
	}
	if data["agentCredentialId"] != agent.AgentCredential.String() || data["sessionId"] != nil || record.eventType != "version-lock.group-lock.withdrawn" {
		t.Fatalf("agent withdrawal data = %v", data)
	}
}
