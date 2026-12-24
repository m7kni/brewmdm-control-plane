package audit

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestMDMConfigurationWithdrawnRecordIsClosedAndValueFree(t *testing.T) {
	actor, receipt, preview, publication := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	at := time.Date(2026, 10, 30, 1, 2, 3, 0, time.UTC)
	declaration := uuid.NewString()
	valid := MDMConfigurationWithdrawal{Receipt: receipt, Kind: ConfigurationKindDeclaration, Reference: declaration, Preview: preview, Devices: 54, DirectTargets: 3, LayerTargets: 0, CohortTargets: 51, PublicationRef: publication}
	entry, err := NewMDMConfigurationWithdrawn(actor, valid, at)
	if err != nil {
		t.Fatal(err)
	}
	record, err := postgresEvent(entry)
	if err != nil || record.eventType != "mdm.configuration.withdrawn" || record.actor.Bytes != actor || record.subject.Bytes != receipt || !record.occurredAt.Equal(at) {
		t.Fatalf("record=%+v err=%v", record, err)
	}
	var data map[string]any
	if err = json.Unmarshal(record.data, &data); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"schemaVersion": float64(1), "configurationKind": "declaration", "configuration": declaration, "previewId": preview.String(), "devices": float64(54), "directTargets": float64(3), "layerTargets": float64(0), "cohortTargets": float64(51), "publicationId": publication.String()}
	if len(data) != len(want) {
		t.Fatalf("data keys=%v", data)
	}
	for key, value := range want {
		if data[key] != value {
			t.Errorf("data[%s]=%v, want %v", key, data[key], value)
		}
	}
	// A profile without cohort grants carries a null publication.
	profile := MDMConfigurationWithdrawal{Receipt: receipt, Kind: ConfigurationKindProfile, Reference: "com.example.profile", Preview: preview, Devices: 1, DirectTargets: 1}
	entry, err = NewMDMConfigurationWithdrawn(actor, profile, at)
	if err != nil {
		t.Fatal(err)
	}
	if record, err = postgresEvent(entry); err != nil || !strings.Contains(string(record.data), `"publicationId":null`) {
		t.Fatalf("profile record=%s err=%v", record.data, err)
	}
	// A group claim with no composer attribution is a target on no counted device.
	group := MDMConfigurationWithdrawal{Receipt: receipt, Kind: ConfigurationKindProfile, Reference: "com.example.profile", Preview: preview, LayerTargets: 1}
	if _, err = NewMDMConfigurationWithdrawn(actor, group, at); err != nil {
		t.Fatalf("group claim refused: %v", err)
	}

	// An acknowledged withdrawal adds exactly two keys: a count and the
	// fingerprint of the mutation they were bound to. No reason, no extension.
	fingerprint := strings.Repeat("ab", 32)
	acknowledged := valid
	acknowledged.DeadlineAcknowledgements, acknowledged.DeadlineMutationFingerprint = 2, fingerprint
	entry, err = NewMDMConfigurationWithdrawn(actor, acknowledged, at)
	if err != nil {
		t.Fatal(err)
	}
	if record, err = postgresEvent(entry); err != nil {
		t.Fatal(err)
	}
	data = nil
	if err = json.Unmarshal(record.data, &data); err != nil {
		t.Fatal(err)
	}
	if len(data) != len(want)+2 || data["deadlineAcknowledgements"] != float64(2) || data["deadlineMutationFingerprint"] != fingerprint {
		t.Fatalf("acknowledged data=%s", record.data)
	}
	// A withdrawal that needed none carries neither key.
	if record, err = postgresEvent(mustEntry(t, actor, valid, at)); err != nil || strings.Contains(string(record.data), "deadline") {
		t.Fatalf("unacknowledged data=%s err=%v", record.data, err)
	}

	mutate := func(edit func(*MDMConfigurationWithdrawal)) MDMConfigurationWithdrawal {
		changed := valid
		edit(&changed)
		return changed
	}
	for name, bad := range map[string]MDMConfigurationWithdrawal{
		"no receipt":                mutate(func(w *MDMConfigurationWithdrawal) { w.Receipt = uuid.Nil }),
		"no preview":                mutate(func(w *MDMConfigurationWithdrawal) { w.Preview = uuid.Nil }),
		"unknown kind":              mutate(func(w *MDMConfigurationWithdrawal) { w.Kind = "app" }),
		"empty reference":           mutate(func(w *MDMConfigurationWithdrawal) { w.Reference = "" }),
		"declaration is not a uuid": mutate(func(w *MDMConfigurationWithdrawal) { w.Reference = "com.example.profile" }),
		"oversized reference": mutate(func(w *MDMConfigurationWithdrawal) {
			w.Kind = ConfigurationKindProfile
			w.Reference = strings.Repeat("a", MaxConfigurationReferenceBytes+1)
		}),
		"negative devices":           mutate(func(w *MDMConfigurationWithdrawal) { w.Devices = -1 }),
		"cohort without publication": mutate(func(w *MDMConfigurationWithdrawal) { w.PublicationRef = uuid.Nil }),
		"publication without cohort": mutate(func(w *MDMConfigurationWithdrawal) { w.CohortTargets = 0 }),
		"devices without targets":    {Receipt: receipt, Kind: ConfigurationKindProfile, Reference: "p", Preview: preview, Devices: 1},
		"count without fingerprint":  mutate(func(w *MDMConfigurationWithdrawal) { w.DeadlineAcknowledgements = 1 }),
		"fingerprint without count":  mutate(func(w *MDMConfigurationWithdrawal) { w.DeadlineMutationFingerprint = fingerprint }),
		"negative count": mutate(func(w *MDMConfigurationWithdrawal) {
			w.DeadlineAcknowledgements, w.DeadlineMutationFingerprint = -1, fingerprint
		}),
		"count beyond nine digits": mutate(func(w *MDMConfigurationWithdrawal) {
			w.DeadlineAcknowledgements, w.DeadlineMutationFingerprint = 1_000_000_000, fingerprint
		}),
		"uppercase fingerprint": mutate(func(w *MDMConfigurationWithdrawal) {
			w.DeadlineAcknowledgements, w.DeadlineMutationFingerprint = 1, strings.ToUpper(fingerprint)
		}),
		"short fingerprint": mutate(func(w *MDMConfigurationWithdrawal) {
			w.DeadlineAcknowledgements, w.DeadlineMutationFingerprint = 1, fingerprint[:63]
		}),
		"fingerprint is not hex": mutate(func(w *MDMConfigurationWithdrawal) {
			w.DeadlineAcknowledgements, w.DeadlineMutationFingerprint = 1, strings.Repeat("zz", 32)
		}),
	} {
		if _, err := NewMDMConfigurationWithdrawn(actor, bad, at); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := NewMDMConfigurationWithdrawn(uuid.Nil, valid, at); err == nil {
		t.Error("nil actor accepted")
	}
	if _, err := NewMDMConfigurationWithdrawn(actor, valid, time.Time{}); err == nil {
		t.Error("zero time accepted")
	}
}

func mustEntry(t *testing.T, actor uuid.UUID, w MDMConfigurationWithdrawal, at time.Time) Entry {
	t.Helper()
	entry, err := NewMDMConfigurationWithdrawn(actor, w, at)
	if err != nil {
		t.Fatal(err)
	}
	return entry
}
