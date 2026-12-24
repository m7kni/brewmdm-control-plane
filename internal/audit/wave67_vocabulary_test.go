package audit

import (
	"slices"
	"testing"
)

func TestKnownFoundationEventNamesAreSortedAndIsolated(t *testing.T) {
	t.Parallel()
	first := KnownFoundationEventNames()
	if len(first) == 0 || !slices.IsSorted(first) {
		t.Fatalf("known event names are not sorted: %#v", first)
	}
	if !slices.Contains(first, string(MDMBootstrapTokenMissing)) {
		t.Fatal("missing bootstrap alarm is unavailable to audit consumers")
	}
	first[0] = "mutated"
	if KnownFoundationEventNames()[0] == "mutated" {
		t.Fatal("known event names exposed mutable package state")
	}
}

func TestSharedWave67AuditVocabularyProducesClosedActorSubjectFacts(t *testing.T) {
	t.Parallel()
	actor := "11111111-1111-4111-8111-111111111111"
	subject := "22222222-2222-4222-8222-222222222222"
	tests := []struct {
		name string
		new  func() (Entry, error)
		want FoundationEventName
	}{
		{"role changed", func() (Entry, error) { return NewUserRoleChanged(actor, subject) }, UserRoleChanged},
		{"disabled", func() (Entry, error) { return NewUserDisabled(actor, subject) }, UserDisabled},
		{"reinstated", func() (Entry, error) { return NewUserReinstated(actor, subject) }, UserReinstated},
		{"removed", func() (Entry, error) { return NewUserRemoved(actor, subject) }, UserRemoved},
		{"export downloaded", func() (Entry, error) { return NewExportDownloaded(actor, subject) }, ExportDownloaded},
		{"onboarding dismissed", func() (Entry, error) { return NewOnboardingDismissed(actor) }, OnboardingDismissed},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			entry, err := test.new()
			if err != nil {
				t.Fatal(err)
			}
			record, err := postgresEvent(entry)
			if err != nil || record.eventType != string(test.want) || !record.actor.Valid || !record.subject.Valid || string(record.data) != "{}" {
				t.Fatalf("record = %#v err=%v", record, err)
			}
		})
	}
}
