package fleetconfig

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestGitProposalEditsOnlyTheChosenGroup(t *testing.T) {
	t.Parallel()
	const other = `{ "apiVersion":"config.brewmdm.io/v2", "kind":"DynamicGroup","key":"other","desiredState":"absent" }`
	const before = `{"apiVersion":"config.brewmdm.io/v2","kind":"DynamicGroup","key":"lab","desiredState":"present","spec":{"name":"Lab","rule":{"predicate":{"fact":"architecture","op":"equals","value":"arm64"}}}}`
	const changed = `{"name":"Studio","rule":{"predicate":{"fact":"architecture","op":"equals","value":"x86_64"}}}`
	limits := Limits{MaximumTargets: 10}
	draft := proposalSnapshot{binding: proposalBinding{key: "lab", file: groupGitFiles[0]}, GitDraft: GitDraft{GitSource: GitSource{Environment: "prod"}, Shared: true, Revision: "reviewed"}, files: map[string][]byte{"base": []byte("[ " + other + ",\n " + before + " ]"), "prod": []byte("[\n" + other + "\n]\n")}}
	resource, err := resourceFromBytes([]byte(before))
	if err != nil {
		t.Fatal(err)
	}
	draft.Spec = resource.Spec
	edit := GitEdit{Revision: "reviewed", Target: "base", Spec: json.RawMessage(changed)}
	for _, target := range []string{"base", "prod"} {
		edit.Target = target
		raw, err := draft.edit(edit, limits)
		if err != nil {
			t.Fatal(err)
		}
		layer, err := readGitFile(raw, groupGitFiles[0].proposalPath(target), gitDynamicGroup, limits)
		if err != nil || !bytes.Contains(raw, []byte(other)) || !bytes.Contains(layer["lab"].Resource.Spec, []byte("Studio")) || !bytes.Contains(layer["lab"].Resource.Spec, []byte("x86_64")) {
			t.Fatalf("%s edit = %s, %v", target, raw, err)
		}
	}
	draft.files["prod"] = []byte("[]")
	if _, err := draft.edit(edit, limits); err != nil {
		t.Fatalf("first override: %v", err)
	}
	draft.Shared = false
	for _, bad := range []string{"base", "preprod", "../prod"} {
		edit.Target = bad
		if _, err := draft.edit(edit, limits); err == nil {
			t.Fatalf("accepted target %q over an override", bad)
		}
	}
	edit.Target = "prod"
	for _, spec := range []string{
		strings.Replace(changed, `"name"`, `"secret":"x","name"`, 1),
		strings.Replace(changed, `"architecture"`, `"serial_number"`, 1),
		`{"name":"Studio","rule":{"not":{"predicate":{"fact":"asset_tag","op":"equals","value":"example"}}}}`,
	} {
		edit.Spec = json.RawMessage(spec)
		if _, err := draft.edit(edit, limits); err == nil {
			t.Fatal("accepted non-portable edit")
		}
	}
	edit.Spec = json.RawMessage(changed)
	edit.Revision = "outdated"
	if _, err := draft.edit(edit, limits); !errors.Is(err, ErrProposalChanged) {
		t.Fatalf("stale edit = %v", err)
	}
}

func TestGitProposalKeepsLocalConditionsInTheConsole(t *testing.T) {
	t.Parallel()
	id := uuid.NewString()
	for _, tc := range []struct{ fact, op, value, label string }{
		{"device_group", "present", id, "Device group"},
		{"external_group", "present", id, "Directory group"},
		{"assigned_directory_group", "present", id, "Assigned user's directory group"},
		{"migration_wave", "equals", id, "Migration wave"},
		{"custom_attribute." + id, "equals", "private-value", "Custom attribute"},
		{"custodian", "equals", "private-value", "Custodian"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			spec := func(name, op, value string) json.RawMessage {
				return json.RawMessage(fmt.Sprintf(`{"name":%q,"rule":{"all":[{"any":[{"not":{"predicate":{"fact":%q,"op":%q,"value":%q}}}]}]}}`, name, tc.fact, op, value))
			}
			draft := proposalSnapshot{binding: proposalBinding{key: "lab", file: groupGitFiles[0]}, GitDraft: GitDraft{GitSource: GitSource{Environment: "prod"}, Shared: true, Revision: "reviewed"}, files: map[string][]byte{"prod": []byte("[]")}}
			edit := GitEdit{Revision: "reviewed", Target: "prod", Spec: spec("Renamed", tc.op, tc.value)}
			limits := Limits{MaximumTargets: 10}
			otherOp := "not_equals"
			if tc.op == "present" {
				otherOp = "absent"
			}
			for _, original := range []json.RawMessage{
				json.RawMessage(`{"name":"Lab","rule":{"predicate":{"fact":"architecture","op":"equals","value":"arm64"}}}`),
				spec("Lab", tc.op, uuid.NewString()),
				spec("Lab", otherOp, tc.value),
			} {
				draft.Spec = original
				raw, err := draft.edit(edit, limits)
				var refusal GitReferenceRefusal
				if raw != nil || !errors.As(err, &refusal) || !strings.Contains(refusal.Error(), tc.label) || strings.Contains(refusal.Error(), id) || strings.Contains(refusal.Error(), tc.value) {
					t.Errorf("want refusal naming only %s, got %v", tc.label, err)
				}
			}
			draft.Spec = spec("Lab", tc.op, tc.value)
			if _, err := draft.edit(edit, limits); err != nil {
				t.Fatalf("renaming a group with the same Git predicate: %v", err)
			}
		})
	}
}
