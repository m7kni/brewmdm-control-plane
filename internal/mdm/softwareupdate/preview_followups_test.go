package softwareupdate

import (
	"encoding/json"
	"testing"
)

func TestPreviewUnreadableEnforcementDoesNotObscureSettings(t *testing.T) {
	in := previewInput(t, DeviceInput{ID: "d", Role: "laptop", Effective: refs("broken", laptopSettings)})
	in.Policies = append(in.Policies, PolicyInput{WorkloadID: "broken", DeclarationType: EnforcementDeclarationType, Payload: []byte(`{}`)})
	got := BuildPreview(in)
	if d := got.Devices[0]; d.Notifications != "enabled" || d.DelayDays == nil || *d.DelayDays != 1 || d.Enforcement.State != "unknown" {
		t.Fatalf("known settings obscured: %+v", d)
	}
}

func TestPreviewUnreadableSettingsDelayIsNotUnspecified(t *testing.T) {
	in := previewInput(t, DeviceInput{ID: "d", Role: "laptop", Effective: refs("broken")})
	in.Policies = append(in.Policies, PolicyInput{WorkloadID: "broken", DeclarationType: SettingsDeclarationType, Payload: []byte(`{`)})
	role := roleByName(t, BuildPreview(in), "laptop")
	if role.DelayUnspecified != 0 {
		t.Fatalf("unreadable delay counted unspecified: %+v", role)
	}
}

func TestPreviewPairedTargetsHaveIndividualDeadlines(t *testing.T) {
	in := previewInput(t, DeviceInput{ID: "d", Role: "laptop", Effective: refs(laptopWorkload, "supplemental")})
	in.Policies = append(in.Policies, PolicyInput{WorkloadID: "supplemental", DeclarationType: EnforcementDeclarationType, Payload: []byte(`{"TargetOSVersion":"27.0.1","TargetBuildVersion":"26A434a","TargetLocalDateTime":"2026-10-21T09:00:00"}`)})
	d := BuildPreview(in).Devices[0]
	if d.Enforcement.State == "conflict" {
		t.Fatalf("distinct base and supplemental targets conflict: %+v", d)
	}
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	var fields struct {
		Targets []struct {
			Policy        PolicyRef
			Deadline      DeadlineView
			Applicability ApplicabilityView
		}
	}
	if err = json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	if len(fields.Targets) != 2 || fields.Targets[0].Deadline.LocalDateTime != "2026-10-20T09:00:00" || fields.Targets[1].Deadline.LocalDateTime != "2026-10-21T09:00:00" {
		t.Fatalf("per-target deadlines missing: %s", raw)
	}
}
