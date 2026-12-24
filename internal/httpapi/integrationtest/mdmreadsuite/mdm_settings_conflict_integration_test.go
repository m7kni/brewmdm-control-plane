package mdmreadsuite

import (
	"net/http"
	"testing"
)

const updateSettingsType = "com.apple.configuration.softwareupdate.settings"

// Each admission path has its own fixture: a failed Assign must not conceal a
// missing Save guard (and a failed create must not conceal a missing revision guard).
func TestMDMSettingsConflictAdmission(t *testing.T) {
	t.Parallel()
	for _, operation := range []string{"assign", "create", "revise"} {
		t.Run(operation, func(t *testing.T) {
			g := newUpdateGuardRoutes(t)
			device := g.identity.enrolment
			resident := g.mustSave("", updateSettingsType, "com.example.settings.resident", `{"Notifications":true}`, device)
			other := g.enrolment("settings-other")
			incoming := g.mustSave("", updateSettingsType, "com.example.settings.incoming", `{"Notifications":false}`, other)
			before := g.assignments(device)
			var code int
			switch operation {
			case "assign":
				code = g.assign(incoming, device)
			case "create":
				code, _ = g.save("", updateSettingsType, "com.example.settings.new", `{"Notifications":false}`, device)
			case "revise":
				code, _ = g.save(incoming, updateSettingsType, "com.example.settings.incoming", `{"Notifications":true}`, device)
			}
			if code != http.StatusConflict {
				t.Fatalf("%s second settings status=%d, want 409", operation, code)
			}
			if got := g.assignments(device); got != before {
				t.Fatalf("refusal left %d assignments, want %d", got, before)
			}
			if got := g.currentPayload(incoming)["Notifications"]; got != false {
				t.Fatalf("refused mutation changed incoming revision: %v", got)
			}
			// Same declaration identity is not a competitor, including Assign retries
			// with a fresh idempotency key and Save attaching its existing target.
			if code := g.assign(resident, device); code != http.StatusOK {
				t.Fatalf("same identity assign status=%d", code)
			}
			g.mustSave(resident, updateSettingsType, "com.example.settings.resident", `{"Notifications":false,"Deferrals":{"MajorPeriodInDays":1}}`, device)
			g.mustSave(resident, updateSettingsType, "com.example.settings.resident", `{"Notifications":true,"Deferrals":{"MajorPeriodInDays":10},"AutomaticActions":{"Download":"AlwaysOn"}}`, device)
			g.mustSave("", updateEnforcementType, "com.example.settings.enforcement", enforcement("27.1", "2026-12-01T18:00:00"), device)
			if got := g.assignments(device); got != before+1 {
				t.Fatalf("valid settings plus enforcement has %d assignments, want %d", got, before+1)
			}
		})
	}
}

// Historical guard proof gaps: exercise each Save branch independently through
// the mounted owner route, not a helper disconnected from production admission.
func TestMDMHistoricalGuardSaveBranches(t *testing.T) {
	t.Parallel()
	t.Run("validation-is-400", func(t *testing.T) {
		g := newUpdateGuardRoutes(t)
		before := g.assignments(g.identity.enrolment)
		code, _ := g.save("", updateEnforcementType, "com.example.guard.invalid", enforcement("27.1 (a)", "2026-12-01T18:00:00"), g.identity.enrolment)
		if code != http.StatusBadRequest {
			t.Fatalf("invalid enforcement status=%d, want 400", code)
		}
		if got := g.assignments(g.identity.enrolment); got != before {
			t.Fatalf("invalid Save left %d assignments, want %d", got, before)
		}
	})
	for _, operation := range []string{"create", "revise"} {
		t.Run("second-enforcement-"+operation, func(t *testing.T) {
			g := newUpdateGuardRoutes(t)
			device := g.identity.enrolment
			g.mustSave("", updateEnforcementType, "com.example.guard.resident", enforcement("27.1", "2026-12-01T18:00:00"), device)
			id := ""
			if operation == "revise" {
				id = g.mustSave("", updateEnforcementType, "com.example.guard.incoming", enforcement("27.2", "2026-11-01T18:00:00"), g.enrolment("historical-other"))
			}
			before := g.assignments(device)
			code, _ := g.save(id, updateEnforcementType, "com.example.guard.incoming", enforcement("27.1", "2026-10-01T18:00:00"), device)
			if code != http.StatusConflict {
				t.Fatalf("%s same-target Save status=%d, want 409", operation, code)
			}
			if got := g.assignments(device); got != before {
				t.Fatalf("refusal left %d assignments, want %d", got, before)
			}
			if id != "" && g.currentPayload(id)["TargetOSVersion"] != "27.2" {
				t.Fatal("refusal changed current revision")
			}
		})
	}
	t.Run("unassigned-revision-new-target", func(t *testing.T) {
		g := newUpdateGuardRoutes(t)
		old := g.identity.enrolment
		id := g.mustSave("", updateEnforcementType, "com.example.guard.unassigned", enforcement("27.1", "2026-12-01T18:00:00"), old)
		if code := g.post("/api/v1/mdm/declarations/unassignments", map[string]any{"declarationId": id, "enrolmentId": old.String()}).Code; code != http.StatusOK {
			t.Fatalf("unassign status=%d", code)
		}
		fresh := g.enrolment("historical-fresh")
		g.mustSave(id, updateEnforcementType, "com.example.guard.unassigned", enforcement("27.1", "2026-12-20T18:00:00"), fresh)
		if g.assignments(old) != 0 || g.assignments(fresh) != 1 || g.currentPayload(id)["TargetLocalDateTime"] != "2026-12-20T18:00:00" {
			t.Fatal("unassigned revision did not reach only the fresh target")
		}
	})
}
