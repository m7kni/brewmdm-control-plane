package mdmreadsuite

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
)

func TestMDMDeadlineAcknowledgementIsExactAuditedAndRoleBound(t *testing.T) {
	t.Parallel()
	for _, role := range []string{"owner", "admin", "operator", "auditor"} {
		t.Run(role, func(t *testing.T) {
			g := newUpdateGuardRoutes(t)
			device := g.identity.enrolment
			early, late := "2026-12-01T18:00:00", "2026-12-20T18:00:00"
			id := g.mustSave("", updateEnforcementType, "com.example.ack.update", enforcement("27.1", early), device)
			body := map[string]any{"declarationId": id, "class": "configuration", "type": updateEnforcementType, "identifier": "com.example.ack.update", "payload": base64.StdEncoding.EncodeToString([]byte(enforcement("27.1.0", late))), "enrolmentIds": []string{}}
			response := g.post("/api/v1/mdm/declarations", body)
			var challenge struct {
				Extensions  []updateenforcement.Extension `json:"deadlineExtensions"`
				Fingerprint string                        `json:"deadlineMutationFingerprint"`
			}
			if response.Code != 409 || json.Unmarshal(response.Body.Bytes(), &challenge) != nil || len(challenge.Extensions) != 1 || challenge.Fingerprint == "" {
				t.Fatalf("missing exact extension challenge: %d %s", response.Code, response.Body.String())
			}
			if challenge.Extensions[0] != (updateenforcement.Extension{EnrolmentID: device.String(), Version: "27.1", Before: early, After: late}) {
				t.Fatalf("wrong obligation: %+v", challenge)
			}
			ack := updateenforcement.Acknowledgement{Extension: challenge.Extensions[0], MutationFingerprint: challenge.Fingerprint, Reason: "Maintenance window approved for this device and update"}
			body["deadlineAcknowledgements"] = []updateenforcement.Acknowledgement{ack}
			// A malformed acknowledgement cannot mutate either the declaration or audit.
			bad := ack
			bad.Before = "2026-12-02T18:00:00"
			body["deadlineAcknowledgements"] = []updateenforcement.Acknowledgement{bad}
			g.keyNumber--
			response = g.post("/api/v1/mdm/declarations", body)
			if response.Code != 409 {
				t.Fatalf("mismatched obligation status=%d body=%s", response.Code, response.Body.String())
			}
			if g.currentPayload(id)["TargetLocalDateTime"] != early {
				t.Fatal("refused approval changed current payload")
			}
			body["deadlineAcknowledgements"] = []updateenforcement.Acknowledgement{ack}
			if _, err := g.harness.ApplicationPool().Exec(t.Context(), `UPDATE access_assignments SET role=$2 WHERE user_id=$1`, g.identity.session.UserID, role); err != nil {
				t.Fatal(err)
			}
			g.keyNumber--
			response = g.post("/api/v1/mdm/declarations", body)
			want := 200
			if role == "operator" || role == "auditor" {
				want = 403
			}
			if response.Code != want {
				t.Fatalf("%s acknowledgement status=%d want=%d body=%s", role, response.Code, want, response.Body.String())
			}
			var count int
			if err := g.harness.ApplicationPool().QueryRow(t.Context(), `SELECT count(*) FROM mdm_update_deadline_acknowledgements WHERE actor_user_id=$1 AND reason=$2 AND mutation_fingerprint=$3 AND enrolment_id=$4 AND os_version='27.1' AND before_deadline=$5 AND after_deadline=$6`, g.identity.session.UserID, ack.Reason, ack.MutationFingerprint, device, early, late).Scan(&count); err != nil {
				t.Fatal(err)
			}
			if want == 200 {
				if count != 1 || g.currentPayload(id)["TargetLocalDateTime"] != late {
					t.Fatalf("extension not atomically audited: count=%d payload=%v", count, g.currentPayload(id))
				}
				// Replaying an approval is not another authorization, even with the same key.
				g.keyNumber--
				response = g.post("/api/v1/mdm/declarations", body)
				if response.Code != 409 {
					t.Fatalf("replayed approval status=%d want=409", response.Code)
				}
			} else if count != 0 || g.currentPayload(id)["TargetLocalDateTime"] != early {
				t.Fatal("forbidden actor changed deadline or audit")
			}
		})
	}
}

func TestMDMDeadlineAcknowledgementCannotBeReboundOrOutliveObligation(t *testing.T) {
	t.Parallel()
	g := newUpdateGuardRoutes(t)
	id := g.mustSave("", updateEnforcementType, "com.example.ack.stale", enforcement("27.1", "2026-12-01T18:00:00"), g.identity.enrolment)
	body := map[string]any{"declarationId": id, "class": "configuration", "type": updateEnforcementType, "identifier": "com.example.ack.stale", "payload": base64.StdEncoding.EncodeToString([]byte(enforcement("27.1", "2026-12-20T18:00:00"))), "enrolmentIds": []string{}}
	response := g.post("/api/v1/mdm/declarations", body)
	var challenge struct {
		Extensions  []updateenforcement.Extension `json:"deadlineExtensions"`
		Fingerprint string                        `json:"deadlineMutationFingerprint"`
	}
	if response.Code != 409 || json.Unmarshal(response.Body.Bytes(), &challenge) != nil || len(challenge.Extensions) != 1 {
		t.Fatalf("challenge: %s", response.Body.String())
	}
	ack := updateenforcement.Acknowledgement{Extension: challenge.Extensions[0], Reason: "One specific maintenance exception", MutationFingerprint: challenge.Fingerprint}
	pendingKey := g.keyNumber
	body["deadlineAcknowledgements"] = []updateenforcement.Acknowledgement{ack}
	// A new idempotency identity is a different mutation, not the approved one.
	response = g.post("/api/v1/mdm/declarations", body)
	if response.Code != 409 {
		t.Fatalf("rebound approval status=%d", response.Code)
	}
	g.mustSave(id, updateEnforcementType, "com.example.ack.stale", enforcement("27.1", "2026-11-20T18:00:00"))
	g.keyNumber = pendingKey - 1
	response = g.post("/api/v1/mdm/declarations", body)
	if response.Code != 409 {
		t.Fatalf("stale obligation approval status=%d", response.Code)
	}
	var count int
	if err := g.harness.ApplicationPool().QueryRow(t.Context(), `SELECT count(*) FROM mdm_update_deadline_acknowledgements`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("failed approvals audited as accepted: %d %v", count, err)
	}
}

// These requests cross the mounted owner route and real declaration engine.
func TestMDMDeadlineContinuitySurvivesWithdrawalAndRetarget(t *testing.T) {
	t.Parallel()
	for _, operation := range []string{"withdraw", "retarget", "withdraw-base", "withdraw-build", "retarget-base", "retarget-build"} {
		t.Run(operation, func(t *testing.T) {
			g := newUpdateGuardRoutes(t)
			device := g.identity.enrolment
			early := "2026-12-01T18:00:00"
			late := "2026-12-20T18:00:00"
			payload := enforcement("27.1", early)
			if operation == "withdraw-build" || operation == "retarget-build" {
				payload = enforcementBuild("27.1", "25B100", early)
			}
			id := g.mustSave("", updateEnforcementType, "com.example.continuity.first", payload, device)
			if operation != "withdraw" && operation != "retarget" {
				companion := enforcementBuild("27.1", "25B100", late)
				if operation == "withdraw-build" || operation == "retarget-build" {
					companion = enforcement("27.1", late)
				}
				g.mustSave("", updateEnforcementType, "com.example.continuity.companion", companion, device)
			}
			if operation == "withdraw" || operation == "withdraw-base" || operation == "withdraw-build" {
				response := g.post("/api/v1/mdm/declarations/unassignments", map[string]any{"declarationId": id, "enrolmentId": device.String()})
				want := http.StatusConflict
				if operation == "withdraw" {
					want = http.StatusOK
				}
				if response.Code != want {
					t.Fatalf("%s status=%d want=%d body=%s", operation, response.Code, want, response.Body.String())
				}
			} else {
				code, _ := g.save(id, updateEnforcementType, "com.example.continuity.first", enforcement("27.2", "2027-01-01T18:00:00"))
				want := http.StatusConflict
				if operation == "retarget" {
					want = http.StatusOK
				}
				if code != want {
					t.Fatalf("%s status=%d want=%d", operation, code, want)
				}
			}
			if operation == "withdraw" {
				if code, _ := g.save("", updateEnforcementType, "com.example.continuity.return", enforcement("27.1.0", late), device); code != http.StatusConflict {
					t.Fatalf("withdraw/re-add status=%d want=409", code)
				}
			}
			if operation == "retarget" {
				if code, _ := g.save(id, updateEnforcementType, "com.example.continuity.first", enforcement("27.1.0", late)); code != http.StatusConflict {
					t.Fatalf("retarget round trip status=%d want=409", code)
				}
			}
		})
	}
}
