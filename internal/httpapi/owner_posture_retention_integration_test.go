package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/posture"
)

// Exercise the real browser route, locked grant, fleet-config planner/apply and
// retained history together. No service or database collaborator is mocked.
func TestPostureCohortRevisionCASAndFleetApplyDeletionRetainHistory(t *testing.T) {
	t.Parallel()
	for _, ending := range []string{"revoke", "expiry"} {
		t.Run(ending, func(t *testing.T) {
			f := newFleetApplyFixture(t)
			limits, err := adminapi.PostureLimitsV1()
			if err != nil {
				t.Fatal(err)
			}
			service, err := posture.NewService(f.h.ApplicationPool(), limits)
			if err != nil {
				t.Fatal(err)
			}
			f.router = f.composeWith(false, func(config *RouterConfig) {
				config.Posture = &PostureRoutesConfig{Sessions: ownerWaveTwoSessionsStub{session: f.owner}, Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin}
			})
			group := f.consoleGroup("Servers")
			key := "imported-staticgroup-" + group
			cohortPath := "/api/v1/posture/cohort-exceptions"
			grant := func(revision int64, rule string, status int) posture.CohortExceptionRecord {
				t.Helper()
				raw := fmt.Sprintf(`{"groupId":%q,"groupRevision":%d,"policyId":"macos","ruleId":%q,"expiresAt":%q}`, group, revision, rule, time.Now().UTC().Add(time.Hour).Truncate(time.Second).Format(postureExpiryLayout))
				response := updateLatestServe(f.router, updateLatestRequest(http.MethodPost, cohortPath, raw, true))
				if response.Code != status {
					t.Fatalf("grant revision %d: %d %s", revision, response.Code, response.Body.String())
				}
				if status != http.StatusOK {
					var failure map[string]json.RawMessage
					if json.Unmarshal(response.Body.Bytes(), &failure) != nil || string(failure["error"]) != `"invalid-state"` {
						t.Fatalf("open conflict: %s", response.Body.String())
					}
					return posture.CohortExceptionRecord{}
				}
				var result struct {
					Exception posture.CohortExceptionRecord `json:"exception"`
				}
				if json.Unmarshal(response.Body.Bytes(), &result) != nil {
					t.Fatal(response.Body.String())
				}
				return result.Exception
			}
			first := grant(1, "storage-encryption", http.StatusOK)
			apply := func(resources []applyResource, idempotency string, status int) {
				t.Helper()
				bundle := f.bundle(fleetconfig.Scope{Mode: "complete"}, resources...)
				plan := f.planOf(bundle)
				response := f.post("apply", f.apply.Secret, idempotency, applyBody(bundle, plan), nil)
				if response.Code != status {
					t.Fatalf("apply: %d %s", response.Code, response.Body.String())
				}
			}
			// A real group update adds an endpoint. The old request must not grant to
			// the unseen revision, nor write a grant/audit row on that conflict.
			endpoint := f.endpoint()
			apply([]applyResource{{"StaticGroup", key, map[string]any{"name": "Expanded servers", "members": []string{endpoint}}}}, "cohort-revise-0001", http.StatusOK)
			// Seed the agentless side of this revision as well. One enrolment
			// is also covered via its verified endpoint: three membership rows
			// represent only two MDM enrolments, never three devices.
			for index := range 2 {
				enrolment := uuid.New()
				channel := "cohort-" + enrolment.String()
				if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_devices(device_channel_id,authentication_generation) VALUES($1,gen_random_uuid())`, channel); err != nil {
					t.Fatal(err)
				}
				if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,'topic','magic','aa',1)`, enrolment, channel); err != nil {
					t.Fatal(err)
				}
				if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1::uuid,2,$2)`, group, enrolment); err != nil {
					t.Fatal(err)
				}
				if index == 0 {
					if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES(gen_random_uuid(),$1,$2::uuid,'verified','verified','{}',sha256('fixture'),clock_timestamp())`, channel, endpoint); err != nil {
						t.Fatal(err)
					}
				}
			}
			grant(1, "firewall", http.StatusConflict)
			var grants int
			if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM posture_cohort_exceptions WHERE group_id=$1::uuid`, group).Scan(&grants); err != nil || grants != 1 {
				t.Fatalf("stale grant wrote history: %d %v", grants, err)
			}
			preview := updateLatestServe(f.router, updateLatestRequest(http.MethodGet, cohortPath+"/preview/"+group, "", true))
			var coverage struct{ posture.CohortPreview }
			if preview.Code != http.StatusOK || json.Unmarshal(preview.Body.Bytes(), &coverage) != nil || coverage.GroupRevision != 2 || coverage.MemberCount != 2 {
				t.Fatalf("preview: %d %s", preview.Code, preview.Body.String())
			}
			second := grant(coverage.GroupRevision, "firewall", http.StatusOK)
			gone := []applyResource{{"StaticGroup", key, nil}}
			apply(gone, "cohort-delete-live-0001", http.StatusConflict)
			if ending == "revoke" {
				for _, record := range []posture.CohortExceptionRecord{first, second} {
					response := updateLatestServe(f.router, updateLatestRequest(http.MethodPost, cohortPath+"/"+record.ID+"/revoke", `{}`, true))
					if response.Code != http.StatusOK {
						t.Fatalf("revoke: %d %s", response.Code, response.Body.String())
					}
				}
			} else {
				// Process-edge clock fixture: make both grants expired without waiting.
				_, err := f.h.MigrationPool().Exec(f.ctx, `ALTER TABLE posture_cohort_exceptions DISABLE TRIGGER posture_cohort_exceptions_revoke_once;
UPDATE posture_cohort_exceptions SET granted_at=statement_timestamp()-interval '2 hours', expires_at=statement_timestamp()-interval '1 second';
ALTER TABLE posture_cohort_exceptions ENABLE TRIGGER posture_cohort_exceptions_revoke_once`)
				if err != nil {
					t.Fatal(err)
				}
			}
			apply(gone, "cohort-delete-ended-0001", http.StatusOK)
			var retained int
			if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM posture_cohort_exceptions WHERE group_id=$1::uuid AND live_group_id IS NULL`, group).Scan(&retained); err != nil || retained != 2 {
				t.Fatalf("retained history = %d %v", retained, err)
			}
			// The same fleet key and display name create a new identity, not a revival
			// of either historical revision binding.
			apply([]applyResource{{"StaticGroup", key, map[string]any{"name": "Servers", "members": []string{}}}}, "cohort-recreate-0001", http.StatusOK)
			var recreated string
			if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT id::text FROM device_groups WHERE name='Servers'`).Scan(&recreated); err != nil || recreated == group {
				t.Fatalf("recreated identity = %s %v", recreated, err)
			}
			view, err := service.FleetPage(f.ctx, f.owner, posture.FleetQuery{})
			if err != nil || len(view.CohortExceptions) != 2 {
				t.Fatalf("history read: %+v %v", view.CohortExceptions, err)
			}
			for _, record := range view.CohortExceptions {
				wantName := "Servers"
				if record.ID == second.ID {
					wantName = "Expanded servers"
				}
				if record.GroupID != group || !record.GroupChanged || record.GroupName != wantName || record.State == "active" {
					t.Fatalf("history changed or revived: %+v", record)
				}
			}
		})
	}
}
