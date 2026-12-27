package checkin

import (
	"bytes"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
)

func TestReturnToServiceApprovalProvenance(t *testing.T) {
	f := newPolicyFixture(t)
	for _, tc := range []struct {
		name           string
		agentOperation string
		otherActor     bool
		allowed        bool
	}{
		{name: "browser approval", allowed: true},
		{name: "agent approval", agentOperation: "POST /api/v1/mdm/enrolments/{enrolmentId}/destructive-commands", allowed: true},
		{name: "wrong actor", agentOperation: "POST /api/v1/mdm/enrolments/{enrolmentId}/destructive-commands", otherActor: true},
		{name: "wrong operation", agentOperation: "GET /api/v1/devices"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			channel := "rts-approval-" + uuid.NewString()
			transport, cert, id := f.device(t, channel)
			f.eligible(t, channel)
			plan := f.plan(t, id, channel, cert, true)
			if tc.agentOperation != "" {
				f.linkAgentApproval(t, plan, tc.agentOperation, tc.otherActor)
			}
			before := f.snapshot(t, plan)
			reply := runSignedCheckin(f.ctx, transport, rtsRequest(channel))
			if !tc.allowed {
				requirePolicyEmpty(t, reply, 400)
				if !bytes.Equal(before, f.snapshot(t, plan)) {
					t.Fatal("unrelated approval use changed the plan, escrow or audit")
				}
				return
			}
			dict := requireRTS(t, reply, true)["ReturnToService"].(map[string]any)
			wifi, _ := dict["WiFiProfileData"].([]byte)
			bootstrap, _ := dict["BootstrapToken"].([]byte)
			if !bytes.Equal(wifi, wifiCanary) || !bytes.Equal(bootstrap, bootstrapCanary) {
				t.Fatal("approved consumer did not receive the fixture material")
			}
			f.reason(t, id, "consumed")
			requireRTS(t, runSignedCheckin(f.ctx, transport, rtsRequest(channel)), false)
			f.reason(t, id, "already-consumed")
		})
	}
	f.scanPolicyOutputs(t)
}

func (f *policyFixture) linkAgentApproval(t *testing.T, plan uuid.UUID, operation string, otherActor bool) {
	t.Helper()
	pool := f.h.MigrationPool()
	var actor uuid.UUID
	if otherActor {
		actor = uuid.New()
		if _, err := rolefixture.Create(f.ctx, pool, rolefixture.RoleSpec{UserID: actor, Role: "owner"}); err != nil {
			t.Fatal(err)
		}
	} else if err := pool.QueryRow(f.ctx, `SELECT approved_by FROM mdm_return_to_service_plans WHERE id=$1`, plan).Scan(&actor); err != nil {
		t.Fatal(err)
	}
	credential, use := uuid.New(), uuid.New()
	// Historical attribution only: no token presentation or live grant. As for
	// the browser's expired session, the consumer relies on a committed approval.
	if _, err := pool.Exec(f.ctx, `INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at)
SELECT $2,'RTS fixture',sha256(uuid_send($2::uuid)),$3,approved_at-interval '2 hours',approved_at+interval '1 hour'
FROM mdm_return_to_service_plans WHERE id=$1`, plan, credential, actor); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(f.ctx, `INSERT INTO api_token_audit_events(id,operation,actor_kind,actor_user_id,actor_token_id,subject_token_id,scopes,request_operation,occurred_at)
SELECT $2,'use','api-token',$3,$4,$4,ARRAY['agent:operations'],$5,approved_at
FROM mdm_return_to_service_plans WHERE id=$1`, plan, use, actor, credential, operation); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(f.ctx, `UPDATE mdm_return_to_service_plans SET approved_session_id=NULL,approved_agent_use_id=$2 WHERE id=$1`, plan, use); err != nil {
		t.Fatal(err)
	}
}
