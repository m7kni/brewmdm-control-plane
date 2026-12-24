package schema_test

import (
	"testing"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

func TestAssignmentProposalAuditMigration(t *testing.T) {
	ctx := t.Context()
	current := currentSchemaCached(t)
	before, index := auditSchemaAt(t, current, "311")
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, before)
	app := h.ApplicationPool()
	user, assignment, proposal := uuid.New(), uuid.New(), uuid.New()
	mustExec(ctx, t, app, `INSERT INTO users(id,role,state) VALUES ($1,'owner','active')`, user)
	const insert = `INSERT INTO audit_events(id,event_type,actor_user_id,actor_device_id,subject_id,occurred_at,data)
		VALUES(gen_random_uuid(),$1,$2,$3,$4,now(),
			(jsonb_build_object('schemaVersion',1,'proposalId',$5::uuid,'target','base','baseCommit',repeat('a',40))
			|| $6::jsonb) - $7::text)`
	const event = "fleet-config.assignment.proposal"
	const kind = `{"kind":"PackageAssignment"}`
	mustExec(ctx, t, app, insert, "fleet-config.group.proposal", user, nil, assignment, proposal, "{}", "")
	_, err := app.Exec(ctx, insert, event, user, nil, assignment, proposal, kind, "")
	wantCode(t, "unregistered proposal", err, "23503")
	fingerprinttest.Apply(ctx, t, h, auditSchemaAfter(t, current, index))
	for _, extra := range []string{kind, `{"kind":"AppStoreAssignment","pullRequest":42,"target":"prod"}`} {
		mustExec(ctx, t, app, insert, event, user, nil, assignment, proposal, extra, "")
	}
	var old, added int
	err = app.QueryRow(ctx, `SELECT count(*) FILTER (WHERE event_type='fleet-config.group.proposal'),
			count(*) FILTER (WHERE event_type=$1)
		FROM audit_events WHERE subject_id=$2 AND event_type=ANY($3::text[])`,
		event, assignment, audit.KnownFoundationEventNames()).Scan(&old, &added)
	if err != nil || old != 1 || added != 2 {
		t.Fatalf("visible proposals after upgrade: groups %d, assignments %d: %v", old, added, err)
	}
	reject := func(actor, device, subject any, data, omit string) {
		t.Helper()
		_, err := app.Exec(ctx, insert, event, actor, device, subject, proposal, data, omit)
		wantCode(t, "proposal with "+data+" omitting "+omit, err, "23514")
	}
	reject(nil, nil, assignment, kind, "")
	reject(user, uuid.New(), assignment, kind, "")
	reject(user, nil, nil, kind, "")
	for _, field := range []string{"kind", "schemaVersion", "proposalId", "target", "baseCommit"} {
		reject(user, nil, assignment, kind, field)
	}
	for _, invalid := range []string{
		`{"kind":"Group"}`, `{"kind":null}`, `{"kind":"PackageAssignment","extra":true}`,
		`{"kind":"AppStoreAssignment","schemaVersion":2}`, `{"kind":"PackageAssignment","target":"other"}`,
		`{"kind":"AppStoreAssignment","baseCommit":"short"}`, `{"kind":"PackageAssignment","proposalId":"broken"}`,
		`{"kind":"PackageAssignment","pullRequest":0}`, `{"kind":"AppStoreAssignment","pullRequest":"42"}`,
	} {
		reject(user, nil, assignment, invalid, "")
	}
}
