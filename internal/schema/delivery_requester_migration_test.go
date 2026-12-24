package schema_test

import (
	"testing"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

func TestDeliveryRequesterUpgrade(t *testing.T) {
	ctx := t.Context()
	current := currentSchemaCached(t)
	before, index := auditSchemaAt(t, current, "319")
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, before)
	const oldWriter = `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at)
 VALUES(gen_random_uuid(),gen_random_uuid()::text,'DeviceInformation','example',now()+interval '1 hour')`
	mustExec(ctx, t, h.ApplicationPool(), oldWriter)
	fingerprinttest.Apply(ctx, t, h, auditSchemaAfter(t, current, index))
	mustExec(ctx, t, h.ApplicationPool(), oldWriter)
	var count int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_commands WHERE requested_by_user_id IS NULL AND request_authority IS NULL`).Scan(&count); err != nil || count != 2 {
		t.Fatalf("system commands = %d, %v", count, err)
	}

	// An assignment is saved before the server knows the delivery route.
	const changed = `INSERT INTO audit_events(id,event_type,actor_user_id,subject_id,occurred_at,data)
 VALUES(gen_random_uuid(),'mdm.profile.assignment-changed',$1,$2,now(),$3)`
	app := h.ApplicationPool()
	author, assignment := uuid.New(), uuid.New()
	mustExec(ctx, t, app, `INSERT INTO users(id,role) VALUES($1,'admin')`, author)
	const saved = `{"schemaVersion":1,"revision":1,"state":"claim"}`
	mustExec(ctx, t, app, changed, author, assignment, saved)
	for _, test := range []struct {
		reason         string
		actor, subject any
		data           string
	}{
		{"missing author", nil, assignment, saved},
		{"missing assignment", author, nil, saved},
		{"missing revision", author, assignment, `{"schemaVersion":1,"state":"claim"}`},
		{"invalid state", author, assignment, `{"schemaVersion":1,"revision":1,"state":"pending"}`},
		{"unexpected field", author, assignment, `{"schemaVersion":1,"revision":1,"state":"claim","content":"extra"}`},
	} {
		_, err := app.Exec(ctx, changed, test.actor, test.subject, test.data)
		wantCode(t, test.reason, err, "23514")
	}
}
