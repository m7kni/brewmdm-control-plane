package schema_test

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

// The red-ref runs this same test against 258 with no new schema or guard.
// Invitation equivalence exercises actual CHECK constraints as the serving role.
func TestNativeAssignment259AppRoleAuditEquivalence(t *testing.T) {
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == "259" })
	prior, after := current, current
	if index >= 0 {
		prior = fingerprinttest.SnapshotSource(t, current, index)
		if index+1 < len(current.Steps) {
			after = fingerprinttest.SnapshotSource(t, current, index+1)
		}
	}
	ctx := t.Context()
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, prior)
	app := h.ApplicationPool()
	var actor uuid.UUID
	seedActor := func() {
		t.Helper()
		if err := h.MigrationPool().QueryRow(ctx, `INSERT INTO users(role,state) VALUES ('admin','active') RETURNING id`).Scan(&actor); err != nil {
			t.Fatal(err)
		}
	}
	seedActor()
	subject, assignment, invitation := uuid.New(), uuid.New(), uuid.New()
	const insert = `INSERT INTO audit_events(event_type, actor_user_id, actor_device_id, subject_id, occurred_at, data) VALUES ($1,$2,$3,$4,clock_timestamp(),$5::jsonb)`
	type sample struct {
		name, event string
		data        any
		want        string
	}
	var old []sample
	for _, event := range []string{"invitation.created", "invitation.accepted"} {
		payload := func(role any) map[string]any {
			value := map[string]any{"role": role}
			if event == "invitation.accepted" {
				value["invitationId"] = invitation.String()
			}
			return value
		}
		for _, role := range []string{"owner", "admin", "operator", "auditor"} {
			old = append(old, sample{role, event, payload(role), ""})
		}
		missing, extra, badID := payload("admin"), payload("admin"), payload("admin")
		delete(missing, "role")
		extra["extra"] = true
		old = append(old, sample{"unknown role", event, payload("custom"), "23514"},
			sample{"missing role", event, missing, "23514"}, sample{"null role", event, payload(nil), "23514"},
			sample{"non-string role", event, payload(1), "23514"}, sample{"extra field", event, extra, "23514"})
		if event == "invitation.accepted" {
			// A parseable but noncanonical UUID must fail the equality check.
			badID["invitationId"] = "{" + invitation.String() + "}"
			old = append(old, sample{"noncanonical invitation ID", event, badID, "23514"})
		}
	}
	latest := []sample{
		{"assignment", "mdm.directory-assignment.set", map[string]any{"schemaVersion": 1, "assignmentId": assignment, "source": "enrolment"}, ""},
		{"end", "mdm.directory-assignment.ended", map[string]any{"schemaVersion": 1, "assignmentId": assignment, "reason": "retired"}, ""},
		{"details", "mdm.operator-details.changed", map[string]any{"schemaVersion": 1, "fields": []string{"assetTag", "location"}}, ""},
		{"null assignment", "mdm.directory-assignment.set", map[string]any{"schemaVersion": 1, "assignmentId": nil, "source": "manual"}, "23514"},
		{"bad reason", "mdm.directory-assignment.ended", map[string]any{"schemaVersion": 1, "assignmentId": assignment, "reason": "unrecognised"}, "23514"},
		{"extra field", "mdm.directory-assignment.set", map[string]any{"schemaVersion": 1, "assignmentId": assignment, "source": "manual", "name": "extra"}, "23514"},
		{"duplicate field", "mdm.operator-details.changed", map[string]any{"schemaVersion": 1, "fields": []string{"assetTag", "assetTag"}}, "23514"},
		{"field values", "mdm.operator-details.changed", map[string]any{"schemaVersion": 1, "fields": map[string]string{"location": "fixture"}}, "23514"},
		{"unknown name", "mdm.operator-details.replaced", map[string]any{}, "23514"},
	}
	insertAs := func(s sample, eventActor, device, target any) {
		t.Helper()
		data, err := json.Marshal(s.data)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = app.Exec(ctx, insert, s.event, eventActor, device, target, data); auditSQLState(err) != s.want {
			t.Errorf("app-role %s / %s: SQLSTATE %q, want %q (error %v)", s.event, s.name, auditSQLState(err), s.want, err)
		}
	}
	oldMatrix := func() {
		for _, s := range old {
			if s.event == "invitation.accepted" {
				insertAs(s, nil, nil, subject)
			} else {
				insertAs(s, actor, nil, subject)
			}
		}
	}
	oldMatrix()
	if index >= 0 {
		for _, s := range latest[:3] {
			s.want = "23514"
			insertAs(s, actor, nil, subject)
		}
		fingerprinttest.Apply(ctx, t, h, after)
	}
	newMatrix := func() {
		for _, s := range latest {
			insertAs(s, actor, nil, subject)
		}
		for _, s := range latest[:3] {
			s.want = "23514"
			insertAs(s, nil, nil, subject)
			insertAs(s, actor, assignment, subject)
			insertAs(s, actor, nil, nil)
			insertAs(s, actor, nil, uuid.Nil)
		}
	}
	newMatrix()
	if index >= 0 {
		oldMatrix()
		h.Reset(t)
		fingerprinttest.Apply(ctx, t, h, after)
		app = h.ApplicationPool()
		seedActor()
		oldMatrix()
		newMatrix()
	}
}

func auditSQLState(err error) string {
	if err == nil {
		return ""
	}
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		return pe.Code
	}
	return "non-postgres-error"
}
