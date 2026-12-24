package schema_test

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/google/uuid"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

// Migration 263 admits only the notice send fact and keeps the inherited
// invitation data checks, exercised as the serving role before and after.
func TestDeviceMessageSend263AuditAdmission(t *testing.T) {
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == "263" })
	if index < 0 {
		t.Fatal("migration 263 is missing")
	}
	prior, after := fingerprinttest.SnapshotSource(t, current, index), current
	if index+1 < len(current.Steps) {
		after = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	ctx := t.Context()
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, prior)
	app := h.ApplicationPool()
	var actor uuid.UUID
	if err := h.MigrationPool().QueryRow(ctx, `INSERT INTO users(role,state) VALUES ('admin','active') RETURNING id`).Scan(&actor); err != nil {
		t.Fatal(err)
	}
	message, target, invitation := uuid.New(), uuid.New(), uuid.New()
	const insert = `INSERT INTO audit_events(event_type, actor_user_id, actor_device_id, subject_id, occurred_at, data) VALUES ($1,$2,$3,$4,clock_timestamp(),$5::jsonb)`
	exec := func(name, event string, eventActor, device, subject any, data any, want string) {
		t.Helper()
		raw, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = app.Exec(ctx, insert, event, eventActor, device, subject, raw); auditSQLState(err) != want {
			t.Errorf("%s / %s: SQLSTATE %q, want %q (error %v)", event, name, auditSQLState(err), want, err)
		}
	}
	invitations := func() {
		t.Helper()
		for _, event := range []string{"invitation.created", "invitation.accepted"} {
			payload := func(role any) map[string]any {
				value := map[string]any{"role": role}
				if event == "invitation.accepted" {
					value["invitationId"] = invitation.String()
				}
				return value
			}
			var eventActor any = actor
			if event == "invitation.accepted" {
				eventActor = nil
			}
			for _, role := range []string{"owner", "admin", "operator", "auditor"} {
				exec(role, event, eventActor, nil, message, payload(role), "")
			}
			extra := payload("admin")
			extra["extra"] = true
			exec("unknown role", event, eventActor, nil, message, payload("custom"), "23514")
			exec("null role", event, eventActor, nil, message, payload(nil), "23514")
			exec("extra field", event, eventActor, nil, message, extra, "23514")
		}
	}
	valid := func(kind string) map[string]any {
		return map[string]any{"schemaVersion": 1, "targetKind": kind, "targetId": target}
	}
	const sent = "device-message.sent"
	invitations()
	exec("before admission", sent, actor, nil, message, valid("device"), "23514")
	fingerprinttest.Apply(ctx, t, h, after)
	invitations()
	exec("device", sent, actor, nil, message, valid("device"), "")
	exec("group", sent, actor, nil, message, valid("group"), "")
	for name, data := range map[string]map[string]any{
		"unknown kind":     {"schemaVersion": 1, "targetKind": "user", "targetId": target},
		"nil target":       {"schemaVersion": 1, "targetKind": "device", "targetId": uuid.Nil},
		"missing target":   {"schemaVersion": 1, "targetKind": "device"},
		"message text":     {"schemaVersion": 1, "targetKind": "device", "targetId": target, "title": "Maintenance"},
		"schema version 2": {"schemaVersion": 2, "targetKind": "device", "targetId": target},
		"non-string id":    {"schemaVersion": 1, "targetKind": "device", "targetId": 7},
	} {
		exec(name, sent, actor, nil, message, data, "23514")
	}
	exec("no actor", sent, nil, nil, message, valid("device"), "23514")
	exec("device actor", sent, actor, target, message, valid("device"), "23514")
	exec("no subject", sent, actor, nil, nil, valid("device"), "23514")
	exec("nil subject", sent, actor, nil, uuid.Nil, valid("device"), "23514")
}
