package audit

import (
	"context"
	"os"
	"testing"
	"testing/fstest"

	"github.com/google/uuid"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestUserDisplayNameAuditConstructor(t *testing.T) {
	actor, subject := uuid.NewString(), uuid.NewString()
	for _, mutation := range []UserDisplayNameMutation{UserDisplayNameSet, UserDisplayNameCleared} {
		entry, err := NewUserDisplayNameChanged(actor, subject, mutation)
		if err != nil {
			t.Fatal(err)
		}
		record, err := postgresEvent(entry)
		if err != nil {
			t.Fatal(err)
		}
		if record.eventType != "user.display-name.changed" || !record.actor.Valid || !record.subject.Valid || record.actorDevice.Valid || string(record.data) != `{"mutation":"`+string(mutation)+`"}` || !record.occurredAt.IsZero() {
			t.Fatalf("record=%#v", record)
		}
	}
	for _, item := range []struct {
		actor, subject string
		mutation       UserDisplayNameMutation
	}{
		{uuid.Nil.String(), subject, UserDisplayNameSet}, {actor, uuid.Nil.String(), UserDisplayNameSet}, {"invalid", subject, UserDisplayNameSet}, {actor, subject, "name"},
	} {
		if _, err := NewUserDisplayNameChanged(item.actor, item.subject, item.mutation); err == nil {
			t.Errorf("accepted %#v", item)
		}
	}
	if _, err := postgresEvent(userDisplayNameEntry{}); err == nil {
		t.Fatal("invalid private entry accepted")
	}
}

func TestUserDisplayNameAuditAdmissionIsClosed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	files := fstest.MapFS{}
	for _, name := range []string{"000000000000_common.sql", "000000000010_crypto.sql", "000000000020_auth.sql", "000000000030_audit_outbox.sql", "000000000150_audit_event_vocabulary.sql", "000000000988_user_display_names.sql"} {
		content, err := os.ReadFile("../../db/schema/" + name) // #nosec G304 -- fixed repository fixture names, not caller-controlled paths.
		if err != nil {
			t.Fatal(err)
		}
		files[name] = &fstest.MapFile{Data: content}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	actor, subject := uuid.NewString(), uuid.NewString()
	for _, item := range []struct {
		name, data             string
		actor, subject, device any
		valid                  bool
	}{
		{"set", `{"mutation":"set"}`, actor, subject, nil, true},
		{"clear", `{"mutation":"cleared"}`, actor, subject, nil, true},
		{"extra", `{"mutation":"set","name":"private"}`, actor, subject, nil, false},
		{"empty", `{}`, actor, subject, nil, false},
		{"null", `{"mutation":null}`, actor, subject, nil, false},
		{"invalid", `{"mutation":"other"}`, actor, subject, nil, false},
		{"number", `{"mutation":1}`, actor, subject, nil, false},
		{"array", `[]`, actor, subject, nil, false},
		{"no_actor", `{"mutation":"set"}`, nil, subject, nil, false},
		{"no_subject", `{"mutation":"set"}`, actor, nil, nil, false},
		{"zero_actor", `{"mutation":"set"}`, uuid.Nil.String(), subject, nil, false},
		{"zero_subject", `{"mutation":"set"}`, actor, uuid.Nil.String(), nil, false},
		{"device", `{"mutation":"set"}`, actor, subject, uuid.NewString(), false},
	} {
		t.Run(item.name, func(t *testing.T) {
			_, err := h.ApplicationPool().Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,actor_device_id,data,occurred_at) VALUES('user.display-name.changed',$1,$2,$3,$4,clock_timestamp())`, item.actor, item.subject, item.device, item.data)
			if (err == nil) != item.valid {
				t.Errorf("admission valid=%v err=%v", item.valid, err)
			}
		})
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO audit_events(event_type,data,occurred_at) VALUES('foundation.started','{}',clock_timestamp())`); err != nil {
		t.Fatalf("legacy admission: %v", err)
	}
}
