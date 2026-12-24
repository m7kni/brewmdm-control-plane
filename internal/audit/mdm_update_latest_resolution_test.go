package audit

import (
	"slices"
	"testing"

	"github.com/google/uuid"
)

func TestMDMUpdateLatestResolutionCommittedAudit(t *testing.T) {
	actor, session, group := uuid.New(), uuid.New(), uuid.New()
	for _, tc := range []struct {
		name, scope string
		session     uuid.UUID
		revision    int64
		stored      bool
		data        string
	}{
		{"browser-group", group.String(), session, 4, true, `{"schemaVersion":1,"scope":"` + group.String() + `","resolutionRevision":4,"outcome":"stored","sessionId":"` + session.String() + `"}`},
		{"bearer-role", "ios", uuid.Nil, 0, false, `{"schemaVersion":1,"scope":"ios","resolutionRevision":0,"outcome":"unchanged"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entry, err := NewMDMUpdateLatestResolutionCommittedEvent(actor, tc.session, tc.scope, tc.revision, tc.stored)
			if err != nil {
				t.Fatal(err)
			}
			record, err := postgresEvent(entry)
			if err != nil || record.eventType != string(MDMUpdateLatestResolutionCommitted) || !record.actor.Valid || uuid.UUID(record.actor.Bytes) != actor || record.actorDevice.Valid || record.subject.Valid || string(record.data) != tc.data {
				t.Fatal("resolution audit event did not produce its exact closed shape")
			}
		})
	}
	for _, scope := range []string{"", "fixture group name", uuid.Nil.String(), "A43E2013-47DB-4BC9-B606-137C62A1279C"} {
		if _, err := NewMDMUpdateLatestResolutionCommittedEvent(actor, session, scope, 1, true); err == nil {
			t.Fatal("constructor accepted a non-canonical scope")
		}
	}
	if _, err := NewMDMUpdateLatestResolutionCommittedEvent(uuid.Nil, session, "server", 0, false); err == nil {
		t.Fatal("constructor accepted a zero actor")
	}
	if _, err := NewMDMUpdateLatestResolutionCommittedEvent(actor, session, "server", -1, true); err == nil {
		t.Fatal("constructor accepted a negative revision")
	}
	if !slices.Contains(KnownFoundationEventNames(), string(MDMUpdateLatestResolutionCommitted)) {
		t.Fatal("event not exposed to the audit vocabulary")
	}
}

func TestLatestResolutionAuditContextUsesOnlyCheckedSource(t *testing.T) {
	ambient, admitted := uuid.New(), uuid.New()
	ctx := WithAgentUse(t.Context(), ambient)
	if _, ok := LatestResolutionAuditContext(ctx, uuid.NullUUID{}).Value(agentUseKey{}).(uuid.UUID); ok {
		t.Fatal("a browser actor inherited an unrelated credential use")
	}
	if use, _ := LatestResolutionAuditContext(ctx, uuid.NullUUID{UUID: admitted, Valid: true}).Value(agentUseKey{}).(uuid.UUID); use != admitted {
		t.Fatal("an agent fact did not replace ambient attribution with the checked use")
	}
}
