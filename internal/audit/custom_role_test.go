package audit

import (
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

func TestCustomRoleAuditCapturesOnlyTheClosedDelta(t *testing.T) {
	actor, role := uuid.New(), uuid.New()
	added := []authz.Capability{authz.FleetRead, authz.AccessRead}
	entry, err := NewCustomRoleUpdated(actor, role, 2, added, []authz.Capability{authz.AuditRead})
	if err != nil {
		t.Fatal(err)
	}
	added[0] = authz.AuditRead
	record, err := postgresEvent(entry)
	if err != nil {
		t.Fatal(err)
	}
	if record.eventType != string(CustomRoleUpdated) || !record.actor.Valid || record.actor.Bytes != actor ||
		!record.subject.Valid || record.subject.Bytes != role ||
		string(record.data) != `{"schemaVersion":1,"revision":2,"added":["access.read","fleet.read"],"removed":["audit.read"]}` {
		t.Fatal("role update did not preserve its typed actor, subject and canonical delta")
	}
	for _, tc := range []struct {
		added, removed []authz.Capability
	}{
		{[]authz.Capability{authz.FleetRead, authz.FleetRead}, nil},
		{[]authz.Capability{authz.FleetRead}, []authz.Capability{authz.FleetRead}},
		{[]authz.Capability{authz.AccessMutate}, nil},
	} {
		if _, err := NewCustomRoleUpdated(actor, role, 2, tc.added, tc.removed); err == nil {
			t.Fatal("invalid capability delta was accepted")
		}
	}
}
