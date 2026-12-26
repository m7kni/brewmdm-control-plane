package audit

import (
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

func TestDirectoryAssignmentRejectsInvalidRoleOrAttribution(t *testing.T) {
	t.Parallel()
	base := roleAssignmentEntry{fact: RoleAssignment{
		User: uuid.New(), Connection: uuid.New(), Identity: uuid.New(),
		Source: "directory", Role: authz.Custom, CustomRole: uuid.New(),
	}}
	if _, err := postgresEvent(&base); err != nil {
		t.Fatalf("custom role: %v", err)
	}
	for name, change := range map[string]func(*roleAssignmentEntry){
		"missing custom ID":     func(e *roleAssignmentEntry) { e.fact.CustomRole = uuid.Nil },
		"preset with custom ID": func(e *roleAssignmentEntry) { e.fact.Role = authz.Operator },
		"owner":                 func(e *roleAssignmentEntry) { e.fact.Role, e.fact.CustomRole = authz.Owner, uuid.Nil },
		"pending identity":      func(e *roleAssignmentEntry) { e.fact.Identity = uuid.Nil },
		"personal actor":        func(e *roleAssignmentEntry) { e.fact.Actor = uuid.New() },
		"embedded agent use":    func(e *roleAssignmentEntry) { e.use = uuid.New() },
	} {
		entry := base
		change(&entry)
		if _, err := postgresEvent(&entry); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
}
