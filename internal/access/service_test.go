package access

import (
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

func TestLifecycleAuthorizationMatrix(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name                    string
		actor, subject, newRole authz.Role
		self                    bool
		action                  string
		want                    bool
	}{
		{"owner changes admin", authz.Owner, authz.Admin, authz.Operator, false, replaceAssignments, true},
		{"owner disables owner", authz.Owner, authz.Owner, "", false, Disable, true},
		{"owner cannot mutate self", authz.Owner, authz.Owner, "", true, Disable, false},
		{"admin changes operator", authz.Admin, authz.Operator, authz.Auditor, false, replaceAssignments, true},
		{"admin cannot promote owner", authz.Admin, authz.Operator, authz.Owner, false, replaceAssignments, false},
		{"admin disables admin", authz.Admin, authz.Admin, "", false, Disable, true},
		{"admin cannot mutate self", authz.Admin, authz.Admin, "", true, Disable, false},
		{"admin grants admin", authz.Admin, authz.Operator, authz.Admin, false, replaceAssignments, true},
		{"admin cannot mutate owner", authz.Admin, authz.Owner, "", false, Remove, false},
		{"operator cannot mutate", authz.Operator, authz.Auditor, "", false, Disable, false},
		{"auditor cannot mutate", authz.Auditor, authz.Operator, "", false, Reinstate, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if got := authorized(test.actor, test.subject, test.self, test.action, test.newRole); got != test.want {
				t.Fatalf("authorized() = %v, want %v", got, test.want)
			}
		})
	}
}
