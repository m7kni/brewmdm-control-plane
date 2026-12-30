package audit

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

func TestRuntimeSettingChangeFacts(t *testing.T) {
	t.Parallel()
	fact := RuntimeSettingChangeFact{
		Actor: uuid.New(), Session: uuid.New(), Key: "mail.connection",
		Before: json.RawMessage(`"unconfigured"`), After: json.RawMessage(`"configured"`),
		Revision: 1, At: time.Now().UTC(),
	}
	entry, err := NewRuntimeSettingChanged(fact)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := postgresEvent(entry); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{`"other"`, `true`, `1`, `["configured"]`, `null`} {
		before, after := fact, fact
		before.Before, after.After = json.RawMessage(value), json.RawMessage(value)
		if _, err := NewRuntimeSettingChanged(before); err == nil {
			t.Errorf("accepted before=%s", value)
		}
		if _, err := NewRuntimeSettingChanged(after); err == nil {
			t.Errorf("accepted after=%s", value)
		}
	}
	fact.Key = "advisory.providersEnabled"
	fact.Before, fact.After = json.RawMessage(`true`), json.RawMessage(`false`)
	if _, err := NewRuntimeSettingChanged(fact); err != nil {
		t.Fatal(err)
	}
}

func TestUserPreassignedFacts(t *testing.T) {
	t.Parallel()
	actor, subject := uuid.NewString(), uuid.NewString()
	for _, tc := range []struct {
		role   authz.Role
		custom string
		valid  bool
	}{
		{authz.Admin, "", true}, {authz.Operator, "", true}, {authz.Auditor, "", true},
		{"", uuid.NewString(), true}, {"other", "", false}, {authz.Owner, "", false},
		{"", "", false}, {authz.Admin, uuid.NewString(), false},
	} {
		entry, err := NewUserPreassigned(actor, subject, string(tc.role), tc.custom)
		if (err == nil) != tc.valid {
			t.Errorf("role %q custom=%t: want valid=%t, got %v", tc.role, tc.custom != "", tc.valid, err)
		} else if tc.valid {
			if _, err := postgresEvent(entry); err != nil {
				t.Error(err)
			}
		}
	}
}
