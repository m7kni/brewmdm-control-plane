package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/recoverylock"
)

// Every Recovery Lock refusal maps to a value-free public failure, and an
// unknown error never echoes its text.
func TestRecoveryLockFailuresAreValueFree(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		err    error
		status int
		code   string
	}{
		{recoverylock.ErrInvalid, http.StatusBadRequest, "invalid-request"},
		{recoverylock.ErrIneligible, http.StatusBadRequest, "invalid-request"},
		{recoverylock.ErrForbidden, http.StatusForbidden, "forbidden"},
		{recoverylock.ErrConflict, http.StatusConflict, "invalid-state"},
		{recoverylock.ErrNotFound, http.StatusConflict, "invalid-state"},
		{errors.New("SYNTHETIC-PASSWORD-IN-ERROR"), http.StatusServiceUnavailable, "unavailable"},
	} {
		recorder := httptest.NewRecorder()
		writeRecoveryLockFailure(recorder, test.err)
		var body map[string]any
		if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if recorder.Code != test.status || body["error"] != test.code || recorder.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%v: status=%d body=%v", test.err, recorder.Code, body)
		}
		if strings.Contains(recorder.Body.String(), "SYNTHETIC-PASSWORD") {
			t.Fatal("a failure echoed its error text")
		}
	}
}

// Only the reveal response type has a password field.
func TestRecoveryLockOnlyTheRevealCarriesAPassword(t *testing.T) {
	t.Parallel()
	for name, value := range map[string]any{"status": recoverylock.Status{}, "receipt": recoverylock.Receipt{}, "readiness": recoverylock.LockReadiness{}} {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.ToLower(string(raw)), "password") {
			t.Fatalf("%s response has a password field: %s", name, raw)
		}
	}
	raw, _ := json.Marshal(recoverylock.Reveal{}) //nolint:gosec // Empty fixture: asserts the field exists, carries no value.
	if !strings.Contains(string(raw), `"password"`) {
		t.Fatal("the reveal response lost its password field")
	}
}

// The published contract admits every operation the changes route accepts
// and every operation and state the status and reveal responses can carry.
func TestRecoveryLockOpenAPIAdmitsAdoptionAndRetiring(t *testing.T) {
	t.Parallel()
	document := map[string]any{"paths": map[string]any{}}
	addMDMRecoveryLockOpenAPI(document)
	raw, err := json.Marshal(document["paths"])
	if err != nil {
		t.Fatal(err)
	}
	var paths map[string]map[string]any
	if err = json.Unmarshal(raw, &paths); err != nil {
		t.Fatal(err)
	}
	enum := func(node any, keys ...string) []any {
		t.Helper()
		for _, k := range keys {
			m, ok := node.(map[string]any)
			if !ok {
				t.Fatalf("no object at %q in %v", k, keys)
			}
			node = m[k]
		}
		values, _ := node.([]any)
		return values
	}
	has := func(values []any, want string) bool {
		for _, v := range values {
			if v == want {
				return true
			}
		}
		return false
	}
	change := paths[mdmRecoveryLockChangesPath]["post"]
	if ops := enum(change, "requestBody", "content", "application/json", "schema", "properties", "operation", "enum"); !has(ops, recoverylock.OperationAdopt) {
		t.Fatalf("changes request operations %v lack adopt", ops)
	}
	item := paths[mdmRecoveryLockPath]["get"]
	for _, k := range []string{"responses", "200", "content", "application/json", "schema", "properties", "credentials", "items"} {
		item = item.(map[string]any)[k]
	}
	if ops := enum(item, "properties", "operation", "enum"); !has(ops, recoverylock.OperationAdopt) {
		t.Fatalf("status credential operations %v lack adopt", ops)
	}
	if states := enum(item, "properties", "state", "enum"); !has(states, recoverylock.StateRetiring) {
		t.Fatalf("status credential states %v lack retiring", states)
	}
	if states := enum(paths[mdmRecoveryLockRevealPath]["post"], "responses", "200", "content", "application/json", "schema", "properties", "state", "enum"); !has(states, recoverylock.StateRetiring) {
		t.Fatalf("reveal states %v lack retiring", states)
	}
}
