package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/localadmin"
)

// Every managed administrator refusal maps to a value-free public failure.
func TestLocalAdminFailuresAreValueFree(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		err    error
		status int
		code   string
	}{
		{localadmin.ErrInvalid, http.StatusBadRequest, "invalid-request"},
		{localadmin.ErrIneligible, http.StatusBadRequest, "invalid-request"},
		{localadmin.ErrForbidden, http.StatusForbidden, "forbidden"},
		{localadmin.ErrConflict, http.StatusConflict, "invalid-state"},
		{localadmin.ErrNotFound, http.StatusConflict, "invalid-state"},
		{errors.New("SYNTHETIC-PASSWORD-IN-ERROR"), http.StatusServiceUnavailable, "unavailable"},
	} {
		recorder := httptest.NewRecorder()
		writeLocalAdminFailure(recorder, test.err)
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
func TestLocalAdminOnlyTheRevealCarriesAPassword(t *testing.T) {
	t.Parallel()
	for name, value := range map[string]any{"status": localadmin.Status{}, "receipt": localadmin.Receipt{}, "policies": localadmin.Policies{}, "policy": localadmin.ProfilePolicy{}} {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if lowered := strings.ToLower(string(raw)); strings.Contains(lowered, "password") || strings.Contains(lowered, "hash") {
			t.Fatalf("%s response has a credential field: %s", name, raw)
		}
	}
	raw, _ := json.Marshal(localadmin.Reveal{}) //nolint:gosec // Empty fixture: asserts the field exists, carries no value.
	if !strings.Contains(string(raw), `"password"`) {
		t.Fatal("the reveal response lost its password field")
	}
}

// The policy body has no defaults: every field is required, adminFullName
// may be null, and an out-of-bounds value is refused before authority.
func TestLocalAdminPolicyBodyHasNoDefaults(t *testing.T) {
	t.Parallel()
	decode := func(body string) (int64, bool) {
		fields, err := decodeStrictObject([]byte(body), localAdminPolicyBody)
		if err != nil {
			return 0, false
		}
		_, _, revision, ok := decodeLocalAdminPolicy(fields)
		return revision, ok
	}
	const good = `{"serverId":"s","profileUuid":"P","adminShortName":"fleetadmin","adminFullName":null,"adminHidden":true,"primaryAccount":"standard","rotationIntervalDays":30,"expectedRevision":3}`
	if revision, ok := decode(good); !ok || revision != 3 {
		t.Fatalf("valid body refused or its revision lost: %d %v", revision, ok)
	}
	for label, body := range map[string]string{ //nolint:gosec // Synthetic request bodies; no credential.
		"missing name":        `{"serverId":"s","profileUuid":"P","adminFullName":null,"adminHidden":true,"primaryAccount":"standard","rotationIntervalDays":30,"expectedRevision":0}`,
		"missing full name":   `{"serverId":"s","profileUuid":"P","adminShortName":"fleetadmin","adminHidden":true,"primaryAccount":"standard","rotationIntervalDays":30,"expectedRevision":0}`,
		"fractional days":     `{"serverId":"s","profileUuid":"P","adminShortName":"fleetadmin","adminFullName":null,"adminHidden":true,"primaryAccount":"standard","rotationIntervalDays":1.5,"expectedRevision":0}`,
		"unknown role":        `{"serverId":"s","profileUuid":"P","adminShortName":"fleetadmin","adminFullName":null,"adminHidden":true,"primaryAccount":"root","rotationIntervalDays":30,"expectedRevision":0}`,
		"password field":      `{"serverId":"s","profileUuid":"P","adminShortName":"fleetadmin","adminFullName":null,"adminHidden":true,"primaryAccount":"standard","rotationIntervalDays":30,"expectedRevision":0,"password":"x"}`,
		"missing revision":    `{"serverId":"s","profileUuid":"P","adminShortName":"fleetadmin","adminFullName":null,"adminHidden":true,"primaryAccount":"standard","rotationIntervalDays":30}`,
		"negative revision":   `{"serverId":"s","profileUuid":"P","adminShortName":"fleetadmin","adminFullName":null,"adminHidden":true,"primaryAccount":"standard","rotationIntervalDays":30,"expectedRevision":-1}`,
		"fractional revision": `{"serverId":"s","profileUuid":"P","adminShortName":"fleetadmin","adminFullName":null,"adminHidden":true,"primaryAccount":"standard","rotationIntervalDays":30,"expectedRevision":1.5}`,
		"inexact revision":    `{"serverId":"s","profileUuid":"P","adminShortName":"fleetadmin","adminFullName":null,"adminHidden":true,"primaryAccount":"standard","rotationIntervalDays":30,"expectedRevision":9007199254740992}`,
	} {
		if _, ok := decode(body); ok {
			t.Errorf("%s admitted", label)
		}
	}
}

// The published contract names every state, operation and blocker the
// service can return.
func TestLocalAdminOpenAPIMatchesTheService(t *testing.T) {
	t.Parallel()
	document := map[string]any{"paths": map[string]any{}}
	addMDMLocalAdminOpenAPI(document)
	raw, err := json.Marshal(document["paths"])
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, want := range []string{localadmin.StatePending, localadmin.StateCurrent, localadmin.StateSuperseded, localadmin.StateFailed, localadmin.StateUncertain,
		localadmin.OperationCreate, localadmin.OperationRotate, localadmin.BlockedNoManagedAccount, localadmin.BlockedChangeOpen, localadmin.BlockedAccountUnknown,
		localadmin.BlockedGenerationUnknown, localadmin.ConflictShortNameExists, "expectedRevision", "revision", mdmLocalAdminPoliciesPath, mdmLocalAdminPath, mdmLocalAdminRotationsPath, mdmLocalAdminRevealPath} {
		if !strings.Contains(text, `"`+want+`"`) {
			t.Errorf("OpenAPI lacks %q", want)
		}
	}
}
