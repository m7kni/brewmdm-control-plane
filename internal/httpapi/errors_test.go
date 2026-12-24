package httpapi_test

import (
	"errors"
	"net/http"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
)

func TestResolveFailureUsesFrozenPrecedence(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		set  httpapi.FailureSet
		want httpapi.FailureClass
	}{
		{name: "schema before every later phase", set: httpapi.FailureSet{Schema: errors.New("attacker-body"), Authentication: errors.New("token"), Authorization: errors.New("role"), Resource: errors.New("resource"), State: errors.New("state"), Budget: errors.New("budget"), Dependency: errors.New("database")}, want: httpapi.FailureSchema},
		{name: "authentication before authorization", set: httpapi.FailureSet{Authentication: errors.New("token"), Authorization: errors.New("role")}, want: httpapi.FailureAuthentication},
		{name: "authorization before resource", set: httpapi.FailureSet{Authorization: errors.New("role"), Resource: errors.New("resource")}, want: httpapi.FailureAuthorization},
		{name: "resource before state", set: httpapi.FailureSet{Resource: errors.New("resource"), State: errors.New("state")}, want: httpapi.FailureResource},
		{name: "state before budget", set: httpapi.FailureSet{State: errors.New("state"), Budget: errors.New("budget")}, want: httpapi.FailureState},
		{name: "budget before dependency", set: httpapi.FailureSet{Budget: errors.New("budget"), Dependency: errors.New("database")}, want: httpapi.FailureBudget},
		{name: "unknown becomes dependency unavailable", set: httpapi.FailureSet{Unknown: errors.New("secret stack")}, want: httpapi.FailureDependency},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := httpapi.ResolveFailure(tt.set)
			if got.Class != tt.want {
				t.Fatalf("ResolveFailure().Class = %v, want %v", got.Class, tt.want)
			}
			if got.Status != expectedStatus(tt.want) {
				t.Fatalf("ResolveFailure().Status = %d", got.Status)
			}
			if got.PublicCode == "" {
				t.Fatal("ResolveFailure().PublicCode is empty")
			}
			if got.Cause == "" {
				t.Fatal("ResolveFailure().Cause is empty")
			}
		})
	}
}

func TestResolveFailureCarriesOnlySafeParameterNames(t *testing.T) {
	t.Parallel()

	valid := httpapi.ResolveFailure(httpapi.FailureSet{Schema: errors.New("invalid"), Parameter: "placement"})
	if valid.Parameter != "placement" {
		t.Fatalf("Parameter = %q, want placement", valid.Parameter)
	}
	for _, parameter := range []string{"", "value=secret", "../secret", "0bad", "line\nfeed"} {
		failure := httpapi.ResolveFailure(httpapi.FailureSet{Schema: errors.New("invalid"), Parameter: parameter})
		if failure.Parameter != "" {
			t.Fatalf("Parameter = %q for unsafe input %q, want empty", failure.Parameter, parameter)
		}
	}
}

func expectedStatus(class httpapi.FailureClass) int {
	switch class {
	case httpapi.FailureSchema:
		return http.StatusBadRequest
	case httpapi.FailureAuthentication:
		return http.StatusUnauthorized
	case httpapi.FailureAuthorization:
		return http.StatusForbidden
	case httpapi.FailureResource:
		return http.StatusNotFound
	case httpapi.FailureState:
		return http.StatusConflict
	case httpapi.FailureBudget:
		return http.StatusTooManyRequests
	case httpapi.FailureDependency:
		return http.StatusServiceUnavailable
	default:
		return 0
	}
}
