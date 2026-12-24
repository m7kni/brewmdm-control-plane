package httpapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
)

type ownerCustomAttributeServiceStub struct {
	definitions customattribute.Definitions
	values      []customattribute.Value
	// create answers a publish; nil refuses it as unavailable.
	create   func(expected uint64, definitions []customattribute.Definition) (customattribute.Definitions, error)
	setValue func(customattribute.AdminValueChange) error
}

func (stub ownerCustomAttributeServiceStub) Create(_ context.Context, _ auth.Session, expected uint64, definitions []customattribute.Definition) (customattribute.Definitions, error) {
	if stub.create == nil {
		return customattribute.Definitions{}, customattribute.ErrUnavailable
	}
	return stub.create(expected, definitions)
}

func (stub ownerCustomAttributeServiceStub) List(context.Context, auth.Session) (customattribute.Definitions, []customattribute.Value, error) {
	return stub.definitions, stub.values, nil
}

func (ownerCustomAttributeServiceStub) ListDevice(context.Context, auth.Session, string) (customattribute.Definitions, []customattribute.Value, error) {
	return customattribute.Definitions{}, nil, customattribute.ErrUnavailable
}

func (stub ownerCustomAttributeServiceStub) SetAdminValue(_ context.Context, _ auth.Session, change customattribute.AdminValueChange) error {
	return stub.setValue(change)
}

func (ownerCustomAttributeServiceStub) ImportAdminValues(context.Context, auth.Session, string) error {
	return customattribute.ErrUnavailable
}

func TestOwnerCustomAttributeValueRequiresExplicitNullToClear(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, body, value string
		status            int
	}{
		{"set", `,"value":false`, "false", http.StatusNoContent},
		{"explicit clear", `,"value":null`, "null", http.StatusNoContent},
		{"omitted", "", "", http.StatusBadRequest},
		{"extra field", `,"value":null,"source":"agent"`, "", http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got string
			router := chi.NewRouter()
			if err := MountOwnerCustomAttributeRoutes(router, OwnerCustomAttributeRoutesConfig{
				Sessions: ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
					return auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}, nil
				}),
				Service: ownerCustomAttributeServiceStub{setValue: func(change customattribute.AdminValueChange) error {
					got = string(change.Value)
					return nil
				}},
				ExpectedOrigin: ownerEnrollmentTestOrigin,
			}); err != nil {
				t.Fatal(err)
			}
			body := `{"subjectKind":"enrolment","deviceId":"11111111-1111-4111-8111-111111111111","definitionId":"33333333-3333-4333-8333-333333333333"` + tc.body + `}`
			request := httptest.NewRequest(http.MethodPut, "/api/v1/custom-attributes/values", strings.NewReader(body))
			addOwnerWaveTwoCredentials(request)
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Origin", ownerEnrollmentTestOrigin)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != tc.status || got != tc.value || (tc.status == http.StatusNoContent && response.Body.Len() != 0) {
				t.Fatalf("status=%d value=%q body=%q, want %d value=%q (an accepted write has no body)", response.Code, got, response.Body.String(), tc.status, tc.value)
			}
		})
	}
}

func TestOwnerCustomAttributeListEncodesEmptyCollectionsAsArrays(t *testing.T) {
	t.Parallel()

	session := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}
	router := chi.NewRouter()
	err := MountOwnerCustomAttributeRoutes(router, OwnerCustomAttributeRoutesConfig{
		Sessions: ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
			return session, nil
		}),
		Service:        ownerCustomAttributeServiceStub{},
		ExpectedOrigin: ownerEnrollmentTestOrigin,
	})
	if err != nil {
		t.Fatal(err)
	}

	request := httptest.NewRequest(http.MethodGet, "/api/v1/custom-attributes", nil)
	addOwnerWaveTwoCredentials(request)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("response=%d body=%s", response.Code, response.Body.String())
	}
	want := `{"definitions":{"revision":0,"issuedAt":"0001-01-01T00:00:00Z","definitions":[]},"values":[]}` + "\n"
	if response.Body.String() != want {
		t.Fatalf("body=%s want=%s", response.Body.String(), want)
	}
}

func publishCustomAttributes(t *testing.T, stub ownerCustomAttributeServiceStub, body string) *httptest.ResponseRecorder {
	t.Helper()
	session := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}
	router := chi.NewRouter()
	if err := MountOwnerCustomAttributeRoutes(router, OwnerCustomAttributeRoutesConfig{
		Sessions: ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
			return session, nil
		}),
		Service:        stub,
		ExpectedOrigin: ownerEnrollmentTestOrigin,
	}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/custom-attributes", strings.NewReader(body))
	addOwnerWaveTwoCredentials(request)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", ownerEnrollmentTestOrigin)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	return response
}

const customAttributeDefinitionJSON = `{"definitionId":"33333333-3333-4333-8333-333333333333","name":"Rack","valueType":"string"}`

func TestOwnerCustomAttributePublishPassesTheExpectedRevisionToTheService(t *testing.T) {
	t.Parallel()
	var gotRevision uint64
	var gotCount int
	stub := ownerCustomAttributeServiceStub{create: func(expected uint64, definitions []customattribute.Definition) (customattribute.Definitions, error) {
		gotRevision, gotCount = expected, len(definitions)
		return customattribute.Definitions{Revision: expected + 1, Definitions: definitions}, nil
	}}
	response := publishCustomAttributes(t, stub, `{"expectedRevision":7,"definitions":[`+customAttributeDefinitionJSON+`]}`)
	if response.Code != http.StatusCreated {
		t.Fatalf("response=%d body=%s", response.Code, response.Body.String())
	}
	if gotRevision != 7 || gotCount != 1 {
		t.Fatalf("service saw revision %d with %d definitions, want 7 with 1", gotRevision, gotCount)
	}
	if !strings.Contains(response.Body.String(), `"revision":8`) {
		t.Fatalf("body=%s does not report the new revision", response.Body.String())
	}
}

func TestOwnerCustomAttributePublishAcceptsAdminSetDefinition(t *testing.T) {
	t.Parallel()
	stub := ownerCustomAttributeServiceStub{create: func(expected uint64, definitions []customattribute.Definition) (customattribute.Definitions, error) {
		return customattribute.Definitions{Revision: expected + 1, Definitions: definitions}, nil
	}}
	response := publishCustomAttributes(t, stub, `{"expectedRevision":0,"definitions":[{"definitionId":"33333333-3333-4333-8333-333333333333","name":"Rollout ring","valueType":"string","adminSet":true}]}`)
	if response.Code != http.StatusCreated || !strings.Contains(response.Body.String(), `"adminSet":true`) {
		t.Fatalf("admin-set definition publication: status=%d body=%s, want 201 with adminSet=true", response.Code, response.Body.String())
	}
}

func TestOwnerCustomAttributePublishRefusesAStaleRevisionWithAConflict(t *testing.T) {
	t.Parallel()
	stub := ownerCustomAttributeServiceStub{create: func(uint64, []customattribute.Definition) (customattribute.Definitions, error) {
		return customattribute.Definitions{}, customattribute.ErrRevisionConflict
	}}
	response := publishCustomAttributes(t, stub, `{"expectedRevision":1,"definitions":[]}`)
	if response.Code != http.StatusConflict {
		t.Fatalf("response=%d body=%s, want 409", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), "revision conflict") || strings.Contains(response.Body.String(), "custom attribute") {
		t.Fatalf("conflict leaked a private cause: %s", response.Body.String())
	}
}

func TestOwnerCustomAttributePublishRequiresAWellFormedExpectedRevision(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{
		"missing":     `{"definitions":[]}`,
		"null":        `{"expectedRevision":null,"definitions":[]}`,
		"negative":    `{"expectedRevision":-1,"definitions":[]}`,
		"fractional":  `{"expectedRevision":1.5,"definitions":[]}`,
		"string":      `{"expectedRevision":"1","definitions":[]}`,
		"overflow":    `{"expectedRevision":18446744073709551616,"definitions":[]}`,
		"extra field": `{"expectedRevision":1,"definitions":[],"force":true}`,
		"no set":      `{"expectedRevision":1}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			called := false
			stub := ownerCustomAttributeServiceStub{create: func(uint64, []customattribute.Definition) (customattribute.Definitions, error) {
				called = true
				return customattribute.Definitions{}, nil
			}}
			response := publishCustomAttributes(t, stub, body)
			if response.Code != http.StatusBadRequest {
				t.Fatalf("response=%d body=%s, want 400", response.Code, response.Body.String())
			}
			if called {
				t.Fatal("an invalid publish reached the service")
			}
		})
	}
}

func TestOwnerCustomAttributePublishKeepsOtherFailureClasses(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		err  error
		want int
	}{
		"invalid":     {customattribute.ErrInvalidInput, http.StatusBadRequest},
		"forbidden":   {customattribute.ErrForbidden, http.StatusUnauthorized},
		"unavailable": {errors.New("database down"), http.StatusServiceUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			stub := ownerCustomAttributeServiceStub{create: func(uint64, []customattribute.Definition) (customattribute.Definitions, error) {
				return customattribute.Definitions{}, test.err
			}}
			response := publishCustomAttributes(t, stub, `{"expectedRevision":0,"definitions":[]}`)
			if response.Code != test.want {
				t.Fatalf("response=%d body=%s, want %d", response.Code, response.Body.String(), test.want)
			}
		})
	}
}
