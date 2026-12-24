package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicefacts"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
)

type deviceFactsServiceStub struct {
	reports int
	err     error
}
type deviceFactsSessionStub struct{}
type unreadableDeviceFactsBody struct{ reads int }

func (body *unreadableDeviceFactsBody) Read([]byte) (int, error) {
	body.reads++
	return 0, errors.New("body must not be read before authorization")
}

func (*unreadableDeviceFactsBody) Close() error { return nil }

var _ io.ReadCloser = (*unreadableDeviceFactsBody)(nil)

func (deviceFactsSessionStub) AuthorizeSession(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
	return auth.Session{}, auth.ErrSessionUnavailable
}

func (stub *deviceFactsServiceStub) Report(context.Context, endpoint.SessionTokenDigest, []byte) (devicefacts.ReportResult, error) {
	stub.reports++
	return devicefacts.ReportResult{}, stub.err
}
func (stub *deviceFactsServiceStub) Current(context.Context, auth.Session, string) (devicefacts.Current, error) {
	return devicefacts.Current{}, nil
}

func TestDeviceFactsAgentRouteAuthorizesBeforeReadingBody(t *testing.T) {
	t.Parallel()
	router := chi.NewRouter()
	service := &deviceFactsServiceStub{}
	err := MountDeviceFactsRoutes(router, DeviceFactsRoutesConfig{
		Authority: waveTwoAuthorityStub(func(context.Context, endpoint.SessionTokenDigest) (string, error) {
			return "", ErrAgentSessionUnauthorized
		}),
		Sessions: deviceFactsSessionStub{}, Service: service, ExpectedOrigin: "https://example.test",
	})
	if err != nil {
		t.Fatal(err)
	}
	token := bytes.Repeat([]byte{1}, 32)
	body := &unreadableDeviceFactsBody{}
	request := httptest.NewRequest(http.MethodPost, "/agent/v1/device-facts", nil)
	request.Body = body
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(token))
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || service.reports != 0 || body.reads != 0 {
		t.Fatalf("status=%d reports=%d body reads=%d", response.Code, service.reports, body.reads)
	}
}

func TestDeviceFactsAgentRouteNamesFutureSkewRefusal(t *testing.T) {
	t.Parallel()
	router := chi.NewRouter()
	service := &deviceFactsServiceStub{err: devicefacts.ErrCollectedAtInFuture}
	err := MountDeviceFactsRoutes(router, DeviceFactsRoutesConfig{
		Authority: waveTwoAuthorityStub(func(context.Context, endpoint.SessionTokenDigest) (string, error) {
			return "018f3f66-2bd9-7b70-8000-000000000001", nil
		}),
		Sessions: deviceFactsSessionStub{}, Service: service, ExpectedOrigin: "https://example.test",
	})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/agent/v1/device-facts", bytes.NewReader([]byte(`{}`)))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)))
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	var body map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("body %q: %v", response.Body.String(), err)
	}
	if response.Code != http.StatusBadRequest || body["error"] != "collected-at-in-future" || service.reports != 1 {
		t.Fatalf("status=%d body=%s reports=%d", response.Code, response.Body.String(), service.reports)
	}
}
