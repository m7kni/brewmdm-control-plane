package declarative

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

func TestParseDeclarationEndpointPreservesIdentifierSlash(t *testing.T) {
	t.Parallel()
	type testCase struct {
		endpoint       string
		wantType       string
		wantIdentifier string
		wantErr        bool
	}
	for _, test := range []testCase{
		{endpoint: "declaration/configuration/com.example/a", wantType: "configuration", wantIdentifier: "com.example/a"},
		{endpoint: "declaration/asset/com.example.asset", wantType: "asset", wantIdentifier: "com.example.asset"},
		{endpoint: "declaration/unknown/com.example", wantErr: true},
		{endpoint: "declaration/configuration", wantErr: true},
		{endpoint: "not-declaration/configuration/com.example", wantErr: true},
	} {
		t.Run(test.endpoint, func(t *testing.T) {
			gotType, gotIdentifier, err := parseDeclarationEndpoint(test.endpoint)
			if (err != nil) != test.wantErr {
				t.Fatalf("parseDeclarationEndpoint(%q) error = %v, want error %t", test.endpoint, err, test.wantErr)
			}
			if err == nil && (gotType != test.wantType || gotIdentifier != test.wantIdentifier) {
				t.Fatalf("parseDeclarationEndpoint(%q) = (%q, %q), want (%q, %q)", test.endpoint, gotType, gotIdentifier, test.wantType, test.wantIdentifier)
			}
		})
	}
}

func TestErrDeclarationNotFoundIsDistinct(t *testing.T) {
	t.Parallel()
	if !errors.Is(ErrDeclarationNotFound, ErrDeclarationNotFound) {
		t.Fatal("ErrDeclarationNotFound must remain a sentinel error")
	}
}

func TestCanonicalStatusReportRequiresBothRequiredShapes(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name    string
		data    string
		wantErr bool
	}{
		{name: "canonical", data: `{"StatusItems":{},"Errors":[]}`},
		{name: "error without optional reasons", data: `{"StatusItems":{},"Errors":[{"StatusItem":"declaration"}]}`},
		{name: "reason without optional description or details", data: `{"StatusItems":{},"Errors":[{"StatusItem":"declaration","Reasons":[{"Code":"invalid"}]}]}`},
		{name: "full pinned report", data: `{"StatusItems":{},"Errors":[{"StatusItem":"declaration","Reasons":[{"Code":"invalid","Description":"detail","Details":{"key":"value"}}]}],"FullReport":true}`},
		{name: "missing status items", data: `{"Errors":[]}`, wantErr: true},
		{name: "status items array", data: `{"StatusItems":[],"Errors":[]}`, wantErr: true},
		{name: "missing errors", data: `{"StatusItems":{}}`, wantErr: true},
		{name: "errors object", data: `{"StatusItems":{},"Errors":{}}`, wantErr: true},
		{name: "full report string", data: `{"StatusItems":{},"Errors":[],"FullReport":"true"}`, wantErr: true},
		{name: "error is not dictionary", data: `{"StatusItems":{},"Errors":["error"]}`, wantErr: true},
		{name: "error missing status item", data: `{"StatusItems":{},"Errors":[{}]}`, wantErr: true},
		{name: "error status item is not string", data: `{"StatusItems":{},"Errors":[{"StatusItem":1}]}`, wantErr: true},
		{name: "reasons is not array", data: `{"StatusItems":{},"Errors":[{"StatusItem":"declaration","Reasons":{}}]}`, wantErr: true},
		{name: "reason is not dictionary", data: `{"StatusItems":{},"Errors":[{"StatusItem":"declaration","Reasons":["reason"]}]}`, wantErr: true},
		{name: "reason missing code", data: `{"StatusItems":{},"Errors":[{"StatusItem":"declaration","Reasons":[{}]}]}`, wantErr: true},
		{name: "reason code is not string", data: `{"StatusItems":{},"Errors":[{"StatusItem":"declaration","Reasons":[{"Code":1}]}]}`, wantErr: true},
		{name: "reason description is not string", data: `{"StatusItems":{},"Errors":[{"StatusItem":"declaration","Reasons":[{"Code":"invalid","Description":1}]}]}`, wantErr: true},
		{name: "reason details is not dictionary", data: `{"StatusItems":{},"Errors":[{"StatusItem":"declaration","Reasons":[{"Code":"invalid","Details":[]}]}]}`, wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := canonicalStatusReport([]byte(test.data))
			if (err != nil) != test.wantErr {
				t.Fatalf("canonicalStatusReport(%s) error = %v, want error %t", test.data, err, test.wantErr)
			}
			if err == nil && test.name == "canonical" && string(got) != `{"Errors":[],"StatusItems":{}}` {
				t.Fatalf("canonicalStatusReport(%s) = %s", test.data, got)
			}
		})
	}
}

func TestDeclarationTypeMatchesClass(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name             string
		declarationClass string
		declarationType  string
		want             bool
	}{
		{name: "nested configuration suffix", declarationClass: "configuration", declarationType: "com.apple.configuration.scep", want: true},
		{name: "activation", declarationClass: "activation", declarationType: "com.apple.activation.simple", want: true},
		{name: "cross class", declarationClass: "activation", declarationType: "com.apple.configuration.scep"},
		{name: "missing suffix", declarationClass: "asset", declarationType: "com.apple.asset."},
		{name: "unrecognised class", declarationClass: "unknown", declarationType: "com.apple.unknown.test"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := declarationTypeMatchesClass(test.declarationClass, test.declarationType); got != test.want {
				t.Fatalf("declarationTypeMatchesClass(%q, %q) = %t, want %t", test.declarationClass, test.declarationType, got, test.want)
			}
		})
	}
}

func TestServeEndpointShapesAndMissingDeclaration(t *testing.T) {
	t.Parallel()
	enrolmentID := uuid.New()
	store := &memoryDeclarativeStore{
		stored:             storedManifest{declarationsToken: "declarations-token", manifest: []byte(`{"Declarations":{"Activations":[],"Configurations":[],"Assets":[],"Management":[]},"DeclarationsToken":"declarations-token"}`)},
		declarationPayload: []byte(`{"Enabled":true}`), declarationClass: "configuration", declarationType: "com.example.type", identifier: "com.example/a", serverToken: "server-token",
	}
	engine := newService(store)
	engine.now = func() time.Time { return time.Date(2026, 9, 14, 10, 11, 12, 0, time.UTC) }

	tokens, err := engine.Serve(context.Background(), Request{EnrolmentID: enrolmentID, Channel: testEnrolmentChannel, Endpoint: endpointTokens})
	if err != nil || tokens.ContentType != declarativeJSONContentType {
		t.Fatalf("tokens response = %#v, %v", tokens, err)
	}
	var tokenResponse struct {
		SyncTokens struct {
			DeclarationsToken string
			Timestamp         string
		}
	}
	if err := json.Unmarshal(tokens.Body, &tokenResponse); err != nil || tokenResponse.SyncTokens.DeclarationsToken != "declarations-token" || tokenResponse.SyncTokens.Timestamp != "2026-09-14T10:11:12Z" {
		t.Fatalf("tokens body = %s, error = %v", tokens.Body, err)
	}

	items, err := engine.Serve(context.Background(), Request{EnrolmentID: enrolmentID, Channel: testEnrolmentChannel, Endpoint: endpointDeclarationItems})
	if err != nil || string(items.Body) != string(store.stored.manifest) || items.ContentType != declarativeJSONContentType {
		t.Fatalf("declaration-items response = %#v, %v", items, err)
	}

	status, err := engine.Serve(context.Background(), Request{EnrolmentID: enrolmentID, Channel: testEnrolmentChannel, Endpoint: endpointStatus, Data: []byte(`{"StatusItems":{},"Errors":[]}`)})
	if err != nil || status.ContentType != "" || len(status.Body) != 0 || string(store.report) != `{"Errors":[],"StatusItems":{}}` {
		t.Fatalf("status response = %#v, report = %q, error = %v", status, store.report, err)
	}

	declaration, err := engine.Serve(context.Background(), Request{EnrolmentID: enrolmentID, Channel: testEnrolmentChannel, Endpoint: "declaration/configuration/com.example/a"})
	var envelope struct {
		Type, Identifier, ServerToken string
		Payload                       json.RawMessage
	}
	if err != nil || json.Unmarshal(declaration.Body, &envelope) != nil || envelope.Type != "com.example.type" || envelope.Identifier != "com.example/a" || envelope.ServerToken != "server-token" || string(envelope.Payload) != string(store.declarationPayload) || declaration.ContentType != declarativeJSONContentType || store.lookupIdentifier != "com.example/a" {
		t.Fatalf("declaration response = %#v, identifier = %q, error = %v", declaration, store.identifier, err)
	}

	store.payloadErr = ErrDeclarationNotFound
	_, err = engine.Serve(context.Background(), Request{EnrolmentID: enrolmentID, Channel: testEnrolmentChannel, Endpoint: "declaration/configuration/missing"})
	if !errors.Is(err, ErrDeclarationNotFound) {
		t.Fatalf("missing declaration error = %v, want ErrDeclarationNotFound", err)
	}
	store.payloadErr = nil
	_, err = engine.Serve(context.Background(), Request{EnrolmentID: enrolmentID, Channel: testEnrolmentChannel, Endpoint: "declaration/asset/com.example/a"})
	if !errors.Is(err, ErrDeclarationNotFound) {
		t.Fatalf("cross-class declaration error = %v, want ErrDeclarationNotFound", err)
	}
}

type memoryDeclarativeStore struct {
	stored             storedManifest
	declarationPayload []byte
	declarationClass   string
	declarationType    string
	identifier         string
	serverToken        string
	payloadErr         error
	report             []byte
	lookupIdentifier   string
}

func (store *memoryDeclarativeStore) manifest(context.Context, uuid.UUID, bool) (storedManifest, error) {
	return store.stored, nil
}

func (store *memoryDeclarativeStore) payload(_ context.Context, _ Request, class, identifier string) (Response, error) {
	store.lookupIdentifier = identifier
	if store.payloadErr != nil {
		return Response{}, store.payloadErr
	}
	return encodeDeclarationResponse(storedPayload{declarationClass: store.declarationClass, declarationType: store.declarationType, identifier: store.identifier, serverToken: store.serverToken, payload: store.declarationPayload}, class)
}

func (store *memoryDeclarativeStore) status(_ context.Context, input statusIngestion) error {
	store.report = append([]byte(nil), input.canonical...)
	return nil
}

func (*memoryDeclarativeStore) enabled(context.Context, uuid.UUID, mdmboundary.EnrolmentChannel) error {
	return nil
}

var testEnrolmentChannel = mdmboundary.EnrolmentChannel{NormalisedID: "device-test", DeviceChannelID: "device-test", Type: "device"}
