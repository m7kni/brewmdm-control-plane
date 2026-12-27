package httpapi

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/catalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/commandanalytics"
	"github.com/m7kni/brewmdm-control-plane/internal/dependencyedge"
	"github.com/m7kni/brewmdm-control-plane/internal/device"
	"github.com/m7kni/brewmdm-control-plane/internal/devicefactsrecord"
	"github.com/m7kni/brewmdm-control-plane/internal/diagnostics"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointlogstream"
	"github.com/m7kni/brewmdm-control-plane/internal/managedscript"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mirrorassignment"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/policyterm"
	"github.com/m7kni/brewmdm-control-plane/internal/scriptwork"
	operationtransport "github.com/m7kni/brewmdm-control-plane/internal/transport"
	"github.com/m7kni/brewmdm-control-plane/internal/upgradesafety"
	"github.com/m7kni/brewmdm-control-plane/internal/versionlock"
	"github.com/m7kni/brewmdm-protocol/go/appobservation"
	"github.com/m7kni/brewmdm-protocol/go/brewcommandtelemetry"
	"github.com/m7kni/brewmdm-protocol/go/enrollmentcommitment"
	"github.com/m7kni/brewmdm-protocol/go/licenceevidence"
	"github.com/m7kni/brewmdm-protocol/go/policyapplicationacknowledgement"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
	"github.com/m7kni/brewmdm-protocol/go/runtimesurfacestatus"
)

// agentRequest is one entry of testdata/agent-requests.v1.json, a copy of the
// list the macOS agent repository keeps and tests its own transport against.
type agentRequest struct {
	Name             string   `json:"name"`
	Agents           []string `json:"agents"`
	Method           string   `json:"method"`
	Path             string   `json:"path"`
	Query            string   `json:"query"`
	Auth             string   `json:"auth"`
	Host             string   `json:"host"`
	IdempotencyKey   bool     `json:"idempotencyKey"`
	ContentType      string   `json:"contentType"`
	ContentEncoding  string   `json:"contentEncoding"`
	DefinitionReader string   `json:"definitionReader"`
	Body             string   `json:"body"`
	BodyNote         string   `json:"bodyNote"`
	LastRelease      string   `json:"lastRelease"`
	Success          []int    `json:"success"`
}

func (entry agentRequest) route() string { return entry.Method + " " + entry.Path }

func readAgentRequests(t *testing.T) []agentRequest {
	t.Helper()
	raw, err := os.ReadFile("testdata/agent-requests.v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var list struct {
		About    []string       `json:"about"`
		Requests []agentRequest `json:"requests"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&list); err != nil {
		t.Fatal(err)
	}
	if len(list.Requests) == 0 {
		t.Fatal("the list names no request")
	}
	return list.Requests
}

// build makes the request as the agent sends it.
func (entry agentRequest) build(t *testing.T) *http.Request {
	t.Helper()
	host := strings.TrimPrefix(deviceGateTestOrigin, "https://")
	if entry.Host == "console" {
		host = "console.example.test"
	}
	target := "https://" + host + routeParameter.ReplaceAllString(entry.Path, "11111111-1111-4111-8111-111111111111")
	if entry.Query != "" {
		target += "?" + entry.Query
	}
	body := []byte(entry.Body)
	switch entry.ContentEncoding {
	case "":
	case "gzip":
		var compressed bytes.Buffer
		writer := gzip.NewWriter(&compressed)
		if _, err := writer.Write(body); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		body = compressed.Bytes()
	default:
		t.Fatalf("unknown content encoding %q", entry.ContentEncoding)
	}
	request := httptest.NewRequest(entry.Method, target, bytes.NewReader(body))
	if len(body) == 0 {
		// A server hands a request without a body on this way.
		request.Body = http.NoBody
	}
	secret := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	switch entry.Auth {
	case "none":
	case "claim":
		request.Header.Set("BrewMDM-Claim-Id", agentClaimID)
		request.Header.Set("Authorization", "BrewMDM-Claim "+secret)
	case "session":
		request.Header.Set("Authorization", "Bearer "+secret)
	default:
		t.Fatalf("unknown credential %q", entry.Auth)
	}
	for name, value := range map[string]string{"Content-Type": entry.ContentType, "Content-Encoding": entry.ContentEncoding, "BrewMDM-Definition-Reader": entry.DefinitionReader} {
		if value != "" {
			request.Header.Set(name, value)
		}
	}
	if entry.IdempotencyKey {
		request.Header.Set("Idempotency-Key", "11111111-1111-4111-8111-111111111111")
	}
	return request
}

// agentRequestSession admits every device session.
type agentRequestSession struct{}

func (agentRequestSession) Authorize(context.Context, endpoint.SessionTokenDigest) (string, error) {
	return agentDeviceID, nil
}

func (agentRequestSession) Resolve(context.Context, endpoint.SessionTokenDigest) (command.DeviceBinding, error) {
	return command.DeviceBinding{EndpointID: agentDeviceID, KeyID: agentKeyID, SessionID: agentClaimID}, nil
}

// agentRequestOffers has no operation to offer.
type agentRequestOffers struct{ operationtransport.Service }

func (agentRequestOffers) NextOffer(context.Context, command.DeviceBinding) (protocol.OperationOfferV1, error) {
	return protocol.OperationOfferV1{}, command.ErrNotFound
}

func (agentRequestOffers) AcceptFailure(_ context.Context, _ command.DeviceBinding, request protocol.OperationFailureRequestV1) (protocol.OperationFailureReceiptV1, error) {
	return protocol.OperationFailureReceiptV1{
		OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationFailureReceiptV1SchemaID, ProtocolVersion: 1},
		OperationID:     request.OperationID, DeliveryAttemptID: request.DeliveryAttemptID, OfferDigest: request.OfferDigest, JournalDigest: request.JournalDigest,
		Stage: request.Stage, FailureReason: request.FailureReason, TargetState: "failed", AcceptedAt: request.FailedAt,
	}, nil
}

type agentRequestWaiter struct{}

func (agentRequestWaiter) Wait(ctx context.Context, _ time.Duration) error { return ctx.Err() }

// agentRequestEnrolment answers a Mac that has no reader to select.
type agentRequestEnrolment struct{ AgentClaimChallenges }

func (agentRequestEnrolment) ReaderSelection(context.Context, string, endpoint.ClaimSecretDigest) (*enrollmentcommitment.ReaderSelection, error) {
	return nil, nil
}

type agentRequestAnalytics struct{}

func (agentRequestAnalytics) Record(context.Context, string, brewcommandtelemetry.TelemetryV1) error {
	return nil
}
func (agentRequestAnalytics) RecordUserOrigin(context.Context, string, brewcommandtelemetry.TelemetryV1) error {
	return nil
}
func (agentRequestAnalytics) RecordUserOriginStatus(context.Context, string, commandanalytics.UserOriginStatus) error {
	return nil
}

type agentRequestMirror struct{}

func (agentRequestMirror) Resolve(context.Context, []byte) ([]byte, error) {
	return nil, mirrorassignment.ErrNoCurrentAssignment
}
func (agentRequestMirror) ReportReceipt(context.Context, []byte, []byte) error   { return nil }
func (agentRequestMirror) ReportEffective(context.Context, []byte, []byte) error { return nil }

type agentRequestApps struct{}

func (agentRequestApps) ListAppReportingScopes(context.Context, endpoint.SessionTokenDigest, uuid.UUID) (pkgcatalogue.ReportingScopePage, error) {
	return pkgcatalogue.ReportingScopePage{}, nil
}
func (agentRequestApps) AcceptAppReport(context.Context, endpoint.SessionTokenDigest, string, []byte) error {
	return nil
}
func (agentRequestApps) ListDefinitionFileScopes(context.Context, endpoint.SessionTokenDigest, uuid.UUID, bool) (pkgcatalogue.DefinitionFileScopePage, error) {
	return pkgcatalogue.DefinitionFileScopePage{}, nil
}
func (agentRequestApps) AcceptDefinitionFileReport(context.Context, endpoint.SessionTokenDigest, pkgcatalogue.DefinitionFileReport) error {
	return nil
}

type agentRequestScripts struct{}

func (agentRequestScripts) PolicyRoot(context.Context) ([]byte, error) { return []byte(`{}`), nil }
func (agentRequestScripts) Work(context.Context, endpoint.SessionTokenDigest, *uint64) (*scriptwork.Document, error) {
	return nil, nil
}
func (agentRequestScripts) Record(context.Context, endpoint.SessionTokenDigest, []byte) (scriptwork.Receipt, error) {
	return scriptwork.Receipt{}, nil
}
func (agentRequestScripts) SetStatus(context.Context, endpoint.SessionTokenDigest, []byte) error {
	return nil
}

// agentRequestReceipts answers the reports whose documentation names no body.
type agentRequestReceipts struct{}

func (agentRequestReceipts) AcceptTapTrustReport(context.Context, endpoint.SessionTokenDigest, []byte) (policy.TapTrustReportReceipt, error) {
	return policy.TapTrustReportReceipt{Status: "committed", ReceivedAt: agentTime}, nil
}
func (agentRequestReceipts) AcceptApplicationReceipt(context.Context, endpoint.SessionTokenDigest, []byte) (versionlock.ReceiptResult, error) {
	return versionlock.ReceiptResult{Status: "committed", ReceivedAt: agentTime}, nil
}
func (agentRequestReceipts) Report(context.Context, string, []byte) (policyterm.EvidenceReceipt, error) {
	return policyterm.EvidenceReceipt{}, nil
}
func (agentRequestReceipts) Issue(_ context.Context, request device.AuthenticationChallengeRequest) (device.AuthenticationChallenge, error) {
	candidate, err := device.DecodeAuthenticationCandidate(request.UnsignedBody)
	return device.AuthenticationChallenge{InstanceID: agentInstanceID, DeviceID: candidate.DeviceID, KeyID: candidate.KeyID, ChallengeID: agentChallengeID,
		Challenge: agentChallenge, BodyDigest: make([]byte, 32), IssuedAt: agentTime, ExpiresAt: agentTime.Add(5 * time.Minute)}, err
}
func (agentRequestReceipts) Complete(_ context.Context, request device.AuthenticationSessionRequest, _ endpoint.ProofVerifier) (device.AuthenticationSessionResult, error) {
	return device.AuthenticationSessionResult{CredentialState: endpoint.CredentialIssued, SessionToken: agentSecret, Receipt: device.AuthenticationSessionReceipt{
		InstanceID: agentInstanceID, DeviceID: request.DeviceID, KeyID: request.KeyID, ChallengeID: request.ChallengeID, SessionID: agentClaimID,
		IssuedAt: agentTime, IdleExpiresAt: agentTime.Add(5 * time.Minute), AbsoluteExpiresAt: agentTime.Add(15 * time.Minute)}}, nil
}

// agentRequestServer is the production router behind the device host gate, on
// one origin for devices and agents. Its session check admits everyone. The
// services below answer; any other panics when a request reaches it.
func agentRequestServer(t *testing.T) http.Handler {
	t.Helper()
	config := oidcOnlyManifestConfig(t)
	admitAgentSessions(reflect.ValueOf(&config).Elem())
	config.AgentOperations = &operationtransport.Config{Resolver: agentRequestSession{}, Service: agentRequestOffers{Service: config.AgentOperations.Service}, TrustDevice: func(context.Context, string) {}, Waiter: agentRequestWaiter{}}

	receipts := agentRequestReceipts{}
	config.Agent.Preapproval = agentPreapprovalStub{}
	config.Agent.Challenges = agentRequestEnrolment{AgentClaimChallenges: config.Agent.Challenges}
	config.Agent.AuthenticationChallenges, config.Agent.AuthenticationSessions = receipts, receipts
	config.AgentTapTrustReports.Service, config.AgentVersionLockReceipts.Service, config.PolicyTerms.Evidence = receipts, receipts, receipts
	config.DeviceFacts.Service = &deviceFactsServiceStub{}
	config.AgentBrewConfiguration.Reporter = &agentBrewConfigurationReporterFake{}
	config.AgentCustomAttributes.Resolver, config.AgentCustomAttributes.Reporter = customAttributeResolverFake{}, &customAttributeReporterFake{}
	config.CommandAnalytics.Reporter, config.CommandAnalytics.UserOriginReporter = agentRequestAnalytics{}, agentRequestAnalytics{}
	config.AgentMirrorAssignment.Service = agentRequestMirror{}
	config.AgentAppReporting.Service = agentRequestApps{}
	config.AgentScriptWork.Root, config.AgentScriptWork.Service = agentRequestScripts{}, agentRequestScripts{}
	config.AgentManagedScripts.Service = &stubAgentManagedScriptService{result: managedscript.Result{Status: "committed", RunID: agentClaimID, ReceivedAt: agentTime}}
	config.AgentManagedScripts.Readiness = scriptReadinessProbe(func(endpoint.SessionTokenDigest, managedscript.ReadinessInput) (managedscript.ReadinessResult, error) {
		return managedscript.ReadinessResult{State: "unknown"}, nil
	})
	config.AgentManagedScripts.AgentOrigin, config.CompanionNotices.AgentOrigin = deviceGateTestOrigin, deviceGateTestOrigin
	config.AgentCommands.Resolver, config.AgentCommands.Reporter = &commandOfferResolverFake{}, &commandReporterFake{}
	config.EndpointSecrets.Agent = endpointSecretAgentStub{}
	config.AgentEndpointUpdate.Stager, config.AgentEndpointUpdate.Reporter = &endpointUpdateResolver{}, &endpointUpdateResolver{}
	config.AgentDiagnostics.Resolver = &diagnosticsResolverStub{configuration: diagnostics.Configuration{
		Levels: diagnostics.Levels{Daemon: "info", Containment: "info", RootHelper: "info"}, IssuedAt: agentTime, ExpiresAt: agentTime.Add(time.Hour)}}
	config.AgentCatalogue.Service = &agentCatalogueServiceFake{requestResult: catalogue.Request{ID: agentClaimID, Kind: "formula", Identity: "homebrew/core/ripgrep", Justification: "Example",
		Creator: catalogue.Creator{Kind: "device-self-service", DeviceID: new(agentDeviceID), LocalUID: new(uint64(501)), AuditSessionID: new(int64(7))},
		State:   catalogue.RequestPending, CreatedAt: agentTime, StateChangedAt: agentTime}}
	config.AgentManagedItems.Service = &agentManagedItemsFake{created: true}
	config.CompanionNotices.Agent.Service = &agentNoticeFake{}
	// The placeholder limits are too small for a real message.
	config.AgentCommands.IngressBytes, config.AgentCatalogue.IngressBytes, config.AgentManagedItems.IngressBytes = 4096, 4096, 4096

	gated, err := ComposeDeviceHostGate(composeFullManifestRouter(t, config), deviceGateTestOrigin, deviceGateTestOrigin)
	if err != nil {
		t.Fatal(err)
	}
	return gated
}

// admitAgentSessions puts agentRequestSession wherever a route family checks a device.
func admitAgentSessions(value reflect.Value) {
	switch value.Kind() {
	case reflect.Interface:
		if value.CanSet() && value.Type() == reflect.TypeFor[AgentSessionAuthorizer]() {
			value.Set(reflect.ValueOf(agentRequestSession{}))
		}
	case reflect.Pointer:
		if !value.IsNil() && value.Type().Elem().PkgPath() == reflect.TypeFor[RouterConfig]().PkgPath() {
			admitAgentSessions(value.Elem())
		}
	case reflect.Struct:
		for index := range value.NumField() {
			if value.Type().Field(index).IsExported() {
				admitAgentSessions(value.Field(index))
			}
		}
	}
}

// documentedSuccess reads each route's 1xx and 2xx answers from the OpenAPI
// document. The value says whether the answer has a body.
func documentedSuccess(t *testing.T, server http.Handler) map[string]map[int]bool {
	t.Helper()
	response := httptest.NewRecorder()
	server.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://console.example.test/api/v1/openapi.json", nil))
	var document struct {
		Paths map[string]map[string]struct {
			Responses map[string]struct {
				Content map[string]any `json:"content"`
			} `json:"responses"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
		t.Fatalf("OpenAPI document: HTTP %d, %v", response.Code, err)
	}
	documented := map[string]map[int]bool{}
	for path, operations := range document.Paths {
		for method, operation := range operations {
			statuses := map[int]bool{}
			for text, answer := range operation.Responses {
				if status, err := strconv.Atoi(text); err == nil && status < 300 {
					statuses[status] = len(answer.Content) > 0
				}
			}
			documented[strings.ToUpper(method)+" "+path] = statuses
		}
	}
	return documented
}

// TestServerAcceptsEveryAgentRequest sends each request that an agent is known
// to send, as the agent sends it, to the production router. It fails when the
// route does not exist, when the server refuses the shape, and when it answers
// with a status that the agent does not take as success. A refusal is quiet in
// use: the agent only tries again.
//
// A request that gets as far as a service with no answer here has the right
// shape. Its status is then the documented one, which must have a body: give a
// service an answer above when its success has none.
func TestServerAcceptsEveryAgentRequest(t *testing.T) {
	t.Parallel()
	server := agentRequestServer(t)
	documented := documentedSuccess(t, server)
	names, expected := map[string]bool{}, map[string]map[int]bool{}
	for _, entry := range readAgentRequests(t) {
		if entry.Name == "" || names[entry.Name] || len(entry.Agents) == 0 || len(entry.Success) == 0 {
			t.Errorf("entry %q needs a name of its own, an agent and a success status", entry.Name)
		}
		names[entry.Name] = true
		if expected[entry.route()] == nil {
			expected[entry.route()] = map[int]bool{}
		}
		for _, status := range entry.Success {
			expected[entry.route()][status] = true
		}
		t.Run(entry.Name, func(t *testing.T) {
			status, reached := entry.send(t, server)
			if reached == "" {
				if !slices.Contains(entry.Success, status) {
					t.Fatalf("%s answered %d, and the agent takes %v as success", entry.route(), status, entry.Success)
				}
				return
			}
			for _, status := range entry.Success {
				if !documented[entry.route()][status] {
					t.Errorf("%s stopped at %s, and no body is documented for %d, so this test cannot tell what it answers", entry.route(), reached, status)
				}
			}
		})
	}
	for route, statuses := range expected {
		if documented[route] == nil {
			continue // Its request was answered above.
		}
		want := slices.Sorted(maps.Keys(documented[route]))
		if got := slices.Sorted(maps.Keys(statuses)); !slices.Equal(got, want) {
			t.Errorf("%s: the agent takes %v as success, and the server documents %v", route, got, want)
		}
	}
}

// agentLogStream is the enrolled device, and the store, of the log stream.
type agentLogStream struct{ endpointlogstream.Repository }

func (agentLogStream) Resolve(context.Context, []byte) (endpointlogstream.Custody, error) {
	key, err := base64.RawURLEncoding.DecodeString(agentPublicKey)
	return endpointlogstream.Custody{InstanceID: agentInstanceID, DeviceID: agentDeviceID, PublicKey: key}, err
}

func (agentLogStream) Commit(_ context.Context, _ endpointlogstream.Custody, _ endpointlogstream.Batch, receipt endpointlogstream.Receipt) (endpointlogstream.Receipt, bool, error) {
	return receipt, false, nil
}

// agentPublicKey belongs to the key that signs in the agent's tests: the P-256
// key whose secret is one.
const agentPublicKey = "BGsX0fLhLEJH-Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"

func readAs[T any](decode func([]byte) (T, error)) func([]byte) error {
	return func(body []byte) error {
		_, err := decode(body)
		return err
	}
}

// TestServerReadsEveryAgentReport gives each report that the router passes on
// unread to the strict decoder that its service uses. The router test above
// cannot see these refusals, because its services take any body.
func TestServerReadsEveryAgentReport(t *testing.T) {
	t.Parallel()
	decoders := map[string]func([]byte) error{
		"homebrew-inventory":         readAs(protocol.DecodeHomebrewInventorySnapshotV2),
		"device-facts":               readAs(devicefactsrecord.Decode),
		"dependency-edges":           readAs(dependencyedge.Decode),
		"custom-attribute-values":    readAs(protocol.DecodeCustomAttributeValuesV1),
		"runtime-surface-status":     readAs(runtimesurfacestatus.DecodeStatusV1),
		"tap-trust-report":           readAs(protocol.DecodeTapTrustApplicationReportV2),
		"pending-app-receipt":        readAs(appobservation.DecodePendingAppReceiptV1),
		"patcher-progress-receipt":   readAs(appobservation.DecodePatcherProgressReceiptV2),
		"patcher-progress-v1":        readAs(appobservation.DecodePatcherProgressReceiptV1),
		"policy-acknowledgement":     readAs(policyapplicationacknowledgement.DecodeV1),
		"containment-report":         readAs(protocol.DecodeHomebrewContainmentReportV1),
		"script-result":              readAs(protocol.DecodeManagedScriptResultV1),
		"script-run":                 readAs(protocol.DecodeScriptWorkRunV1),
		"script-runner-status":       readAs(protocol.DecodeScriptWorkStatusV1),
		"candidate-licence-evidence": readAs(licenceevidence.DecodeV1),
		"mirror-assignment-receipt":  readAs(protocol.DecodeHomebrewMirrorAssignmentReceiptV1),
		"mirror-assignment-report":   readAs(protocol.DecodeHomebrewMirrorEffectiveReportV1),
		"upgrade-safety-status":      readAs(upgradesafety.Decode),
		"version-lock-receipt": func(body []byte) error {
			receipt, err := versionlock.DecodeApplicationReceiptV1(body)
			if err != nil {
				return err
			}
			key, err := base64.RawURLEncoding.DecodeString(agentPublicKey)
			if err != nil {
				return err
			}
			return versionlock.VerifyApplicationReceiptV1(receipt, key)
		},
		"log-batch": func(body []byte) error {
			_, _, err := endpointlogstream.New(agentLogStream{}, endpointlogstream.P1363Verifier{}, agentLogStream{}).Accept(t.Context(), []byte("token"), body)
			return err
		},
	}
	for _, entry := range readAgentRequests(t) {
		decode := decoders[entry.Name]
		if decode == nil {
			continue
		}
		delete(decoders, entry.Name)
		if err := decode([]byte(entry.Body)); err != nil {
			t.Errorf("%s: the server refuses the body, %v", entry.Name, err)
		}
	}
	if len(decoders) != 0 {
		t.Errorf("not in the list: %v", slices.Sorted(maps.Keys(decoders)))
	}
}

// send returns the answer, or where the request got to when it reached a
// service that has none.
func (entry agentRequest) send(t *testing.T, server http.Handler) (status int, reached string) {
	t.Helper()
	request := entry.build(t)
	if slices.Contains(entry.Success, http.StatusSwitchingProtocols) {
		return entry.dial(t, server, request), ""
	}
	response := httptest.NewRecorder()
	defer func() {
		if failure := recover(); failure != nil {
			if _, crash := failure.(runtime.Error); crash {
				panic(failure)
			}
			_, site := dependencyCall()
			status, reached = 0, fmt.Sprintf("%v at %q", failure, site)
		}
	}()
	server.ServeHTTP(response, request)
	return response.Code, ""
}

// dial opens a WebSocket, which needs a connection.
func (entry agentRequest) dial(t *testing.T, server http.Handler, request *http.Request) int {
	t.Helper()
	listener := httptest.NewServer(server)
	defer listener.Close()
	connection, response, err := websocket.Dial(t.Context(), listener.URL+request.URL.RequestURI(), &websocket.DialOptions{Host: request.Host, HTTPHeader: request.Header})
	if err == nil {
		_ = connection.CloseNow()
	}
	if response == nil {
		t.Fatal(err)
	}
	if response.Body != nil {
		_ = response.Body.Close()
	}
	return response.StatusCode
}
