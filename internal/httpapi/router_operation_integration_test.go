package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	operationtransport "github.com/m7kni/brewmdm-control-plane/internal/transport"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type operationStreamReadiness struct{}

func (operationStreamReadiness) Ready(context.Context) error { return nil }

type operationStreamObserver chan obs.RequestEvent

func (observer operationStreamObserver) RequestCompleted(_ context.Context, event obs.RequestEvent) {
	observer <- event
}

type operationStreamResolver struct{}

func (operationStreamResolver) Resolve(context.Context, endpoint.SessionTokenDigest) (command.DeviceBinding, error) {
	return command.DeviceBinding{
		EndpointID: "11111111-1111-4111-8111-111111111111",
		KeyID:      "22222222-2222-4222-8222-222222222222",
		SessionID:  "33333333-3333-4333-8333-333333333333",
	}, nil
}

type operationStreamService struct {
	operationtransport.Service
	offer protocol.OperationOfferV1
}

func (service operationStreamService) NextOffer(context.Context, command.DeviceBinding) (protocol.OperationOfferV1, error) {
	return service.offer, nil
}

func TestWaveThreeOperationOpenAPIHasOnlyClosedMountedRoutesAndStatuses(t *testing.T) {
	t.Parallel()
	document := foundationOpenAPI(false, false, false, false, true, true, false, false, false, false, false, false)
	paths := document["paths"].(map[string]any)
	want := map[string]map[string][]string{
		"/api/v1/operations":                                  {"get": {"200", "400", "401", "403", "405", "503"}, "post": {"201", "400", "401", "403", "405", "409", "503"}},
		"/api/v1/operations/{operationId}":                    {"get": {"200", "400", "401", "403", "404", "405", "503"}},
		"/api/v1/operations/{operationId}/cancel":             {"post": {"200", "400", "401", "403", "404", "405", "409", "503"}},
		"/agent/v1/operations/stream":                         {"get": {"101", "400", "401", "405", "503"}},
		"/agent/v1/operations/poll":                           {"post": {"200", "204", "400", "401", "405", "503"}},
		"/agent/v1/operations/{operationId}/acknowledgements": {"post": {"200", "400", "401", "405", "409", "413", "503"}},
		"/agent/v1/operations/{operationId}/starts":           {"post": {"200", "400", "401", "405", "409", "413", "503"}},
		"/agent/v1/operations/{operationId}/output-chunks":    {"post": {"200", "400", "401", "405", "409", "413", "503"}},
		"/agent/v1/operations/{operationId}/results":          {"post": {"200", "400", "401", "405", "409", "413", "503"}},
	}
	for path, methods := range want {
		entry, ok := paths[path].(map[string]any)
		if !ok {
			t.Fatalf("missing operation path %s", path)
		}
		for method, statuses := range methods {
			operation := entry[method].(map[string]any)
			responses := operation["responses"].(map[string]any)
			if len(responses) != len(statuses) {
				t.Fatalf("%s %s statuses=%v", method, path, responses)
			}
			for _, status := range statuses {
				if _, ok := responses[status]; !ok {
					t.Fatalf("%s %s missing status %s", method, path, status)
				}
			}
		}
	}
	operationParameters := func(path, method string) []map[string]any {
		return paths[path].(map[string]any)[method].(map[string]any)["parameters"].([]map[string]any)
	}
	parameterNames := func(parameters []map[string]any) []string {
		names := make([]string, 0, len(parameters))
		for _, parameter := range parameters {
			names = append(names, parameter["name"].(string))
		}
		return names
	}
	if got, want := parameterNames(operationParameters("/api/v1/operations", "get")), []string{"state", "completedBy", "endpointId", "from", "to", "search", "sort", "direction", "cursor", "Sec-Fetch-Site", "Sec-Fetch-Mode", "X-CSRF-Token"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("operation list parameters = %#v, want %#v", got, want)
	}
	if got, want := parameterNames(operationParameters("/api/v1/operations/{operationId}", "get")), []string{"operationId", "state", "terminalDisposition", "search", "sort", "direction", "cursor", "Sec-Fetch-Site", "Sec-Fetch-Mode", "X-CSRF-Token"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("operation detail parameters = %#v, want %#v", got, want)
	}
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	summary := schemas["OwnerOperationSummaryV1"].(map[string]any)
	summaryProperties := summary["properties"].(map[string]any)
	campaign := summaryProperties["campaign"].(map[string]any)
	if required := summary["required"].([]string); slices.Contains(required, "campaign") {
		t.Fatal("optional operation campaign relation became required")
	}
	if required := campaign["required"].([]string); !reflect.DeepEqual(required, []string{"campaignId", "stageNumber", "batchNumber"}) {
		t.Fatalf("campaign relation required fields = %#v", required)
	}
	detail := schemas["OwnerOperationDetailV1"].(map[string]any)
	if properties := detail["properties"].(map[string]any); properties["nextCursor"] == nil {
		t.Fatal("operation detail OpenAPI omits target-page nextCursor")
	}
	offer := schemas["OperationOfferV1"].(map[string]any)
	offerProperties := offer["properties"].(map[string]any)
	policy := offerProperties["caskUpgradePolicy"].(map[string]any)
	if got, want := policy["enum"], []string{"skip-self-updating", "include-self-updating"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("operation offer cask upgrade policy = %#v, want %#v", got, want)
	}
	if required := offer["required"].([]string); slices.Contains(required, "caskUpgradePolicy") {
		t.Fatal("optional operation offer cask upgrade policy became required")
	}
	create := schemas["OwnerOperationCreateV1"].(map[string]any)
	createOperation := create["properties"].(map[string]any)["operation"].(map[string]any)
	variants := createOperation["oneOf"].([]any)
	if len(variants) != 3 {
		t.Fatalf("owner operation variants = %#v, want formula, cask uninstall, and cask upgrade", variants)
	}
	caskUpgrade := variants[2].(map[string]any)
	if caskUpgrade["additionalProperties"] != false {
		t.Fatalf("cask upgrade authoring variant is not closed: %#v", caskUpgrade)
	}
	if required := caskUpgrade["required"].([]string); !slices.Contains(required, "caskUpgradePolicy") {
		t.Fatalf("cask upgrade authoring variant does not require caskUpgradePolicy: %#v", required)
	}
}

func TestObservedWaveThreeOperationRoutesStayClosed(t *testing.T) {
	t.Parallel()
	for _, route := range []obs.Route{
		obs.RouteOwnerOperations, obs.RouteOwnerOperation, obs.RouteOwnerOperationCancel,
		obs.RouteAgentOperationStream, obs.RouteAgentOperationPoll, obs.RouteAgentOperationAcknowledge, obs.RouteAgentOperationStart,
		obs.RouteAgentOperationOutputChunk, obs.RouteAgentOperationResult,
	} {
		if got, ok := observedRoute(string(route)); !ok || got != route {
			t.Fatalf("closed operation route %q was rejected", route)
		}
	}
	if _, ok := observedRoute("/agent/v1/operations/real-operation/results"); ok {
		t.Fatal("dynamic operation identity became a telemetry route")
	}
}

func TestOperationStreamSurvivesRouterMiddleware(t *testing.T) {
	t.Parallel()
	digest := base64.RawURLEncoding.EncodeToString(make([]byte, sha256.Size))
	offer, err := protocol.BuildOperationOfferV1(protocol.OperationOfferDraftV1{
		OperationID:       "44444444-4444-4444-8444-444444444444",
		DeliveryAttemptID: "55555555-5555-4555-8555-555555555555",
		RequestDigest:     digest,
		TargetBinding: protocol.TargetBindingV1{
			EndpointID:           "11111111-1111-4111-8111-111111111111",
			DeviceKeyID:          "22222222-2222-4222-8222-222222222222",
			DeviceKeyFingerprint: digest,
			AuthorityVersion:     1,
		},
		Operation: "install",
		Target: protocol.HomebrewPackageReferenceV1{
			Kind:     "formula",
			Identity: "homebrew/core/sl",
		},
		PolicyIdentity: protocol.PolicyIdentityV1{EffectiveRevision: 1, AuthenticatedEnvelopeDigest: digest},
		OfferedAt:      1,
		LeaseExpiresAt: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	events := make(chan obs.RequestEvent, 1)
	router, err := NewRouter(RouterConfig{
		ReleaseVersion: "test-release",
		Ready:          operationStreamReadiness{},
		Logger:         slog.New(slog.NewTextHandler(io.Discard, nil)),
		Observe:        operationStreamObserver(events),
		AgentOperations: &operationtransport.Config{
			Resolver: operationStreamResolver{},
			Service:  operationStreamService{offer: offer},
			TrustDevice: func(context.Context, string) {
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	header := http.Header{"Authorization": []string{"Bearer " + base64.RawURLEncoding.EncodeToString(make([]byte, deviceauthv2.DeviceAuthenticationV2CredentialBytes))}}
	connection, response, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http")+"/agent/v1/operations/stream", &websocket.DialOptions{HTTPHeader: header})
	if err != nil {
		if response != nil {
			if response.Body != nil {
				defer func() { _ = response.Body.Close() }()
			}
			t.Fatalf("dial operation stream: %v (status %d)", err, response.StatusCode)
		}
		t.Fatalf("dial operation stream: %v", err)
	}
	t.Cleanup(func() { _ = connection.CloseNow() })
	messageType, raw, err := connection.Read(ctx)
	if err != nil {
		t.Fatalf("read operation stream: %v", err)
	}
	decoded, err := protocol.DecodeOperationOfferV1(raw)
	if err != nil {
		t.Fatalf("decode operation stream: %v", err)
	}
	if messageType != websocket.MessageText || decoded != offer {
		t.Fatalf("operation stream frame=(%v, %#v), want exact text offer", messageType, decoded)
	}
	_ = connection.CloseNow()
	select {
	case event := <-events:
		if event.Method != obs.MethodGet || string(event.Route) != "/agent/v1/operations/stream" || event.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("observed stream event=%+v, want closed GET route with 101", event)
		}
	case <-time.After(time.Second):
		t.Fatal("operation stream completion was not observed")
	}
}
