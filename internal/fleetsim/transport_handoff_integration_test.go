package fleetsim_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetsim"
	"github.com/m7kni/brewmdm-control-plane/internal/transport"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type handoffResolver struct {
	bindings map[[sha256.Size]byte]command.DeviceBinding
}

func (resolver handoffResolver) Resolve(_ context.Context, digest endpoint.SessionTokenDigest) (command.DeviceBinding, error) {
	if len(digest) != sha256.Size {
		return command.DeviceBinding{}, transport.ErrUnauthorized
	}
	var key [sha256.Size]byte
	copy(key[:], digest)
	binding, ok := resolver.bindings[key]
	if !ok {
		return command.DeviceBinding{}, transport.ErrUnauthorized
	}
	return binding, nil
}

type deliveredOffer struct {
	value protocol.OperationOfferV1
	raw   []byte
}

func TestFleetEndpointRestartSwitchingTransportReusesCanonicalOffer(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness, store, fleet := startFleet(ctx, t, 1)
	createOperation(ctx, t, store, fleet, "transport-switch")
	resolver, credentials := handoffAuthority(t, fleet)
	server := newOperationServer(t, store, resolver)

	binding := fleet.Bindings[0]
	// No client object or in-memory state survives between these calls. The
	// restarted endpoint carries only its durable device-session credential
	// from long-poll into a fresh WebSocket connection.
	first := pollDeliveredOffer(t, server.URL, credentials[binding.EndpointID])
	second := streamDeliveredOffer(t, server.URL, credentials[binding.EndpointID])
	assertSameCanonicalOffer(t, first, second)

	var attempts, distinctAttempts int64
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*),count(DISTINCT id)
		FROM operation_delivery_attempts WHERE endpoint_id=$1`, binding.EndpointID).Scan(&attempts, &distinctAttempts); err != nil {
		t.Fatalf("read delivery attempts: %v", err)
	}
	if attempts != 1 || distinctAttempts != 1 {
		t.Fatalf("delivery attempts=(%d total, %d distinct), want one persisted attempt", attempts, distinctAttempts)
	}
}

func TestFleetWebSocketReconnectReusesCanonicalOffer(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness, store, fleet := startFleet(ctx, t, 1)
	createOperation(ctx, t, store, fleet, "websocket-reconnect")
	resolver, credentials := handoffAuthority(t, fleet)
	server := newOperationServer(t, store, resolver)

	binding := fleet.Bindings[0]
	first := streamDeliveredOffer(t, server.URL, credentials[binding.EndpointID])
	second := streamDeliveredOffer(t, server.URL, credentials[binding.EndpointID])
	assertSameCanonicalOffer(t, first, second)

	var attempts int64
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*)
		FROM operation_delivery_attempts WHERE endpoint_id=$1`, binding.EndpointID).Scan(&attempts); err != nil {
		t.Fatalf("read delivery attempts: %v", err)
	}
	if attempts != 1 {
		t.Fatalf("delivery attempts=%d, want one after reconnect", attempts)
	}
}

func TestFleetServerRestartReusesCanonicalOffer(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness, store, fleet := startFleet(ctx, t, 1)
	createOperation(ctx, t, store, fleet, "server-restart")
	resolver, credentials := handoffAuthority(t, fleet)
	server := newOperationServer(t, store, resolver)

	binding := fleet.Bindings[0]
	first := streamDeliveredOffer(t, server.URL, credentials[binding.EndpointID])
	server.Close()

	restartedStore := command.NewStore(harness.ApplicationPool())
	restartedServer := newOperationServer(t, restartedStore, resolver)
	second := streamDeliveredOffer(t, restartedServer.URL, credentials[binding.EndpointID])
	assertSameCanonicalOffer(t, first, second)

	var attempts int64
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*)
		FROM operation_delivery_attempts WHERE endpoint_id=$1`, binding.EndpointID).Scan(&attempts); err != nil {
		t.Fatalf("read delivery attempts: %v", err)
	}
	if attempts != 1 {
		t.Fatalf("delivery attempts=%d, want one after server restart", attempts)
	}
}

func TestFleetHandoffKeepsEveryTargetUniqueAndReachable(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness, store, fleet := startFleet(ctx, t, fleetSize)
	created := createOperation(ctx, t, store, fleet, "fleet-handoff")
	resolver, credentials := handoffAuthority(t, fleet)
	server := newOperationServer(t, store, resolver)

	attempts := make(map[string]string, fleet.Size())
	for _, binding := range fleet.Bindings {
		first := pollDeliveredOffer(t, server.URL, credentials[binding.EndpointID])
		second := streamDeliveredOffer(t, server.URL, credentials[binding.EndpointID])
		assertSameCanonicalOffer(t, first, second)
		if first.value.OperationID != created.Request.OperationID {
			t.Fatalf("endpoint %s received operation %s, want %s", binding.EndpointID, first.value.OperationID, created.Request.OperationID)
		}
		if previous, exists := attempts[first.value.DeliveryAttemptID]; exists {
			t.Fatalf("endpoints %s and %s share delivery attempt %s", previous, binding.EndpointID, first.value.DeliveryAttemptID)
		}
		attempts[first.value.DeliveryAttemptID] = binding.EndpointID
	}

	var totalAttempts, distinctAttempts, distinctTargets int64
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*),count(DISTINCT id),count(DISTINCT endpoint_id)
		FROM operation_delivery_attempts WHERE operation_id=$1`, created.Request.OperationID).Scan(&totalAttempts, &distinctAttempts, &distinctTargets); err != nil {
		t.Fatalf("read fleet delivery attempts: %v", err)
	}
	if totalAttempts != fleetSize || distinctAttempts != fleetSize || distinctTargets != fleetSize || len(attempts) != fleetSize {
		t.Fatalf("delivery attempts=(%d total, %d distinct, %d targets, %d observed), want %d unique target attempts", totalAttempts, distinctAttempts, distinctTargets, len(attempts), fleetSize)
	}

	outcomes := fleet.Drive(ctx, store, func(int) fleetsim.Behaviour { return fleetsim.BehaviourFail })
	if err := fleetsim.FirstError(outcomes); err != nil {
		t.Fatalf("drive handed-off fleet: %v", err)
	}
	counts := readCounts(ctx, t, store, fleet, created)
	if counts.Failed != fleetSize || counts.Queued != 0 || counts.Offered != 0 || counts.Acknowledged != 0 {
		t.Fatalf("counts after handoff = %+v, want %d terminal targets and none lost", counts, fleetSize)
	}
}

func handoffAuthority(t *testing.T, fleet *fleetsim.Fleet) (transport.AuthorityResolver, map[string]string) {
	t.Helper()
	resolver := handoffResolver{bindings: make(map[[sha256.Size]byte]command.DeviceBinding, fleet.Size())}
	credentials := make(map[string]string, fleet.Size())
	for _, binding := range fleet.Bindings {
		seed := sha256.Sum256([]byte("fleetsim-handoff-token-" + binding.EndpointID))
		token := make([]byte, deviceauthv2.DeviceAuthenticationV2CredentialBytes)
		for index := range token {
			token[index] = seed[index%len(seed)]
		}
		digest := sha256.Sum256(token)
		resolver.bindings[digest] = binding
		credentials[binding.EndpointID] = "Bearer " + base64.RawURLEncoding.EncodeToString(token)
	}
	return resolver, credentials
}

func newOperationServer(t *testing.T, service transport.Service, resolver transport.AuthorityResolver) *httptest.Server {
	t.Helper()
	router := chi.NewRouter()
	if err := transport.Mount(router, transport.Config{
		Resolver: resolver,
		Service:  service,
		TrustDevice: func(context.Context, string) {
		},
	}); err != nil {
		t.Fatalf("mount operation transport: %v", err)
	}
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)
	return server
}

func pollDeliveredOffer(t *testing.T, serverURL, credential string) deliveredOffer {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, serverURL+"/agent/v1/operations/poll", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", credential)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("poll offer: %v", err)
	}
	defer func() { _ = response.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(response.Body, int64(protocol.OperationTransportOfferIngressBytes)+1))
	if err != nil {
		t.Fatalf("read poll offer: %v", err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("poll status=%d body=%s", response.StatusCode, raw)
	}
	return decodeDeliveredOffer(t, raw)
}

func streamDeliveredOffer(t *testing.T, serverURL, credential string) deliveredOffer {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	header := http.Header{"Authorization": []string{credential}}
	connection, response, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(serverURL, "http")+"/agent/v1/operations/stream", &websocket.DialOptions{HTTPHeader: header})
	if err != nil {
		if response != nil {
			if response.Body != nil {
				defer func() { _ = response.Body.Close() }()
			}
			t.Fatalf("dial operation stream: %v (status %d)", err, response.StatusCode)
		}
		t.Fatalf("dial operation stream: %v", err)
	}
	defer func() { _ = connection.CloseNow() }()
	messageType, raw, err := connection.Read(ctx)
	if err != nil {
		t.Fatalf("read operation stream: %v", err)
	}
	if messageType != websocket.MessageText {
		t.Fatalf("stream message type=%v, want text", messageType)
	}
	return decodeDeliveredOffer(t, raw)
}

func decodeDeliveredOffer(t *testing.T, raw []byte) deliveredOffer {
	t.Helper()
	if uint64(len(raw)) > protocol.OperationTransportOfferIngressBytes {
		t.Fatalf("offer bytes=%d, exceeds protocol limit", len(raw))
	}
	offer, err := protocol.DecodeOperationOfferV1(raw)
	if err != nil {
		t.Fatalf("decode delivered offer: %v", err)
	}
	return deliveredOffer{value: offer, raw: append([]byte(nil), raw...)}
}

func assertSameCanonicalOffer(t *testing.T, first, second deliveredOffer) {
	t.Helper()
	if first.value != second.value || !bytes.Equal(first.raw, second.raw) {
		t.Fatalf("offer handoff changed identity:\nfirst=%s\nsecond=%s", summarizeOffer(first), summarizeOffer(second))
	}
	if first.value.OperationID == "" || first.value.DeliveryAttemptID == "" || first.value.OfferDigest == "" {
		t.Fatalf("offer handoff returned empty canonical identity: %s", summarizeOffer(first))
	}
}

func summarizeOffer(offer deliveredOffer) string {
	return fmt.Sprintf("operation=%s attempt=%s digest=%s bytes=%d", offer.value.OperationID, offer.value.DeliveryAttemptID, offer.value.OfferDigest, len(offer.raw))
}
