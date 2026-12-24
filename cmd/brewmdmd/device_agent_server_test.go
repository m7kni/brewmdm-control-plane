package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	operationtransport "github.com/m7kni/brewmdm-control-plane/internal/transport"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

const (
	splitConsoleOrigin = "https://console.example.test"
	splitDeviceOrigin  = "https://devices.example.test"
	splitDeviceHost    = "devices.example.test"
)

func TestServingAgentOriginBindsOnceAndControlsTheFinalServer(t *testing.T) {
	single := config.Config{PublicOrigin: splitConsoleOrigin}
	split := config.Config{PublicOrigin: splitConsoleOrigin, MDM: &config.MDMConfig{DeviceOrigin: splitDeviceOrigin}}
	for _, tc := range []struct {
		name              string
		first, second     config.Config
		bound             string
		devicePoll        int
		refuseSecondStart bool
	}{
		{"split at first serving start", split, split, splitDeviceOrigin, http.StatusUnauthorized, false},
		{"later split leaves agent routes private", single, split, splitConsoleOrigin, http.StatusNotFound, false},
		{"removing an already bound device origin refuses startup", split, single, splitDeviceOrigin, 0, true},
		{"changing an already bound device origin refuses startup", split, config.Config{PublicOrigin: splitConsoleOrigin, MDM: &config.MDMConfig{DeviceOrigin: "https://other.example.test"}}, splitDeviceOrigin, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := startLedgerSchemaHarness(t)
			if err := appschema.BindPublicOrigin(t.Context(), h.MigrationPool(), splitConsoleOrigin); err != nil {
				t.Fatal(err)
			}
			if origin, err := selectServingAgentOrigin(t.Context(), h.MigrationPool(), tc.first, nil); origin != tc.first.MDMDeviceOrigin() || err != nil {
				t.Fatalf("first start: bound %q, error %v", origin, err)
			}
			validated := ""
			bound, err := selectServingAgentOrigin(t.Context(), h.MigrationPool(), tc.second, func(origin string) error {
				validated = origin
				return nil
			})
			var storedPublic, storedAgent string
			if queryErr := h.ApplicationPool().QueryRow(t.Context(), `SELECT public_origin, agent_origin FROM brewmdm_instance_identity WHERE singleton`).Scan(&storedPublic, &storedAgent); queryErr != nil {
				t.Fatal(queryErr)
			}
			if storedAgent != tc.bound || storedPublic != splitConsoleOrigin {
				t.Fatalf("stored origins: agent %q, public %q", storedAgent, storedPublic)
			}
			if tc.refuseSecondStart {
				if err == nil || bound != "" || validated != "" {
					t.Fatalf("mismatching configuration could start: bound %q, validated %q, error %v", bound, validated, err)
				}
				return
			}
			if bound != tc.bound || validated != tc.bound || err != nil {
				t.Fatalf("second start: bound %q, validated %q, error %v", bound, validated, err)
			}
			server := splitAgentServer(t, tc.second, bound, &splitTestOffers{}, splitTestResolver{})
			for origin, want := range map[string]int{splitDeviceOrigin: tc.devicePoll, splitConsoleOrigin: http.StatusUnauthorized} {
				req := httptest.NewRequest(http.MethodPost, origin+"/agent/v1/operations/poll", nil)
				req.Header.Set("Cookie", "__Host-brewmdm-session=synthetic")
				response := httptest.NewRecorder()
				server.Handler.ServeHTTP(response, req)
				if response.Code != want || response.Header().Get("Cache-Control") != "no-store" {
					t.Errorf("poll on %s: status %d, want %d no-store", origin, response.Code, want)
				}
			}
		})
	}
}

// Cut the idle connection after a real WebSocket upgrade, then send the poll
// that an agent uses to recover. This is the server side of the fallback, not
// a test of client-side fallback classification or a live tunnel.
func TestDeviceOriginPollDeliversOfferAfterForcedStreamIdleClose(t *testing.T) {
	const idle = 100 * time.Millisecond
	bearerBytes := bytes.Repeat([]byte{1}, int(deviceauthv2.DeviceAuthenticationV2CredentialBytes))
	bearer := "Bearer " + base64.RawURLEncoding.EncodeToString(bearerBytes)
	resolver := splitTestResolver{token: sha256.Sum256(bearerBytes)}
	offers := &splitTestOffers{offer: splitTestOffer(t), checked: make(chan struct{}, 1)}
	process := config.Config{PublicOrigin: splitConsoleOrigin, MDM: &config.MDMConfig{DeviceOrigin: splitDeviceOrigin}}
	origin := httptest.NewServer(splitAgentServer(t, process, splitDeviceOrigin, offers, resolver).Handler)
	t.Cleanup(origin.Close)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	connections := make(chan net.Conn, 1)
	transport := &http.Transport{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
		if err == nil {
			select {
			case connections <- conn:
			default:
			}
		}
		return conn, err
	}}
	t.Cleanup(transport.CloseIdleConnections)
	ws, response, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(origin.URL, "http")+"/agent/v1/operations/stream", &websocket.DialOptions{
		HTTPClient: &http.Client{Transport: transport}, Host: splitDeviceHost, HTTPHeader: http.Header{"Authorization": {bearer}},
	})
	if response != nil && response.Body != nil {
		defer func() { _ = response.Body.Close() }()
	}
	if err != nil {
		t.Fatalf("upgrade on device origin: %v", err)
	}
	defer func() { _ = ws.CloseNow() }()
	select {
	case <-offers.checked:
	case <-ctx.Done():
		t.Fatal("stream never checked for an offer")
	}
	var conn net.Conn
	select {
	case conn = <-connections:
	case <-ctx.Done():
		t.Fatal("stream never established a connection")
	}
	timer := time.AfterFunc(idle, func() { _ = conn.Close() })
	defer timer.Stop()
	if _, _, err := ws.Read(ctx); err == nil || ctx.Err() != nil {
		t.Fatalf("stream read after idle: %v, want the forced close", err)
	}
	close(offers.available)

	for _, tc := range []struct {
		credential string
		want       int
	}{{"Bearer " + base64.RawURLEncoding.EncodeToString(make([]byte, len(bearerBytes))), http.StatusUnauthorized}, {bearer, http.StatusOK}} {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.URL+"/agent/v1/operations/poll", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = splitDeviceHost
		req.Header.Set("Authorization", tc.credential)
		resp, err := origin.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || resp.StatusCode != tc.want {
			t.Fatalf("poll after idle close: status %d, want %d, read error %v", resp.StatusCode, tc.want, err)
		}
		if tc.want == http.StatusOK {
			offer, err := protocol.DecodeOperationOfferV1(raw)
			if err != nil || offer != offers.offer {
				t.Fatalf("polled offer: %#v, error %v; want the exact offer", offer, err)
			}
		}
	}
}

type splitTestOffers struct {
	operationtransport.Service
	offer     protocol.OperationOfferV1
	checked   chan struct{}
	available chan struct{}
}

func (s *splitTestOffers) NextOffer(context.Context, command.DeviceBinding) (protocol.OperationOfferV1, error) {
	select {
	case s.checked <- struct{}{}:
	default:
	}
	select {
	case <-s.available:
		return s.offer, nil
	default:
		return protocol.OperationOfferV1{}, command.ErrNotFound
	}
}

type splitTestResolver struct{ token [sha256.Size]byte }

func (r splitTestResolver) Resolve(_ context.Context, digest endpoint.SessionTokenDigest) (command.DeviceBinding, error) {
	if !bytes.Equal(digest, r.token[:]) {
		return command.DeviceBinding{}, operationtransport.ErrUnauthorized
	}
	return command.DeviceBinding{EndpointID: "11111111-1111-4111-8111-111111111111", KeyID: "22222222-2222-4222-8222-222222222222", SessionID: "33333333-3333-4333-8333-333333333333"}, nil
}

func splitAgentServer(t *testing.T, process config.Config, bound string, offers *splitTestOffers, resolver splitTestResolver) *http.Server {
	t.Helper()
	if offers.available == nil {
		offers.available = make(chan struct{})
	}
	operations := &operationtransport.Config{Resolver: resolver, Service: offers, TrustDevice: func(context.Context, string) {}}
	router, err := httpapi.NewRouter(httpapi.RouterConfig{ReleaseVersion: "test", Ready: readyStub{}, AgentOperations: operations})
	if err != nil {
		t.Fatal(err)
	}
	server, err := newHTTPServer(process, bound, router, httpapi.DeviceHostGateObservability{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return server
}

func splitTestOffer(t *testing.T) protocol.OperationOfferV1 {
	t.Helper()
	digest := base64.RawURLEncoding.EncodeToString(make([]byte, sha256.Size))
	offer, err := protocol.BuildOperationOfferV1(protocol.OperationOfferDraftV1{
		OperationID: "44444444-4444-4444-8444-444444444444", DeliveryAttemptID: "55555555-5555-4555-8555-555555555555", RequestDigest: digest,
		TargetBinding: protocol.TargetBindingV1{EndpointID: "11111111-1111-4111-8111-111111111111", DeviceKeyID: "22222222-2222-4222-8222-222222222222", DeviceKeyFingerprint: digest, AuthorityVersion: 1},
		Operation:     "install", Target: protocol.HomebrewPackageReferenceV1{Kind: "formula", Identity: "homebrew/core/sl"},
		PolicyIdentity: protocol.PolicyIdentityV1{EffectiveRevision: 1, AuthenticatedEnvelopeDigest: digest},
		OfferedAt:      1, LeaseExpiresAt: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	return offer
}
