package transport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/tap"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

const (
	testEndpoint  = "11111111-1111-4111-8111-111111111111"
	testKey       = "22222222-2222-4222-8222-222222222222"
	testSession   = "33333333-3333-4333-8333-333333333333"
	testOperation = "44444444-4444-4444-8444-444444444444"
	testAttempt   = "55555555-5555-4555-8555-555555555555"
)

type resolverFunc func(context.Context, endpoint.SessionTokenDigest) (command.DeviceBinding, error)

func (fn resolverFunc) Resolve(ctx context.Context, digest endpoint.SessionTokenDigest) (command.DeviceBinding, error) {
	return fn(ctx, digest)
}

type waiterFunc func(context.Context, time.Duration) error

func (fn waiterFunc) Wait(ctx context.Context, value time.Duration) error { return fn(ctx, value) }

type serviceStub struct {
	next    func(context.Context, command.DeviceBinding) (protocol.OperationOfferV1, error)
	ack     func(context.Context, command.DeviceBinding, protocol.OperationAcknowledgementRequestV1) (protocol.OperationAcknowledgementReceiptV1, error)
	start   func(context.Context, command.DeviceBinding, protocol.OperationStartRequestV1) (protocol.OperationStartReceiptV1, error)
	chunk   func(context.Context, command.DeviceBinding, protocol.OperationOutputChunkV1) (protocol.OperationOutputChunkReceiptV1, error)
	result  func(context.Context, command.DeviceBinding, protocol.OperationResultV1) (protocol.OperationResultReceiptV1, error)
	failure func(context.Context, command.DeviceBinding, protocol.OperationFailureRequestV1) (protocol.OperationFailureReceiptV1, error)
}

type tapServiceStub struct {
	next    func(context.Context, tap.DeviceBinding) (protocol.TapOperationOfferV1, error)
	ack     func(context.Context, tap.DeviceBinding, protocol.OperationAcknowledgementRequestV1) (protocol.OperationAcknowledgementReceiptV1, error)
	start   func(context.Context, tap.DeviceBinding, protocol.OperationStartRequestV1) (protocol.OperationStartReceiptV1, error)
	result  func(context.Context, tap.DeviceBinding, protocol.OperationResultV1) (protocol.OperationResultReceiptV1, error)
	failure func(context.Context, tap.DeviceBinding, protocol.OperationFailureRequestV1) (protocol.OperationFailureReceiptV1, error)
}

func (s tapServiceStub) Acknowledge(ctx context.Context, binding tap.DeviceBinding, input protocol.OperationAcknowledgementRequestV1) (protocol.OperationAcknowledgementReceiptV1, error) {
	return s.ack(ctx, binding, input)
}
func (s tapServiceStub) Start(ctx context.Context, binding tap.DeviceBinding, input protocol.OperationStartRequestV1) (protocol.OperationStartReceiptV1, error) {
	return s.start(ctx, binding, input)
}

func (s tapServiceStub) NextOffer(ctx context.Context, binding tap.DeviceBinding) (protocol.TapOperationOfferV1, error) {
	return s.next(ctx, binding)
}

func (s tapServiceStub) AcceptResult(ctx context.Context, binding tap.DeviceBinding, input protocol.OperationResultV1) (protocol.OperationResultReceiptV1, error) {
	return s.result(ctx, binding, input)
}
func (s tapServiceStub) AcceptFailure(ctx context.Context, binding tap.DeviceBinding, input protocol.OperationFailureRequestV1) (protocol.OperationFailureReceiptV1, error) {
	return s.failure(ctx, binding, input)
}

func (s serviceStub) NextOffer(c context.Context, b command.DeviceBinding) (protocol.OperationOfferV1, error) {
	return s.next(c, b)
}
func (s serviceStub) Acknowledge(c context.Context, b command.DeviceBinding, v protocol.OperationAcknowledgementRequestV1) (protocol.OperationAcknowledgementReceiptV1, error) {
	return s.ack(c, b, v)
}
func (s serviceStub) Start(ctx context.Context, binding command.DeviceBinding, input protocol.OperationStartRequestV1) (protocol.OperationStartReceiptV1, error) {
	if s.start != nil {
		return s.start(ctx, binding, input)
	}
	return protocol.OperationStartReceiptV1{}, command.ErrUnavailable
}
func (s serviceStub) StoreOutputChunk(ctx context.Context, binding command.DeviceBinding, input protocol.OperationOutputChunkV1) (protocol.OperationOutputChunkReceiptV1, error) {
	if s.chunk != nil {
		return s.chunk(ctx, binding, input)
	}
	return protocol.OperationOutputChunkReceiptV1{}, command.ErrUnavailable
}
func (s serviceStub) AcceptResult(ctx context.Context, binding command.DeviceBinding, input protocol.OperationResultV1) (protocol.OperationResultReceiptV1, error) {
	if s.result != nil {
		return s.result(ctx, binding, input)
	}
	return protocol.OperationResultReceiptV1{}, command.ErrUnavailable
}
func (s serviceStub) AcceptFailure(ctx context.Context, binding command.DeviceBinding, input protocol.OperationFailureRequestV1) (protocol.OperationFailureReceiptV1, error) {
	if s.failure != nil {
		return s.failure(ctx, binding, input)
	}
	return protocol.OperationFailureReceiptV1{}, command.ErrUnavailable
}

func TestMountRequiresCompleteDependenciesAndClosedRoutes(t *testing.T) {
	router := chi.NewRouter()
	if err := Mount(router, Config{}); err == nil {
		t.Fatal("Mount accepted missing dependencies")
	}
	if err := Mount(router, testConfig(serviceStub{next: func(context.Context, command.DeviceBinding) (protocol.OperationOfferV1, error) {
		return protocol.OperationOfferV1{}, command.ErrNotFound
	}, ack: func(context.Context, command.DeviceBinding, protocol.OperationAcknowledgementRequestV1) (protocol.OperationAcknowledgementReceiptV1, error) {
		return protocol.OperationAcknowledgementReceiptV1{}, command.ErrUnavailable
	}})); err != nil {
		t.Fatal(err)
	}
	var postPaths, getPaths []string
	if err := chi.Walk(router, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if method == http.MethodPost {
			postPaths = append(postPaths, route)
		}
		if method == http.MethodGet {
			getPaths = append(getPaths, route)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(postPaths) != 6 {
		t.Fatalf("POST routes=%v", postPaths)
	}
	if len(getPaths) != 1 || getPaths[0] != "/agent/v1/operations/stream" {
		t.Fatalf("GET routes=%v", getPaths)
	}
	want := []string{"/agent/v1/operations/poll", "/agent/v1/operations/{operationId}/acknowledgements", "/agent/v1/operations/{operationId}/starts", "/agent/v1/operations/{operationId}/output-chunks", "/agent/v1/operations/{operationId}/results", "/agent/v1/operations/{operationId}/failures"}
	sort.Strings(postPaths)
	sort.Strings(want)
	for index := range want {
		if postPaths[index] != want[index] {
			t.Fatalf("route[%d]=%q want %q", index, postPaths[index], want[index])
		}
	}
}

func TestBearerDigestAndNilBinding(t *testing.T) {
	want := sha256.Sum256(bytes.Repeat([]byte{7}, int(deviceauthv2.DeviceAuthenticationV2CredentialBytes)))
	resolver := resolverFunc(func(_ context.Context, d endpoint.SessionTokenDigest) (command.DeviceBinding, error) {
		if !bytes.Equal(d, want[:]) {
			t.Fatalf("digest=%x", d)
		}
		return command.DeviceBinding{EndpointID: "00000000-0000-0000-0000-000000000000", KeyID: testKey, SessionID: testSession}, nil
	})
	router := chi.NewRouter()
	_ = Mount(router, Config{Resolver: resolver, Service: unavailableService(), TrustDevice: func(context.Context, string) {}})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, pollRequest(http.NoBody))
	if response.Code != http.StatusServiceUnavailable {
		t.Fatal(response.Code)
	}
}

func TestPollAuthenticatesBeforeReadingBody(t *testing.T) {
	body := &readTrap{}
	router := chi.NewRouter()
	if err := Mount(router, Config{Resolver: resolverFunc(func(context.Context, endpoint.SessionTokenDigest) (command.DeviceBinding, error) {
		return command.DeviceBinding{}, ErrUnauthorized
	}), Service: unavailableService(), TrustDevice: func(context.Context, string) {}}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/agent/v1/operations/poll", body)
	request.Header.Set("Authorization", testBearer())
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || body.read {
		t.Fatalf("status=%d bodyRead=%t", response.Code, body.read)
	}
}

func TestPollRejectsFramedBodyWithoutReadingIt(t *testing.T) {
	body := &readTrap{}
	router := chi.NewRouter()
	if err := Mount(router, testConfig(unavailableService())); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/agent/v1/operations/poll", body)
	request.Header.Set("Authorization", testBearer())
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || body.read {
		t.Fatalf("status=%d bodyRead=%t", response.Code, body.read)
	}
}

func TestPollRejectsOfferForAnotherAuthenticatedBinding(t *testing.T) {
	offer := validOffer(t)
	otherEndpoint := "66666666-6666-4666-8666-666666666666"
	var err error
	offer, err = protocol.BuildOperationOfferV1(protocol.OperationOfferDraftV1{OperationID: offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, RequestDigest: offer.RequestDigest, TargetBinding: protocol.TargetBindingV1{EndpointID: otherEndpoint, DeviceKeyID: offer.TargetBinding.DeviceKeyID, DeviceKeyFingerprint: offer.TargetBinding.DeviceKeyFingerprint, AuthorityVersion: offer.TargetBinding.AuthorityVersion}, Operation: offer.Operation, Target: offer.Target, PolicyIdentity: offer.PolicyIdentity, OfferedAt: offer.OfferedAt, LeaseExpiresAt: offer.LeaseExpiresAt})
	if err != nil {
		t.Fatal(err)
	}
	service := serviceStub{next: func(context.Context, command.DeviceBinding) (protocol.OperationOfferV1, error) { return offer, nil }, ack: func(context.Context, command.DeviceBinding, protocol.OperationAcknowledgementRequestV1) (protocol.OperationAcknowledgementReceiptV1, error) {
		return protocol.OperationAcknowledgementReceiptV1{}, command.ErrUnavailable
	}}
	router := chi.NewRouter()
	if err := Mount(router, testConfig(service)); err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, pollRequest(http.NoBody))
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d", response.Code)
	}
}

func TestPollWritesExactOfferAndAttributesTrustedEndpoint(t *testing.T) {
	offer := validOffer(t)
	var attributed string
	router := chi.NewRouter()
	calls := 0
	service := serviceStub{next: func(context.Context, command.DeviceBinding) (protocol.OperationOfferV1, error) {
		calls++
		return offer, nil
	}, ack: func(context.Context, command.DeviceBinding, protocol.OperationAcknowledgementRequestV1) (protocol.OperationAcknowledgementReceiptV1, error) {
		return protocol.OperationAcknowledgementReceiptV1{}, command.ErrUnavailable
	}}
	if err := Mount(router, Config{Resolver: activeResolver(), Service: service, TrustDevice: func(_ context.Context, value string) { attributed = value }}); err != nil {
		t.Fatal(err)
	}
	request := pollRequest(http.NoBody)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	want, err := json.Marshal(offer)
	if err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || !bytes.Equal(response.Body.Bytes(), want) || attributed != testEndpoint || calls != 1 {
		t.Fatalf("status=%d body=%q attributed=%q calls=%d", response.Code, response.Body.Bytes(), attributed, calls)
	}
}

func TestComprehendTapOfferReadsTypedTapAndValidatesIdentityDigestAndBinding(t *testing.T) {
	offer := validTapOffer(t)
	identity, tap, ok := comprehendTapOffer(offer, command.DeviceBinding{EndpointID: testEndpoint, KeyID: testKey})
	if !ok {
		t.Fatal("valid tap offer was rejected")
	}
	if identity != (operationOfferIdentity{operationID: testOperation, deliveryAttemptID: testAttempt, digest: offer.OfferDigest}) {
		t.Fatalf("identity=%+v", identity)
	}
	if tap.Name != "homebrew/core" || tap.GitRemoteURL != "https://github.com/Homebrew/homebrew-core" || tap.ConnectionTrust != protocol.TapConnectionTrustV1SystemPKISameOrigin || tap.CredentialHandoff != protocol.TapCredentialHandoffV1None {
		t.Fatalf("tap=%+v", tap)
	}

	offer.OfferDigest = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, sha256.Size))
	if _, _, ok := comprehendTapOffer(offer, command.DeviceBinding{EndpointID: testEndpoint, KeyID: testKey}); ok {
		t.Fatal("offer with invalid digest was accepted")
	}

	offer = validTapOffer(t)
	if _, _, ok := comprehendTapOffer(offer, command.DeviceBinding{EndpointID: "66666666-6666-4666-8666-666666666666", KeyID: testKey}); ok {
		t.Fatal("offer for another endpoint was accepted")
	}
}

func TestConcurrentPollsReturnIdenticalOffer(t *testing.T) {
	offer := validOffer(t)
	service := serviceStub{next: func(context.Context, command.DeviceBinding) (protocol.OperationOfferV1, error) { return offer, nil }, ack: func(context.Context, command.DeviceBinding, protocol.OperationAcknowledgementRequestV1) (protocol.OperationAcknowledgementReceiptV1, error) {
		return protocol.OperationAcknowledgementReceiptV1{}, command.ErrUnavailable
	}}
	router := chi.NewRouter()
	_ = Mount(router, testConfig(service))
	responses := make(chan []byte, 2)
	for range 2 {
		go func() {
			response := httptest.NewRecorder()
			router.ServeHTTP(response, pollRequest(http.NoBody))
			if response.Code != http.StatusOK {
				responses <- nil
				return
			}
			responses <- append([]byte(nil), response.Body.Bytes()...)
		}()
	}
	first, second := <-responses, <-responses
	if !bytes.Equal(first, second) || len(first) == 0 {
		t.Fatalf("responses differ: %q %q", first, second)
	}
}

func TestStreamWritesExactOfferAsTextFrame(t *testing.T) {
	offer := validOffer(t)
	service := serviceStub{next: func(context.Context, command.DeviceBinding) (protocol.OperationOfferV1, error) {
		return offer, nil
	}, ack: func(context.Context, command.DeviceBinding, protocol.OperationAcknowledgementRequestV1) (protocol.OperationAcknowledgementReceiptV1, error) {
		return protocol.OperationAcknowledgementReceiptV1{}, command.ErrUnavailable
	}}
	router := chi.NewRouter()
	if err := Mount(router, testConfig(service)); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	header := http.Header{"Authorization": []string{testBearer()}}
	connection, response, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http")+"/agent/v1/operations/stream", &websocket.DialOptions{HTTPHeader: header})
	if response != nil && response.Body != nil {
		defer func() { _ = response.Body.Close() }()
	}
	if err != nil {
		if response != nil {
			t.Fatalf("dial stream: %v (status %d)", err, response.StatusCode)
		}
		t.Fatalf("dial stream: %v", err)
	}
	t.Cleanup(func() { _ = connection.CloseNow() })
	if response == nil || response.StatusCode != http.StatusSwitchingProtocols || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("stream handshake response=%v, want 101 with closed cache/content headers", response)
	}

	// An endpoint that takes offers here may never poll.
	if named := response.Header.Get("BrewMDM-Output-Categories"); named != "failure-missing-bottle" {
		t.Fatalf("named categories = %q", named)
	}

	messageType, raw, err := connection.Read(ctx)
	if err != nil {
		t.Fatalf("read stream offer: %v", err)
	}
	want, err := json.Marshal(offer)
	if err != nil {
		t.Fatal(err)
	}
	if messageType != websocket.MessageText || !bytes.Equal(raw, want) {
		t.Fatalf("stream frame type=%v body=%q, want text %q", messageType, raw, want)
	}
}

func TestStreamWaitsForAnOffer(t *testing.T) {
	offer := validOffer(t)
	var calls atomic.Int64
	service := serviceStub{next: func(context.Context, command.DeviceBinding) (protocol.OperationOfferV1, error) {
		if calls.Add(1) == 1 {
			return protocol.OperationOfferV1{}, command.ErrNotFound
		}
		return offer, nil
	}, ack: func(context.Context, command.DeviceBinding, protocol.OperationAcknowledgementRequestV1) (protocol.OperationAcknowledgementReceiptV1, error) {
		return protocol.OperationAcknowledgementReceiptV1{}, command.ErrUnavailable
	}}
	router := chi.NewRouter()
	var waits atomic.Int64
	if err := Mount(router, Config{Resolver: activeResolver(), Service: service, TrustDevice: func(context.Context, string) {}, Waiter: waiterFunc(func(ctx context.Context, _ time.Duration) error {
		if waits.Add(1) == 1 {
			return nil
		}
		<-ctx.Done()
		return ctx.Err()
	})}); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	header := http.Header{"Authorization": []string{testBearer()}}
	connection, response, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http")+"/agent/v1/operations/stream", &websocket.DialOptions{HTTPHeader: header})
	if response != nil && response.Body != nil {
		defer func() { _ = response.Body.Close() }()
	}
	if err != nil {
		t.Fatalf("dial stream: %v", err)
	}
	t.Cleanup(func() { _ = connection.CloseNow() })
	_, raw, err := connection.Read(ctx)
	if err != nil {
		t.Fatalf("read eventual stream offer: %v", err)
	}
	want, err := json.Marshal(offer)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, want) || calls.Load() != 2 || waits.Load() < 1 {
		t.Fatalf("body=%q calls=%d waits=%d, want %q after waiting", raw, calls.Load(), waits.Load(), want)
	}
}

func TestStreamRevalidatesAuthorityBeforeSelectingAnOffer(t *testing.T) {
	var resolverCalls atomic.Int64
	resolver := resolverFunc(func(context.Context, endpoint.SessionTokenDigest) (command.DeviceBinding, error) {
		if resolverCalls.Add(1) == 1 {
			return command.DeviceBinding{EndpointID: testEndpoint, KeyID: testKey, SessionID: testSession}, nil
		}
		return command.DeviceBinding{}, ErrUnauthorized
	})
	var offerCalls atomic.Int64
	service := serviceStub{next: func(context.Context, command.DeviceBinding) (protocol.OperationOfferV1, error) {
		offerCalls.Add(1)
		return validOffer(t), nil
	}, ack: func(context.Context, command.DeviceBinding, protocol.OperationAcknowledgementRequestV1) (protocol.OperationAcknowledgementReceiptV1, error) {
		return protocol.OperationAcknowledgementReceiptV1{}, command.ErrUnavailable
	}}
	router := chi.NewRouter()
	if err := Mount(router, Config{Resolver: resolver, Service: service, TrustDevice: func(context.Context, string) {}}); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	connection, response, err := websocket.Dial(
		ctx,
		"ws"+strings.TrimPrefix(server.URL, "http")+"/agent/v1/operations/stream",
		&websocket.DialOptions{HTTPHeader: http.Header{"Authorization": []string{testBearer()}}},
	)
	if response != nil && response.Body != nil {
		defer func() { _ = response.Body.Close() }()
	}
	if err != nil {
		t.Fatalf("dial stream: %v", err)
	}
	t.Cleanup(func() { _ = connection.CloseNow() })
	if _, raw, err := connection.Read(ctx); err == nil {
		t.Fatalf("revoked session received offer %q", raw)
	}
	if resolverCalls.Load() < 2 || offerCalls.Load() != 0 {
		t.Fatalf("resolver calls=%d offer calls=%d, want revalidation before selection", resolverCalls.Load(), offerCalls.Load())
	}
}

func TestStreamDoesNotRepeatTheSameOfferOnOneConnection(t *testing.T) {
	offer := validOffer(t)
	service := serviceStub{next: func(context.Context, command.DeviceBinding) (protocol.OperationOfferV1, error) {
		return offer, nil
	}, ack: func(context.Context, command.DeviceBinding, protocol.OperationAcknowledgementRequestV1) (protocol.OperationAcknowledgementReceiptV1, error) {
		return protocol.OperationAcknowledgementReceiptV1{}, command.ErrUnavailable
	}}
	router := chi.NewRouter()
	secondWait := make(chan struct{})
	var waits atomic.Int64
	if err := Mount(router, Config{Resolver: activeResolver(), Service: service, TrustDevice: func(context.Context, string) {}, Waiter: waiterFunc(func(ctx context.Context, _ time.Duration) error {
		if waits.Add(1) == 1 {
			return nil
		}
		close(secondWait)
		<-ctx.Done()
		return ctx.Err()
	})}); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	header := http.Header{"Authorization": []string{testBearer()}}
	connection, response, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http")+"/agent/v1/operations/stream", &websocket.DialOptions{HTTPHeader: header})
	if response != nil && response.Body != nil {
		defer func() { _ = response.Body.Close() }()
	}
	if err != nil {
		t.Fatalf("dial stream: %v", err)
	}
	t.Cleanup(func() { _ = connection.CloseNow() })
	if _, _, err := connection.Read(ctx); err != nil {
		t.Fatalf("read first stream offer: %v", err)
	}
	<-secondWait

	duplicateContext, duplicateCancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer duplicateCancel()
	if _, raw, err := connection.Read(duplicateContext); err == nil {
		t.Fatalf("same connection repeated canonical offer: %q", raw)
	}
}

func TestStreamRejectsForbiddenRequestFraming(t *testing.T) {
	for _, name := range []string{"Content-Type", "Content-Encoding", "Idempotency-Key"} {
		t.Run(name, func(t *testing.T) {
			router := chi.NewRouter()
			if err := Mount(router, testConfig(serviceStub{next: func(context.Context, command.DeviceBinding) (protocol.OperationOfferV1, error) {
				return validOffer(t), nil
			}, ack: func(context.Context, command.DeviceBinding, protocol.OperationAcknowledgementRequestV1) (protocol.OperationAcknowledgementReceiptV1, error) {
				return protocol.OperationAcknowledgementReceiptV1{}, command.ErrUnavailable
			}})); err != nil {
				t.Fatal(err)
			}
			server := httptest.NewServer(router)
			t.Cleanup(server.Close)

			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			header := http.Header{"Authorization": []string{testBearer()}, name: []string{"forbidden"}}
			connection, response, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http")+"/agent/v1/operations/stream", &websocket.DialOptions{HTTPHeader: header})
			if response != nil && response.Body != nil {
				defer func() { _ = response.Body.Close() }()
			}
			if connection != nil {
				_ = connection.CloseNow()
			}
			if err == nil || response == nil || response.StatusCode != http.StatusBadRequest {
				status := 0
				if response != nil {
					status = response.StatusCode
				}
				t.Fatalf("dial err=%v status=%d, want HTTP 400 before upgrade", err, status)
			}
		})
	}
}

func TestStreamRejectsQueryBeforeUpgrade(t *testing.T) {
	router := chi.NewRouter()
	if err := Mount(router, testConfig(serviceStub{next: func(context.Context, command.DeviceBinding) (protocol.OperationOfferV1, error) {
		return validOffer(t), nil
	}, ack: func(context.Context, command.DeviceBinding, protocol.OperationAcknowledgementRequestV1) (protocol.OperationAcknowledgementReceiptV1, error) {
		return protocol.OperationAcknowledgementReceiptV1{}, command.ErrUnavailable
	}})); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	header := http.Header{"Authorization": []string{testBearer()}}
	connection, response, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http")+"/agent/v1/operations/stream?cursor=forbidden", &websocket.DialOptions{HTTPHeader: header})
	if response != nil && response.Body != nil {
		defer func() { _ = response.Body.Close() }()
	}
	if connection != nil {
		_ = connection.CloseNow()
	}
	if err == nil || response == nil || response.StatusCode != http.StatusBadRequest {
		status := 0
		if response != nil {
			status = response.StatusCode
		}
		t.Fatalf("dial err=%v status=%d, want HTTP 400 before upgrade", err, status)
	}
}

func TestPollWaitsForOfferAndReturnsNoContent(t *testing.T) {
	for _, tc := range []struct {
		name string
		next []error
		want int
	}{{"appears", []error{command.ErrNotFound, nil}, http.StatusOK}, {"empty", []error{command.ErrNotFound, command.ErrNotFound, command.ErrNotFound, command.ErrNotFound, command.ErrNotFound, command.ErrNotFound}, http.StatusNoContent}, {"unavailable", []error{command.ErrUnavailable}, http.StatusServiceUnavailable}} {
		t.Run(tc.name, func(t *testing.T) {
			index := 0
			service := serviceStub{next: func(context.Context, command.DeviceBinding) (protocol.OperationOfferV1, error) {
				err := tc.next[index]
				index++
				if err != nil {
					return protocol.OperationOfferV1{}, err
				}
				return validOffer(t), nil
			}, ack: func(context.Context, command.DeviceBinding, protocol.OperationAcknowledgementRequestV1) (protocol.OperationAcknowledgementReceiptV1, error) {
				return protocol.OperationAcknowledgementReceiptV1{}, command.ErrUnavailable
			}}
			router := chi.NewRouter()
			waits := 0
			if err := Mount(router, Config{Resolver: activeResolver(), Service: service, TrustDevice: func(context.Context, string) {}, Waiter: waiterFunc(func(context.Context, time.Duration) error { waits++; return nil })}); err != nil {
				t.Fatal(err)
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, pollRequest(http.NoBody))
			if response.Code != tc.want || (tc.name == "appears" && waits != 1) {
				t.Fatalf("status=%d waits=%d", response.Code, waits)
			}
		})
	}
}

func TestPollRevalidatesAuthorityAfterWaitingBeforeSelectingAnOffer(t *testing.T) {
	var resolverCalls atomic.Int64
	resolver := resolverFunc(func(context.Context, endpoint.SessionTokenDigest) (command.DeviceBinding, error) {
		if resolverCalls.Add(1) == 1 {
			return command.DeviceBinding{EndpointID: testEndpoint, KeyID: testKey, SessionID: testSession}, nil
		}
		return command.DeviceBinding{}, ErrUnauthorized
	})
	var offerCalls atomic.Int64
	service := serviceStub{next: func(context.Context, command.DeviceBinding) (protocol.OperationOfferV1, error) {
		if offerCalls.Add(1) == 1 {
			return protocol.OperationOfferV1{}, command.ErrNotFound
		}
		return validOffer(t), nil
	}, ack: func(context.Context, command.DeviceBinding, protocol.OperationAcknowledgementRequestV1) (protocol.OperationAcknowledgementReceiptV1, error) {
		return protocol.OperationAcknowledgementReceiptV1{}, command.ErrUnavailable
	}}
	router := chi.NewRouter()
	if err := Mount(router, Config{
		Resolver:    resolver,
		Service:     service,
		TrustDevice: func(context.Context, string) {},
		Waiter:      waiterFunc(func(context.Context, time.Duration) error { return nil }),
	}); err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, pollRequest(http.NoBody))
	if response.Code != http.StatusUnauthorized || resolverCalls.Load() != 2 || offerCalls.Load() != 1 {
		t.Fatalf("status=%d resolver calls=%d offer calls=%d, want 401 before second selection", response.Code, resolverCalls.Load(), offerCalls.Load())
	}
}

func TestPollUsesProtocolRecoveryDurations(t *testing.T) {
	var durations []time.Duration
	router := chi.NewRouter()
	_ = Mount(router, Config{Resolver: activeResolver(), Service: unavailableService(), TrustDevice: func(context.Context, string) {}, Waiter: waiterFunc(func(_ context.Context, d time.Duration) error { durations = append(durations, d); return nil })})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, pollRequest(http.NoBody))
	var total time.Duration
	for _, d := range durations {
		if d != time.Duration(protocol.OperationTransportRecoveryPollSeconds)*time.Second {
			t.Fatalf("step=%v", d)
		}
		total += d
	}
	if response.Code != http.StatusNoContent || total != time.Duration(protocol.OperationTransportLongPollWaitSeconds)*time.Second {
		t.Fatalf("status=%d total=%v", response.Code, total)
	}
}

func TestAcknowledgementStrictPathAndErrors(t *testing.T) {
	input := validAcknowledgement(t)
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name       string
		path       string
		body       []byte
		serviceErr error
		want       int
	}{{"path", testOperation, raw, nil, http.StatusOK}, {"mismatch", "66666666-6666-4666-8666-666666666666", raw, nil, http.StatusBadRequest}, {"malformed", testOperation, []byte(`{"x":true}`), nil, http.StatusBadRequest}, {"conflict", testOperation, raw, command.ErrConflict, http.StatusConflict}, {"unavailable", testOperation, raw, command.ErrUnavailable, http.StatusServiceUnavailable}} {
		t.Run(tc.name, func(t *testing.T) {
			service := serviceStub{next: func(context.Context, command.DeviceBinding) (protocol.OperationOfferV1, error) {
				return protocol.OperationOfferV1{}, command.ErrNotFound
			}, ack: func(context.Context, command.DeviceBinding, protocol.OperationAcknowledgementRequestV1) (protocol.OperationAcknowledgementReceiptV1, error) {
				if tc.serviceErr != nil {
					return protocol.OperationAcknowledgementReceiptV1{}, tc.serviceErr
				}
				return validAcknowledgementReceipt(input), nil
			}}
			router := chi.NewRouter()
			if err := Mount(router, testConfig(service)); err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest(http.MethodPost, "/agent/v1/operations/"+tc.path+"/acknowledgements", bytes.NewReader(tc.body))
			request.Header.Set("Authorization", testBearer())
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != tc.want {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.Bytes())
			}
		})
	}
}

func TestAcknowledgementRejectsOversizeBeforeService(t *testing.T) {
	service := unavailableService()
	router := chi.NewRouter()
	if err := Mount(router, testConfig(service)); err != nil {
		t.Fatal(err)
	}
	maximum := commandMessageLimit()
	if maximum >= uint64(math.MaxInt) {
		t.Skip("message limit cannot be represented as an int")
	}
	body := make([]byte, maximum+1)
	for index := range body {
		body[index] = 'a'
	}
	request := httptest.NewRequest(http.MethodPost, "/agent/v1/operations/"+testOperation+"/acknowledgements", bytes.NewReader(body))
	request.Header.Set("Authorization", testBearer())
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status=%d", response.Code)
	}
}

func TestFailureStrictPathErrorsAndReceiptCorrelation(t *testing.T) {
	input := validFailure(t)
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name       string
		path       string
		body       []byte
		serviceErr error
		want       int
	}{
		{"path", testOperation, raw, nil, http.StatusOK},
		{"mismatch", "66666666-6666-4666-8666-666666666666", raw, nil, http.StatusBadRequest},
		{"malformed", testOperation, []byte(`{"x":true}`), nil, http.StatusBadRequest},
		{"opaque-authority", testOperation, raw, command.ErrUnauthorized, http.StatusUnauthorized},
		{"conflict", testOperation, raw, command.ErrConflict, http.StatusConflict},
		{"unavailable", testOperation, raw, command.ErrUnavailable, http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			service := unavailableService()
			service.failure = func(_ context.Context, _ command.DeviceBinding, value protocol.OperationFailureRequestV1) (protocol.OperationFailureReceiptV1, error) {
				if tc.serviceErr != nil {
					return protocol.OperationFailureReceiptV1{}, tc.serviceErr
				}
				return validFailureReceipt(value), nil
			}
			router := chi.NewRouter()
			if err := Mount(router, testConfig(service)); err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest(http.MethodPost, "/agent/v1/operations/"+tc.path+"/failures", bytes.NewReader(tc.body))
			request.Header.Set("Authorization", testBearer())
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != tc.want {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.Bytes())
			}
		})
	}
	bad := validFailureReceipt(input)
	bad.FailureReason = "authoritative-state-unavailable"
	if validReceipt(input, bad) {
		t.Fatal("failure receipt with mismatched reason accepted")
	}
}

func TestReceiptCorrelationFailsClosed(t *testing.T) {
	ack := validAcknowledgement(t)
	receipt := validAcknowledgementReceipt(ack)
	if !validReceipt(ack, receipt) {
		t.Fatal("valid acknowledgement receipt rejected")
	}
	receipt.JournalDigest = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, sha256.Size))
	if validReceipt(ack, receipt) {
		t.Fatal("mismatched journal receipt accepted")
	}
	start := protocol.OperationStartRequestV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationStartRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: testOperation, DeliveryAttemptID: testAttempt, OfferDigest: ack.OfferDigest, JournalDigest: ack.JournalDigest, PolicyIdentity: protocol.PolicyIdentityV1{EffectiveRevision: 1, AuthenticatedEnvelopeDigest: ack.OfferDigest}, PreStateDigest: ack.OfferDigest, RequestedAt: 1}
	startReceipt := protocol.OperationStartReceiptV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationStartReceiptV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: testOperation, DeliveryAttemptID: testAttempt, OfferDigest: ack.OfferDigest, State: "running", PolicyIdentity: start.PolicyIdentity, AcceptedAt: 2}
	if !validReceipt(start, startReceipt) {
		t.Fatal("valid start receipt rejected")
	}
	startReceipt.PolicyIdentity.EffectiveRevision++
	if validReceipt(start, startReceipt) {
		t.Fatal("mismatched policy receipt accepted")
	}
}

func TestStartChunkAndResultRoutesCorrelateReceipts(t *testing.T) {
	digest := base64.RawURLEncoding.EncodeToString(make([]byte, sha256.Size))
	policy := protocol.PolicyIdentityV1{EffectiveRevision: 1, AuthenticatedEnvelopeDigest: digest}
	start := protocol.OperationStartRequestV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationStartRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: testOperation, DeliveryAttemptID: testAttempt, OfferDigest: digest, JournalDigest: digest, PolicyIdentity: policy, PreStateDigest: digest, RequestedAt: 1}
	summaryJSON, _ := json.Marshal(protocol.OperationOutputSummaryV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationOutputSummaryV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, StdoutCategories: []string{}, StderrCategories: []string{}, Termination: "succeeded"})
	var summaryObject any
	_ = json.Unmarshal(summaryJSON, &summaryObject)
	canonicalSummary, _ := json.Marshal(summaryObject)
	chunk := protocol.OperationOutputChunkV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationOutputChunkV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: testOperation, DeliveryAttemptID: testAttempt, OfferDigest: digest, Ordinal: 0, PayloadDigest: protocol.EncodeOperationDigestV1(sha256.Sum256(canonicalSummary)), Payload: base64.RawURLEncoding.EncodeToString(canonicalSummary)}
	manifest := protocol.OperationOutputManifestV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationOutputManifestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, Disposition: "not-captured", ChunkDigests: []string{}, AggregateDigest: protocol.EncodeOperationDigestV1(sha256.Sum256(nil)), RedactedBytes: 0, Truncated: false}
	result := protocol.OperationResultV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationResultV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: testOperation, DeliveryAttemptID: testAttempt, OfferDigest: digest, JournalDigest: digest, ContainmentReportDigest: digest, OutputManifest: manifest, CompletedAt: 2}
	md, _ := protocol.HashOperationV1(manifest)
	service := unavailableService()
	service.start = func(_ context.Context, _ command.DeviceBinding, v protocol.OperationStartRequestV1) (protocol.OperationStartReceiptV1, error) {
		return protocol.OperationStartReceiptV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationStartReceiptV1SchemaID, ProtocolVersion: 1}, OperationID: v.OperationID, DeliveryAttemptID: v.DeliveryAttemptID, OfferDigest: v.OfferDigest, State: "running", PolicyIdentity: v.PolicyIdentity, AcceptedAt: 2}, nil
	}
	service.chunk = func(_ context.Context, _ command.DeviceBinding, v protocol.OperationOutputChunkV1) (protocol.OperationOutputChunkReceiptV1, error) {
		return protocol.OperationOutputChunkReceiptV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationOutputChunkReceiptV1SchemaID, ProtocolVersion: 1}, OperationID: v.OperationID, DeliveryAttemptID: v.DeliveryAttemptID, OfferDigest: v.OfferDigest, Ordinal: v.Ordinal, PayloadDigest: v.PayloadDigest, AcceptedAt: 2}, nil
	}
	service.result = func(_ context.Context, _ command.DeviceBinding, v protocol.OperationResultV1) (protocol.OperationResultReceiptV1, error) {
		return protocol.OperationResultReceiptV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationResultReceiptV1SchemaID, ProtocolVersion: 1}, OperationID: v.OperationID, DeliveryAttemptID: v.DeliveryAttemptID, OfferDigest: v.OfferDigest, ContainmentReportDigest: v.ContainmentReportDigest, OutputManifestDigest: protocol.EncodeOperationDigestV1(md), TargetState: "succeeded", AcceptedAt: 3}, nil
	}
	for _, tc := range []struct {
		suffix string
		value  any
	}{{"starts", start}, {"output-chunks", chunk}, {"results", result}} {
		raw, _ := json.Marshal(tc.value)
		router := chi.NewRouter()
		_ = Mount(router, testConfig(service))
		req := httptest.NewRequest(http.MethodPost, "/agent/v1/operations/"+testOperation+"/"+tc.suffix, bytes.NewReader(raw))
		req.Header.Set("Authorization", testBearer())
		req.Header.Set("Content-Type", "application/json")
		res := httptest.NewRecorder()
		router.ServeHTTP(res, req)
		if res.Code != http.StatusOK {
			t.Fatalf("%s status=%d body=%s", tc.suffix, res.Code, res.Body.String())
		}
	}
}

func TestTapOfferCrossesOperationTransportAndResultReplaysAtTapCoordinator(t *testing.T) {
	offer := validTapOffer(t)
	manifest := protocol.OperationOutputManifestV1{
		OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationOutputManifestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
		Disposition:     "not-captured", ChunkDigests: []string{}, AggregateDigest: protocol.EncodeOperationDigestV1(sha256.Sum256(nil)),
	}
	result := protocol.OperationResultV1{
		OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationResultV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
		OperationID:     offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest,
		JournalDigest: offer.RequestDigest, ContainmentReportDigest: offer.RequestDigest, OutputManifest: manifest, CompletedAt: 2,
	}
	manifestDigest, err := protocol.HashOperationV1(manifest)
	if err != nil {
		t.Fatal(err)
	}
	conflicting := result
	conflicting.CompletedAt++
	var nextCalls, resultCalls int
	tapService := tapServiceStub{
		next: func(_ context.Context, binding tap.DeviceBinding) (protocol.TapOperationOfferV1, error) {
			nextCalls++
			if binding.EndpointID != testEndpoint || binding.KeyID != testKey || binding.SessionID != testSession {
				t.Fatalf("tap coordinator binding=%+v", binding)
			}
			return offer, nil
		},
		result: func(_ context.Context, binding tap.DeviceBinding, input protocol.OperationResultV1) (protocol.OperationResultReceiptV1, error) {
			resultCalls++
			if binding.EndpointID != testEndpoint {
				t.Fatalf("tap coordinator binding=%+v", binding)
			}
			if reflect.DeepEqual(input, conflicting) {
				return protocol.OperationResultReceiptV1{}, tap.ErrConflict
			}
			if !reflect.DeepEqual(input, result) {
				t.Fatalf("tap coordinator result=%+v", input)
			}
			return protocol.OperationResultReceiptV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationResultReceiptV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: input.OperationID, DeliveryAttemptID: input.DeliveryAttemptID, OfferDigest: input.OfferDigest, ContainmentReportDigest: input.ContainmentReportDigest, OutputManifestDigest: protocol.EncodeOperationDigestV1(manifestDigest), TargetState: "succeeded", AcceptedAt: 3}, nil
		},
	}
	router := chi.NewRouter()
	commands := unavailableService()
	commands.result = func(context.Context, command.DeviceBinding, protocol.OperationResultV1) (protocol.OperationResultReceiptV1, error) {
		return protocol.OperationResultReceiptV1{}, command.ErrNotFound
	}
	if err := Mount(router, Config{Resolver: activeResolver(), Service: commands, Taps: tapService, TrustDevice: func(context.Context, string) {}, Waiter: waiterFunc(func(context.Context, time.Duration) error { return nil })}); err != nil {
		t.Fatal(err)
	}
	poll := httptest.NewRecorder()
	router.ServeHTTP(poll, pollRequest(http.NoBody))
	if poll.Code != http.StatusOK || nextCalls != 1 {
		t.Fatalf("tap offer status=%d nextCalls=%d body=%s", poll.Code, nextCalls, poll.Body.String())
	}
	decoded, err := protocol.DecodeTapOperationOfferV1(poll.Body.Bytes())
	if err != nil || decoded != offer {
		t.Fatalf("tap offer=%+v err=%v", decoded, err)
	}
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	for replay := 0; replay < 2; replay++ {
		request := httptest.NewRequest(http.MethodPost, "/agent/v1/operations/"+offer.OperationID+"/results", bytes.NewReader(raw))
		request.Header.Set("Authorization", testBearer())
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("tap result replay=%d status=%d body=%s", replay, response.Code, response.Body.String())
		}
	}
	if resultCalls != 2 {
		t.Fatalf("tap coordinator result calls=%d", resultCalls)
	}
	raw, err = json.Marshal(conflicting)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/agent/v1/operations/"+offer.OperationID+"/results", bytes.NewReader(raw))
	request.Header.Set("Authorization", testBearer())
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusConflict {
		t.Fatalf("unequal tap result status=%d body=%s", response.Code, response.Body.String())
	}
}

// Regression: command authority denial is terminal. A tap coordinator must
// never turn it into a successful acknowledgement, start, result, or failure
// receipt, because that would let an unlaunched route report a target state the
// production command store rejected.
func TestTapIngressDoesNotFallThroughAfterCommandUnauthorized(t *testing.T) {
	digest := base64.RawURLEncoding.EncodeToString(make([]byte, sha256.Size))
	ack := validAcknowledgement(t)
	start := protocol.OperationStartRequestV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationStartRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: testOperation, DeliveryAttemptID: testAttempt, OfferDigest: digest, JournalDigest: digest, PolicyIdentity: protocol.PolicyIdentityV1{EffectiveRevision: 1, AuthenticatedEnvelopeDigest: digest}, PreStateDigest: digest, RequestedAt: 1}
	manifest := protocol.OperationOutputManifestV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationOutputManifestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, Disposition: "not-captured", ChunkDigests: []string{}, AggregateDigest: protocol.EncodeOperationDigestV1(sha256.Sum256(nil))}
	result := protocol.OperationResultV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationResultV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: testOperation, DeliveryAttemptID: testAttempt, OfferDigest: digest, JournalDigest: digest, ContainmentReportDigest: digest, OutputManifest: manifest, CompletedAt: 1}
	failure := validFailure(t)
	manifestDigest, err := protocol.HashOperationV1(manifest)
	if err != nil {
		t.Fatal(err)
	}
	commands := unavailableService()
	commands.ack = func(context.Context, command.DeviceBinding, protocol.OperationAcknowledgementRequestV1) (protocol.OperationAcknowledgementReceiptV1, error) {
		return protocol.OperationAcknowledgementReceiptV1{}, command.ErrUnauthorized
	}
	commands.start = func(context.Context, command.DeviceBinding, protocol.OperationStartRequestV1) (protocol.OperationStartReceiptV1, error) {
		return protocol.OperationStartReceiptV1{}, command.ErrUnauthorized
	}
	commands.result = func(context.Context, command.DeviceBinding, protocol.OperationResultV1) (protocol.OperationResultReceiptV1, error) {
		return protocol.OperationResultReceiptV1{}, command.ErrUnauthorized
	}
	commands.failure = func(context.Context, command.DeviceBinding, protocol.OperationFailureRequestV1) (protocol.OperationFailureReceiptV1, error) {
		return protocol.OperationFailureReceiptV1{}, command.ErrUnauthorized
	}
	var acknowledgements, starts, results, failures int
	taps := tapServiceStub{
		ack: func(_ context.Context, _ tap.DeviceBinding, input protocol.OperationAcknowledgementRequestV1) (protocol.OperationAcknowledgementReceiptV1, error) {
			acknowledgements++
			return validAcknowledgementReceipt(input), nil
		},
		start: func(_ context.Context, _ tap.DeviceBinding, input protocol.OperationStartRequestV1) (protocol.OperationStartReceiptV1, error) {
			starts++
			return protocol.OperationStartReceiptV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationStartReceiptV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: input.OperationID, DeliveryAttemptID: input.DeliveryAttemptID, OfferDigest: input.OfferDigest, State: "running", PolicyIdentity: input.PolicyIdentity, AcceptedAt: 2}, nil
		},
		result: func(_ context.Context, _ tap.DeviceBinding, input protocol.OperationResultV1) (protocol.OperationResultReceiptV1, error) {
			results++
			return protocol.OperationResultReceiptV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationResultReceiptV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: input.OperationID, DeliveryAttemptID: input.DeliveryAttemptID, OfferDigest: input.OfferDigest, ContainmentReportDigest: input.ContainmentReportDigest, OutputManifestDigest: protocol.EncodeOperationDigestV1(manifestDigest), TargetState: "succeeded", AcceptedAt: 2}, nil
		},
		failure: func(_ context.Context, _ tap.DeviceBinding, input protocol.OperationFailureRequestV1) (protocol.OperationFailureReceiptV1, error) {
			failures++
			return validFailureReceipt(input), nil
		},
	}
	router := chi.NewRouter()
	if err := Mount(router, Config{Resolver: activeResolver(), Service: commands, Taps: taps, TrustDevice: func(context.Context, string) {}}); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		suffix string
		input  any
	}{{"acknowledgements", ack}, {"starts", start}, {"results", result}, {"failures", failure}} {
		raw, err := json.Marshal(test.input)
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodPost, "/agent/v1/operations/"+testOperation+"/"+test.suffix, bytes.NewReader(raw))
		request.Header.Set("Authorization", testBearer())
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusUnauthorized {
			t.Fatalf("tap %s status=%d body=%s, want %d", test.suffix, response.Code, response.Body.String(), http.StatusUnauthorized)
		}
	}
	if acknowledgements != 0 || starts != 0 || results != 0 || failures != 0 {
		t.Fatalf("tap calls acknowledgements=%d starts=%d results=%d failures=%d", acknowledgements, starts, results, failures)
	}
}

func TestChunkAndResultReceiptMismatchFailsClosed(t *testing.T) {
	digest := base64.RawURLEncoding.EncodeToString(make([]byte, sha256.Size))
	chunk := protocol.OperationOutputChunkV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationOutputChunkV1SchemaID, ProtocolVersion: 1}, OperationID: testOperation, DeliveryAttemptID: testAttempt, OfferDigest: digest, Ordinal: 0, PayloadDigest: digest, Payload: ""}
	cr := protocol.OperationOutputChunkReceiptV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationOutputChunkReceiptV1SchemaID, ProtocolVersion: 1}, OperationID: testOperation, DeliveryAttemptID: testAttempt, OfferDigest: digest, Ordinal: 1, PayloadDigest: digest, AcceptedAt: 1}
	if validReceipt(chunk, cr) {
		t.Fatal("ordinal mismatch accepted")
	}
	cr.Ordinal = 0
	cr.PayloadDigest = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, sha256.Size))
	if validReceipt(chunk, cr) {
		t.Fatal("payload mismatch accepted")
	}
	manifest := protocol.OperationOutputManifestV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationOutputManifestV1SchemaID, ProtocolVersion: 1}, Disposition: "not-captured", ChunkDigests: []string{}, AggregateDigest: protocol.EncodeOperationDigestV1(sha256.Sum256(nil))}
	result := protocol.OperationResultV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationResultV1SchemaID, ProtocolVersion: 1}, OperationID: testOperation, DeliveryAttemptID: testAttempt, OfferDigest: digest, JournalDigest: digest, ContainmentReportDigest: digest, OutputManifest: manifest, CompletedAt: 1}
	rr := protocol.OperationResultReceiptV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationResultReceiptV1SchemaID, ProtocolVersion: 1}, OperationID: testOperation, DeliveryAttemptID: testAttempt, OfferDigest: digest, ContainmentReportDigest: digest, OutputManifestDigest: digest, TargetState: "succeeded", AcceptedAt: 2}
	if validReceipt(result, rr) {
		t.Fatal("manifest mismatch accepted")
	}
	rr.ContainmentReportDigest = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, sha256.Size))
	if validReceipt(result, rr) {
		t.Fatal("report mismatch accepted")
	}
}

func testConfig(service Service) Config {
	return Config{Resolver: activeResolver(), Service: service, TrustDevice: func(context.Context, string) {}, Waiter: waiterFunc(func(context.Context, time.Duration) error { return nil })}
}
func activeResolver() AuthorityResolver {
	return resolverFunc(func(context.Context, endpoint.SessionTokenDigest) (command.DeviceBinding, error) {
		return command.DeviceBinding{EndpointID: testEndpoint, KeyID: testKey, SessionID: testSession}, nil
	})
}
func unavailableService() serviceStub {
	return serviceStub{next: func(context.Context, command.DeviceBinding) (protocol.OperationOfferV1, error) {
		return protocol.OperationOfferV1{}, command.ErrNotFound
	}, ack: func(context.Context, command.DeviceBinding, protocol.OperationAcknowledgementRequestV1) (protocol.OperationAcknowledgementReceiptV1, error) {
		return protocol.OperationAcknowledgementReceiptV1{}, command.ErrUnavailable
	}}
}
func pollRequest(body io.Reader) *http.Request {
	request := httptest.NewRequest(http.MethodPost, "/agent/v1/operations/poll", body)
	request.Header.Set("Authorization", testBearer())
	return request
}
func testBearer() string {
	return "Bearer " + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, int(deviceauthv2.DeviceAuthenticationV2CredentialBytes)))
}
func validOffer(t *testing.T) protocol.OperationOfferV1 {
	t.Helper()
	digest := base64.RawURLEncoding.EncodeToString(make([]byte, sha256.Size))
	value, err := protocol.BuildOperationOfferV1(protocol.OperationOfferDraftV1{OperationID: testOperation, DeliveryAttemptID: testAttempt, RequestDigest: digest, TargetBinding: protocol.TargetBindingV1{EndpointID: testEndpoint, DeviceKeyID: testKey, DeviceKeyFingerprint: digest, AuthorityVersion: 1}, Operation: "install", Target: protocol.HomebrewPackageReferenceV1{Kind: "formula", Identity: "homebrew/core/sl"}, PolicyIdentity: protocol.PolicyIdentityV1{EffectiveRevision: 1, AuthenticatedEnvelopeDigest: digest}, OfferedAt: 1, LeaseExpiresAt: 2})
	if err != nil {
		t.Fatal(err)
	}
	return value
}
func validTapOffer(t *testing.T) protocol.TapOperationOfferV1 {
	t.Helper()
	digest := base64.RawURLEncoding.EncodeToString(make([]byte, sha256.Size))
	value, err := protocol.BuildTapOperationOfferV1(protocol.TapOperationOfferDraftV1{
		OperationID: testOperation, DeliveryAttemptID: testAttempt, RequestDigest: digest,
		TargetBinding:  protocol.TargetBindingV1{EndpointID: testEndpoint, DeviceKeyID: testKey, DeviceKeyFingerprint: digest, AuthorityVersion: 1},
		Tap:            protocol.TapOperationV1{Name: "homebrew/core", GitRemoteURL: "https://github.com/Homebrew/homebrew-core", ConnectionTrust: protocol.TapConnectionTrustV1SystemPKISameOrigin, CredentialHandoff: protocol.TapCredentialHandoffV1None},
		PolicyIdentity: protocol.PolicyIdentityV1{EffectiveRevision: 1, AuthenticatedEnvelopeDigest: digest}, OfferedAt: 1, LeaseExpiresAt: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	return value
}
func validAcknowledgement(t *testing.T) protocol.OperationAcknowledgementRequestV1 {
	t.Helper()
	digest := base64.RawURLEncoding.EncodeToString(make([]byte, sha256.Size))
	value := protocol.OperationAcknowledgementRequestV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationAcknowledgementRequestV1SchemaID, ProtocolVersion: 1}, OperationID: testOperation, DeliveryAttemptID: testAttempt, OfferDigest: digest, JournalDigest: digest, AcknowledgedAt: 1}
	if _, err := protocol.BuildOperationBytesV1(value); err != nil {
		t.Fatal(err)
	}
	return value
}
func validAcknowledgementReceipt(input protocol.OperationAcknowledgementRequestV1) protocol.OperationAcknowledgementReceiptV1 {
	return protocol.OperationAcknowledgementReceiptV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationAcknowledgementReceiptV1SchemaID, ProtocolVersion: 1}, OperationID: input.OperationID, DeliveryAttemptID: input.DeliveryAttemptID, OfferDigest: input.OfferDigest, JournalDigest: input.JournalDigest, State: "acknowledged", AcceptedAt: 2}
}
func validFailure(t *testing.T) protocol.OperationFailureRequestV1 {
	t.Helper()
	digest := base64.RawURLEncoding.EncodeToString(make([]byte, sha256.Size))
	value := protocol.OperationFailureRequestV1{
		OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationFailureRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
		OperationID:     testOperation, DeliveryAttemptID: testAttempt, OfferDigest: digest, JournalDigest: digest,
		Stage: "prelaunch", FailureReason: "policy-changed", FailedAt: 1,
	}
	if _, err := protocol.BuildOperationBytesV1(value); err != nil {
		t.Fatal(err)
	}
	return value
}
func validFailureReceipt(input protocol.OperationFailureRequestV1) protocol.OperationFailureReceiptV1 {
	return protocol.OperationFailureReceiptV1{
		OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationFailureReceiptV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
		OperationID:     input.OperationID, DeliveryAttemptID: input.DeliveryAttemptID, OfferDigest: input.OfferDigest,
		JournalDigest: input.JournalDigest, Stage: input.Stage, FailureReason: input.FailureReason,
		TargetState: "failed", AcceptedAt: 2,
	}
}

type readTrap struct{ read bool }

func (value *readTrap) Read([]byte) (int, error) {
	value.read = true
	return 0, errors.New("body read")
}
func (value *readTrap) Close() error { return nil }

// probingResolver is an authority resolver that also implements OfferProbe.
type probingResolver struct {
	AuthorityResolver
	pending func(context.Context, command.DeviceBinding) (bool, error)
}

func (p probingResolver) HasPendingOffer(ctx context.Context, binding command.DeviceBinding) (bool, error) {
	return p.pending(ctx, binding)
}

func notFoundService(calls *atomic.Int64) serviceStub {
	return serviceStub{next: func(context.Context, command.DeviceBinding) (protocol.OperationOfferV1, error) {
		calls.Add(1)
		return protocol.OperationOfferV1{}, command.ErrNotFound
	}, ack: func(context.Context, command.DeviceBinding, protocol.OperationAcknowledgementRequestV1) (protocol.OperationAcknowledgementReceiptV1, error) {
		return protocol.OperationAcknowledgementReceiptV1{}, command.ErrUnavailable
	}}
}

func dialTestStream(ctx context.Context, t *testing.T, router http.Handler) *websocket.Conn {
	t.Helper()
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)
	connection, response, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http")+"/agent/v1/operations/stream", &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": []string{testBearer()}}})
	if response != nil && response.Body != nil {
		defer func() { _ = response.Body.Close() }()
	}
	if err != nil {
		t.Fatalf("dial stream: %v", err)
	}
	t.Cleanup(func() { _ = connection.CloseNow() })
	return connection
}

// An idle stream whose probe says nothing is pending runs the locking offer
// path on its first iteration and then once a minute (24 iterations at the
// 5 second protocol cadence call it twice, not 24 times), while authority is
// still re-resolved on every iteration.
func TestIdleStreamRunsFullOfferCheckOncePerMinute(t *testing.T) {
	iterations := int64(2 * fullOfferCheckEvery())
	var offerCalls, probeCalls, resolveCalls, waits atomic.Int64
	resolver := probingResolver{
		AuthorityResolver: resolverFunc(func(context.Context, endpoint.SessionTokenDigest) (command.DeviceBinding, error) {
			resolveCalls.Add(1)
			return command.DeviceBinding{EndpointID: testEndpoint, KeyID: testKey, SessionID: testSession}, nil
		}),
		pending: func(context.Context, command.DeviceBinding) (bool, error) { probeCalls.Add(1); return false, nil },
	}
	done := make(chan struct{})
	waiter := waiterFunc(func(context.Context, time.Duration) error {
		if waits.Add(1) == iterations {
			close(done)
			return errors.New("stop")
		}
		return nil
	})
	router := chi.NewRouter()
	if err := Mount(router, Config{Resolver: resolver, Service: notFoundService(&offerCalls), TrustDevice: func(context.Context, string) {}, Waiter: waiter}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = dialTestStream(ctx, t, router)
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("stream did not finish its iterations")
	}
	if offerCalls.Load() != 2 {
		t.Fatalf("NextOffer calls = %d over %d iterations, want 2", offerCalls.Load(), iterations)
	}
	if probeCalls.Load() != iterations-2 {
		t.Fatalf("probe calls = %d, want %d", probeCalls.Load(), iterations-2)
	}
	if resolveCalls.Load() != iterations+1 {
		t.Fatalf("authority resolutions = %d, want one at the handshake and one per iteration (%d)", resolveCalls.Load(), iterations+1)
	}
}

// A probe that turns true makes the very next iteration run the locking offer
// path and write the offer.
func TestStreamProbeTurningTrueRunsFullOfferCheckAndWritesOffer(t *testing.T) {
	offer := validOffer(t)
	var offerCalls, probeCalls atomic.Int64
	service := serviceStub{next: func(context.Context, command.DeviceBinding) (protocol.OperationOfferV1, error) {
		if offerCalls.Add(1) == 1 {
			return protocol.OperationOfferV1{}, command.ErrNotFound
		}
		return offer, nil
	}, ack: func(context.Context, command.DeviceBinding, protocol.OperationAcknowledgementRequestV1) (protocol.OperationAcknowledgementReceiptV1, error) {
		return protocol.OperationAcknowledgementReceiptV1{}, command.ErrUnavailable
	}}
	resolver := probingResolver{
		AuthorityResolver: activeResolver(),
		pending:           func(context.Context, command.DeviceBinding) (bool, error) { return probeCalls.Add(1) == 2, nil },
	}
	step := make(chan struct{})
	waiter := waiterFunc(func(ctx context.Context, _ time.Duration) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-step:
			return nil
		}
	})
	router := chi.NewRouter()
	if err := Mount(router, Config{Resolver: resolver, Service: service, TrustDevice: func(context.Context, string) {}, Waiter: waiter}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	connection := dialTestStream(ctx, t, router)
	step <- struct{}{} // iteration 0 (full check, nothing found) -> iteration 1 (probe false)
	step <- struct{}{} // iteration 1 -> iteration 2 (probe true)
	_, raw, err := connection.Read(ctx)
	if err != nil {
		t.Fatalf("read stream offer: %v", err)
	}
	want, err := json.Marshal(offer)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, want) || offerCalls.Load() != 2 || probeCalls.Load() != 2 {
		t.Fatalf("frame=%q offerCalls=%d probeCalls=%d, want the offer after exactly two full checks and two probes", raw, offerCalls.Load(), probeCalls.Load())
	}
}

// The long poll skips the locking offer path while the probe says nothing is
// pending, and a probe that turns true or fails runs it on that iteration.
func TestPollProbeGatesTheFullOfferCheck(t *testing.T) {
	for _, tc := range []struct {
		name   string
		probes []func() (bool, error)
	}{
		{"turns true", []func() (bool, error){func() (bool, error) { return false, nil }, func() (bool, error) { return true, nil }}},
		{"fails", []func() (bool, error){func() (bool, error) { return false, nil }, func() (bool, error) { return false, errors.New("down") }}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var offerCalls, probeCalls, waits atomic.Int64
			service := serviceStub{next: func(context.Context, command.DeviceBinding) (protocol.OperationOfferV1, error) {
				if offerCalls.Add(1) == 1 {
					return protocol.OperationOfferV1{}, command.ErrNotFound
				}
				return validOffer(t), nil
			}, ack: func(context.Context, command.DeviceBinding, protocol.OperationAcknowledgementRequestV1) (protocol.OperationAcknowledgementReceiptV1, error) {
				return protocol.OperationAcknowledgementReceiptV1{}, command.ErrUnavailable
			}}
			resolver := probingResolver{AuthorityResolver: activeResolver(), pending: func(context.Context, command.DeviceBinding) (bool, error) {
				return tc.probes[probeCalls.Add(1)-1]()
			}}
			router := chi.NewRouter()
			if err := Mount(router, Config{Resolver: resolver, Service: service, TrustDevice: func(context.Context, string) {}, Waiter: waiterFunc(func(context.Context, time.Duration) error { waits.Add(1); return nil })}); err != nil {
				t.Fatal(err)
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, pollRequest(http.NoBody))
			if response.Code != http.StatusOK || offerCalls.Load() != 2 || probeCalls.Load() != 2 || waits.Load() != 2 {
				t.Fatalf("status=%d offerCalls=%d probeCalls=%d waits=%d, want 200 with a full check on iteration 0 and on the probe's yes", response.Code, offerCalls.Load(), probeCalls.Load(), waits.Load())
			}
		})
	}
}

// An endpoint sends a category to a server that named it here, so every name
// must be one this server can read back.
func TestPollNamesTheOutputCategoriesAnEndpointMayAlsoSend(t *testing.T) {
	router := chi.NewRouter()
	service := serviceStub{next: func(context.Context, command.DeviceBinding) (protocol.OperationOfferV1, error) {
		return validOffer(t), nil
	}, ack: func(context.Context, command.DeviceBinding, protocol.OperationAcknowledgementRequestV1) (protocol.OperationAcknowledgementReceiptV1, error) {
		return protocol.OperationAcknowledgementReceiptV1{}, command.ErrUnavailable
	}}
	if err := Mount(router, Config{Resolver: activeResolver(), Service: service, TrustDevice: func(context.Context, string) {}}); err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, pollRequest(http.NoBody))
	named := response.Header().Get("BrewMDM-Output-Categories")
	if named != "failure-missing-bottle" {
		t.Fatalf("named categories = %q", named)
	}
	for _, category := range strings.Split(named, ",") {
		summary := `{"protocolVersion":1,"schemaId":"urn:brewmdm:protocol:operation-output-summary:v1","stderrCategories":["` + category + `"],"stdoutCategories":[],"termination":"exited-nonzero"}`
		if _, err := protocol.DecodeOperationOutputSummaryV1([]byte(summary)); err != nil {
			t.Fatalf("%s: %v", category, err)
		}
	}
}
