// Package transport provides the bounded, endpoint-authenticated
// handoff of remote operations. It deliberately owns no operation transition: command.Store remains
// the sole PostgreSQL state-machine authority.
package transport

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/tap"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

var (
	ErrUnauthorized = errors.New("operation transport authority is unavailable")
	ErrUnavailable  = errors.New("operation transport authority is unavailable")
)

// AuthorityResolver establishes the non-mutating device session authority.
// Implementations must not read an HTTP body or mutate last_seen state.
type AuthorityResolver interface {
	Resolve(context.Context, endpoint.SessionTokenDigest) (command.DeviceBinding, error)
}

// Service is exactly the command-store dispatch surface consumed by transport.
type Service interface {
	NextOffer(context.Context, command.DeviceBinding) (protocol.OperationOfferV1, error)
	Acknowledge(context.Context, command.DeviceBinding, protocol.OperationAcknowledgementRequestV1) (protocol.OperationAcknowledgementReceiptV1, error)
	Start(context.Context, command.DeviceBinding, protocol.OperationStartRequestV1) (protocol.OperationStartReceiptV1, error)
	StoreOutputChunk(context.Context, command.DeviceBinding, protocol.OperationOutputChunkV1) (protocol.OperationOutputChunkReceiptV1, error)
	AcceptResult(context.Context, command.DeviceBinding, protocol.OperationResultV1) (protocol.OperationResultReceiptV1, error)
	AcceptFailure(context.Context, command.DeviceBinding, protocol.OperationFailureRequestV1) (protocol.OperationFailureReceiptV1, error)
}

// TapService is the public non-root tap dispatch seam. The existing operation
// transport is the coordinator boundary: it authenticates the endpoint before
// asking this service for an offer, and hands terminal results back through the
// same binding.
type TapService interface {
	NextOffer(context.Context, tap.DeviceBinding) (protocol.TapOperationOfferV1, error)
	Acknowledge(context.Context, tap.DeviceBinding, protocol.OperationAcknowledgementRequestV1) (protocol.OperationAcknowledgementReceiptV1, error)
	Start(context.Context, tap.DeviceBinding, protocol.OperationStartRequestV1) (protocol.OperationStartReceiptV1, error)
	AcceptResult(context.Context, tap.DeviceBinding, protocol.OperationResultV1) (protocol.OperationResultReceiptV1, error)
	AcceptFailure(context.Context, tap.DeviceBinding, protocol.OperationFailureRequestV1) (protocol.OperationFailureReceiptV1, error)
}

// OfferProbe is an optional read-only hint a resolver can offer. It reports
// whether any operation or tap target for the endpoint is in a state the offer
// path selects from, without taking a lock or recording liveness. It may say yes
// when no offer is eligible, never no when one is, so a false answer lets an idle
// poll iteration skip the locking offer transactions.
type OfferProbe interface {
	HasPendingOffer(context.Context, command.DeviceBinding) (bool, error)
}

// fullOfferCheckEvery is how many poll iterations pass between full offer checks
// when the probe says nothing is pending. The full check is the only place the
// command store records endpoint liveness, so an idle connected agent keeps
// last_seen_at advancing about once a minute.
func fullOfferCheckEvery() int {
	every := 60 / int(protocol.OperationTransportRecoveryPollSeconds)
	if every < 1 {
		return 1
	}
	return every
}

// Waiter makes long-poll progression deterministic in tests. A production
// waiter sleeps only up to the supplied protocol-owned duration or cancellation.
type Waiter interface {
	Wait(context.Context, time.Duration) error
}

type realWaiter struct{}

func (realWaiter) Wait(ctx context.Context, duration time.Duration) error {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

type serverStoppingKey struct{}

// WithServerStopping gives a server's base context the signal that ends a held
// poll when that server starts to shut down. A shutdown waits for requests in
// flight and does not end their contexts.
func WithServerStopping(base, stopping context.Context) context.Context {
	return context.WithValue(base, serverStoppingKey{}, stopping)
}

// Config does not include routing, telemetry, or OpenAPI ownership;
// internal/httpapi mounts this package into those shared surfaces.
type Config struct {
	Resolver    AuthorityResolver
	Service     Service
	Taps        TapService
	TrustDevice func(context.Context, string)
	Waiter      Waiter
}

func Mount(router chi.Router, config Config) error {
	if router == nil || config.Resolver == nil || config.Service == nil || config.TrustDevice == nil {
		return errors.New("complete operation transport dependencies are required")
	}
	if config.Waiter == nil {
		config.Waiter = realWaiter{}
	}
	routes := routes{resolver: config.Resolver, service: config.Service, taps: config.Taps, trustDevice: config.TrustDevice, waiter: config.Waiter}
	if probe, ok := config.Resolver.(OfferProbe); ok {
		routes.probe = probe
	}
	router.Get("/agent/v1/operations/stream", routes.stream)
	router.Post("/agent/v1/operations/poll", routes.poll)
	router.Post("/agent/v1/operations/{operationId}/acknowledgements", routes.acknowledge)
	router.Post("/agent/v1/operations/{operationId}/starts", routes.start)
	router.Post("/agent/v1/operations/{operationId}/output-chunks", routes.outputChunk)
	router.Post("/agent/v1/operations/{operationId}/results", routes.result)
	router.Post("/agent/v1/operations/{operationId}/failures", routes.failure)
	return nil
}

func (r routes) stream(w http.ResponseWriter, request *http.Request) {
	if headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
		writeError(w, http.StatusBadRequest)
		return
	}
	binding, digest, ok := r.authority(w, request)
	if !ok {
		return
	}
	if !validPollFraming(request) || request.URL.RawQuery != "" {
		writeError(w, http.StatusBadRequest)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set(outputCategoriesHeader, addedOutputCategories)
	connection, err := websocket.Accept(w, request, &websocket.AcceptOptions{CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		return
	}
	defer func() { _ = connection.CloseNow() }()
	ctx := connection.CloseRead(request.Context())
	var sent operationOfferIdentity
	for iteration := 0; ctx.Err() == nil; iteration++ {
		currentBinding, err := r.resolveAuthority(ctx, digest)
		if err != nil || currentBinding != binding {
			code := websocket.StatusInternalError
			if errors.Is(err, ErrUnauthorized) || currentBinding != binding {
				code = websocket.StatusPolicyViolation
			}
			_ = connection.Close(code, "offer unavailable")
			return
		}
		binding = currentBinding
		offer, found, status := r.checkOffer(ctx, binding, iteration)
		if status != 0 {
			code := websocket.StatusInternalError
			if status == http.StatusUnauthorized {
				code = websocket.StatusPolicyViolation
			}
			_ = connection.Close(code, "offer unavailable")
			return
		}
		if found {
			identity := identifyOffer(offer)
			if identity != sent {
				raw, valid := offerBytes(offer, binding)
				if !valid {
					_ = connection.Close(websocket.StatusInternalError, "offer unavailable")
					return
				}
				if err := connection.Write(ctx, websocket.MessageText, raw); err != nil {
					return
				}
				sent = identity
			}
		}
		if err := r.waiter.Wait(ctx, time.Duration(protocol.OperationTransportRecoveryPollSeconds)*time.Second); err != nil {
			return
		}
	}
}

type operationOfferIdentity struct {
	operationID, deliveryAttemptID, digest string
}

func identifyOffer(offer any) operationOfferIdentity {
	switch value := offer.(type) {
	case protocol.OperationOfferV1:
		return operationOfferIdentity{operationID: value.OperationID, deliveryAttemptID: value.DeliveryAttemptID, digest: value.OfferDigest}
	case protocol.TapOperationOfferV1:
		return operationOfferIdentity{operationID: value.OperationID, deliveryAttemptID: value.DeliveryAttemptID, digest: value.OfferDigest}
	default:
		return operationOfferIdentity{}
	}
}

// comprehendTapOffer verifies a received tap offer before exposing its typed,
// non-secret tap metadata to a future dispatch integration.
func comprehendTapOffer(offer protocol.TapOperationOfferV1, binding command.DeviceBinding) (operationOfferIdentity, protocol.TapOperationV1, bool) {
	if !protocol.VerifyTapOperationOfferDigestV1(offer) || offer.TargetBinding.EndpointID != binding.EndpointID || offer.TargetBinding.DeviceKeyID != binding.KeyID {
		return operationOfferIdentity{}, protocol.TapOperationV1{}, false
	}
	return operationOfferIdentity{operationID: offer.OperationID, deliveryAttemptID: offer.DeliveryAttemptID, digest: offer.OfferDigest}, offer.Tap, true
}

type routes struct {
	resolver    AuthorityResolver
	probe       OfferProbe
	service     Service
	taps        TapService
	trustDevice func(context.Context, string)
	waiter      Waiter
}

func (r routes) authority(w http.ResponseWriter, request *http.Request) (command.DeviceBinding, endpoint.SessionTokenDigest, bool) {
	digest, ok := bearerDigest(request)
	if !ok {
		writeError(w, http.StatusUnauthorized)
		return command.DeviceBinding{}, nil, false
	}
	binding, err := r.resolveAuthority(request.Context(), endpoint.SessionTokenDigest(digest))
	if err != nil {
		writeError(w, authorityStatus(err))
		return command.DeviceBinding{}, nil, false
	}
	r.trustDevice(request.Context(), binding.EndpointID)
	return binding, endpoint.SessionTokenDigest(digest), true
}

func (r routes) resolveAuthority(ctx context.Context, digest endpoint.SessionTokenDigest) (command.DeviceBinding, error) {
	binding, err := r.resolver.Resolve(ctx, digest)
	if err != nil {
		return command.DeviceBinding{}, err
	}
	if !canonicalUUID(binding.EndpointID) || !canonicalUUID(binding.KeyID) || !canonicalUUID(binding.SessionID) {
		return command.DeviceBinding{}, ErrUnavailable
	}
	return binding, nil
}

func authorityStatus(err error) int {
	if errors.Is(err, ErrUnauthorized) {
		return http.StatusUnauthorized
	}
	return http.StatusServiceUnavailable
}

// The output summary's category list is closed, so an endpoint sends a category
// added after the first list only to a server that names it on a poll response or
// on the stream upgrade.
const (
	outputCategoriesHeader = "BrewMDM-Output-Categories"
	addedOutputCategories  = "failure-missing-bottle"
)

func (r routes) poll(w http.ResponseWriter, request *http.Request) {
	if headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
		writeError(w, http.StatusBadRequest)
		return
	}
	binding, digest, ok := r.authority(w, request)
	if !ok {
		return
	}
	w.Header().Set(outputCategoriesHeader, addedOutputCategories)
	if !validPollFraming(request) {
		writeError(w, http.StatusBadRequest)
		return
	}
	offer, found, status := r.checkOffer(request.Context(), binding, 0)
	if status != 0 {
		writeError(w, status)
		return
	}
	if found {
		writeOffer(w, offer, binding)
		return
	}
	// A server that is shutting down ends the wait, and the poll is answered
	// as empty so that the shutdown need not sit it out.
	held, release := context.WithCancel(request.Context())
	defer release()
	stopping, _ := request.Context().Value(serverStoppingKey{}).(context.Context)
	if stopping != nil {
		defer context.AfterFunc(stopping, release)()
	}
	wait := time.Duration(protocol.OperationTransportLongPollWaitSeconds) * time.Second
	step := time.Duration(protocol.OperationTransportRecoveryPollSeconds) * time.Second
	for iteration, remaining := 1, wait; remaining > 0; iteration++ {
		pause := step
		if remaining < pause {
			pause = remaining
		}
		if err := r.waiter.Wait(held, pause); err != nil {
			if stopping != nil && stopping.Err() != nil && request.Context().Err() == nil {
				break
			}
			writeError(w, http.StatusServiceUnavailable)
			return
		}
		currentBinding, resolveErr := r.resolveAuthority(request.Context(), digest)
		if resolveErr != nil {
			writeError(w, authorityStatus(resolveErr))
			return
		}
		if currentBinding != binding {
			writeError(w, http.StatusUnauthorized)
			return
		}
		binding = currentBinding
		offer, found, status = r.checkOffer(request.Context(), binding, iteration)
		if status != 0 {
			writeError(w, status)
			return
		}
		if found {
			writeOffer(w, offer, binding)
			return
		}
		remaining -= pause
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

// checkOffer runs the full offer path on the first iteration of a connection and
// every fullOfferCheckEvery iterations after it. Between those it asks the probe
// first and runs the full path only when the probe says something is pending or
// cannot answer. A resolver without a probe keeps the full check every iteration.
func (r routes) checkOffer(ctx context.Context, binding command.DeviceBinding, iteration int) (any, bool, int) {
	if r.probe != nil && iteration%fullOfferCheckEvery() != 0 {
		if pending, err := r.probe.HasPendingOffer(ctx, binding); err == nil && !pending {
			return nil, false, 0
		}
	}
	return r.nextOffer(ctx, binding)
}

func (r routes) nextOffer(ctx context.Context, binding command.DeviceBinding) (any, bool, int) {
	offer, err := r.service.NextOffer(ctx, binding)
	if err == nil {
		return offer, true, 0
	}
	if errors.Is(err, command.ErrUnauthorized) {
		return nil, false, http.StatusUnauthorized
	}
	if !errors.Is(err, command.ErrNotFound) {
		return nil, false, http.StatusServiceUnavailable
	}
	if r.taps != nil {
		tapOffer, err := r.taps.NextOffer(ctx, tap.DeviceBinding{EndpointID: binding.EndpointID, KeyID: binding.KeyID, SessionID: binding.SessionID})
		if err == nil {
			return tapOffer, true, 0
		}
		if errors.Is(err, tap.ErrUnauthorized) {
			return nil, false, http.StatusUnauthorized
		}
		if !errors.Is(err, tap.ErrNotFound) {
			return nil, false, http.StatusServiceUnavailable
		}
	}
	return nil, false, 0
}

func (r routes) acknowledge(w http.ResponseWriter, request *http.Request) {
	r.message(w, request, commandMessageLimit(), func(raw []byte) (any, error) {
		input, err := protocol.DecodeOperationAcknowledgementRequestV1(raw)
		if err != nil {
			return nil, command.ErrInvalid
		}
		return input, nil
	}, func(ctx context.Context, binding command.DeviceBinding, value any) (any, error) {
		input := value.(protocol.OperationAcknowledgementRequestV1)
		receipt, err := r.service.Acknowledge(ctx, binding, input)
		if !errors.Is(err, command.ErrNotFound) || r.taps == nil {
			return receipt, err
		}
		tapReceipt, tapErr := r.taps.Acknowledge(ctx, tap.DeviceBinding{EndpointID: binding.EndpointID, KeyID: binding.KeyID, SessionID: binding.SessionID}, input)
		if errors.Is(tapErr, tap.ErrNotFound) {
			return receipt, err
		}
		return tapReceipt, tapErr
	})
}
func (r routes) start(w http.ResponseWriter, request *http.Request) {
	r.message(w, request, commandMessageLimit(), func(raw []byte) (any, error) {
		input, err := protocol.DecodeOperationStartRequestV1(raw)
		if err != nil {
			return nil, command.ErrInvalid
		}
		return input, nil
	}, func(ctx context.Context, binding command.DeviceBinding, value any) (any, error) {
		input := value.(protocol.OperationStartRequestV1)
		receipt, err := r.service.Start(ctx, binding, input)
		if !errors.Is(err, command.ErrNotFound) || r.taps == nil {
			return receipt, err
		}
		tapReceipt, tapErr := r.taps.Start(ctx, tap.DeviceBinding{EndpointID: binding.EndpointID, KeyID: binding.KeyID, SessionID: binding.SessionID}, input)
		if errors.Is(tapErr, tap.ErrNotFound) {
			return receipt, err
		}
		return tapReceipt, tapErr
	})
}
func (r routes) outputChunk(w http.ResponseWriter, request *http.Request) {
	r.message(w, request, protocol.OperationOutputIngressBytes, func(raw []byte) (any, error) {
		input, err := protocol.DecodeOperationOutputChunkV1(raw)
		if err != nil {
			return nil, command.ErrInvalid
		}
		return input, nil
	}, func(ctx context.Context, binding command.DeviceBinding, value any) (any, error) {
		return r.service.StoreOutputChunk(ctx, binding, value.(protocol.OperationOutputChunkV1))
	})
}
func (r routes) result(w http.ResponseWriter, request *http.Request) {
	r.message(w, request, commandMessageLimit(), func(raw []byte) (any, error) {
		input, err := protocol.DecodeOperationResultV1(raw)
		if err != nil {
			return nil, command.ErrInvalid
		}
		return input, nil
	}, func(ctx context.Context, binding command.DeviceBinding, value any) (any, error) {
		input := value.(protocol.OperationResultV1)
		receipt, err := r.service.AcceptResult(ctx, binding, input)
		if !errors.Is(err, command.ErrNotFound) || r.taps == nil {
			return receipt, err
		}
		tapReceipt, tapErr := r.taps.AcceptResult(ctx, tap.DeviceBinding{EndpointID: binding.EndpointID, KeyID: binding.KeyID, SessionID: binding.SessionID}, input)
		if errors.Is(tapErr, tap.ErrNotFound) {
			return receipt, err
		}
		return tapReceipt, tapErr
	})
}
func (r routes) failure(w http.ResponseWriter, request *http.Request) {
	r.message(w, request, commandMessageLimit(), func(raw []byte) (any, error) {
		input, err := protocol.DecodeOperationFailureRequestV1(raw)
		if err != nil {
			return nil, command.ErrInvalid
		}
		return input, nil
	}, func(ctx context.Context, binding command.DeviceBinding, value any) (any, error) {
		input := value.(protocol.OperationFailureRequestV1)
		receipt, err := r.service.AcceptFailure(ctx, binding, input)
		if !errors.Is(err, command.ErrNotFound) || r.taps == nil {
			return receipt, err
		}
		tapReceipt, tapErr := r.taps.AcceptFailure(ctx, tap.DeviceBinding{EndpointID: binding.EndpointID, KeyID: binding.KeyID, SessionID: binding.SessionID}, input)
		if errors.Is(tapErr, tap.ErrNotFound) {
			return receipt, err
		}
		return tapReceipt, tapErr
	})
}

func commandMessageLimit() uint64 {
	if protocol.OperationCommandIngressBytes < protocol.OperationTransportMessageIngressBytes {
		return protocol.OperationCommandIngressBytes
	}
	return protocol.OperationTransportMessageIngressBytes
}

type decoder func([]byte) (any, error)
type dispatch func(context.Context, command.DeviceBinding, any) (any, error)

func (r routes) message(w http.ResponseWriter, request *http.Request, maximum uint64, decode decoder, call dispatch) {
	if !exactJSON(request) {
		writeError(w, http.StatusBadRequest)
		return
	}
	binding, _, ok := r.authority(w, request)
	if !ok {
		return
	}
	raw, status := readBounded(request.Body, maximum)
	if status != 0 {
		writeError(w, status)
		return
	}
	input, err := decode(raw)
	if err != nil || !pathMatches(request, input) {
		writeError(w, http.StatusBadRequest)
		return
	}
	receipt, err := call(request.Context(), binding, input)
	if err != nil {
		writeCommandError(w, err)
		return
	}
	if !validReceipt(input, receipt) {
		writeError(w, http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, http.StatusOK, receipt)
}

func validReceipt(input, value any) bool {
	switch receipt := value.(type) {
	case protocol.OperationAcknowledgementReceiptV1:
		request, ok := input.(protocol.OperationAcknowledgementRequestV1)
		if !ok || receipt.OperationID != request.OperationID || receipt.DeliveryAttemptID != request.DeliveryAttemptID || receipt.OfferDigest != request.OfferDigest || receipt.JournalDigest != request.JournalDigest {
			return false
		}
		_, err := protocol.BuildOperationBytesV1(receipt)
		return err == nil
	case protocol.OperationStartReceiptV1:
		request, ok := input.(protocol.OperationStartRequestV1)
		if !ok || receipt.OperationID != request.OperationID || receipt.DeliveryAttemptID != request.DeliveryAttemptID || receipt.OfferDigest != request.OfferDigest || receipt.PolicyIdentity != request.PolicyIdentity {
			return false
		}
		_, err := protocol.BuildOperationBytesV1(receipt)
		return err == nil
	case protocol.OperationOutputChunkReceiptV1:
		request, ok := input.(protocol.OperationOutputChunkV1)
		if !ok || receipt.OperationID != request.OperationID || receipt.DeliveryAttemptID != request.DeliveryAttemptID || receipt.OfferDigest != request.OfferDigest || receipt.Ordinal != request.Ordinal || receipt.PayloadDigest != request.PayloadDigest {
			return false
		}
		_, err := protocol.BuildOperationBytesV1(receipt)
		return err == nil
	case protocol.OperationResultReceiptV1:
		request, ok := input.(protocol.OperationResultV1)
		if !ok || receipt.OperationID != request.OperationID || receipt.DeliveryAttemptID != request.DeliveryAttemptID || receipt.OfferDigest != request.OfferDigest || receipt.ContainmentReportDigest != request.ContainmentReportDigest {
			return false
		}
		manifestDigest, err := protocol.HashOperationV1(request.OutputManifest)
		if err != nil || receipt.OutputManifestDigest != protocol.EncodeOperationDigestV1(manifestDigest) {
			return false
		}
		_, err = protocol.BuildOperationBytesV1(receipt)
		return err == nil
	case protocol.OperationFailureReceiptV1:
		request, ok := input.(protocol.OperationFailureRequestV1)
		if !ok || receipt.OperationID != request.OperationID || receipt.DeliveryAttemptID != request.DeliveryAttemptID || receipt.OfferDigest != request.OfferDigest || receipt.JournalDigest != request.JournalDigest || receipt.Stage != request.Stage || receipt.FailureReason != request.FailureReason || receipt.TargetState != "failed" {
			return false
		}
		_, err := protocol.BuildOperationBytesV1(receipt)
		return err == nil
	default:
		return false
	}
}

func writeOffer(w http.ResponseWriter, offer any, binding command.DeviceBinding) {
	raw, ok := offerBytes(offer, binding)
	if !ok {
		writeError(w, http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw) // #nosec G705 -- raw is a strictly validated, closed protocol offer encoded by json.Marshal.
}

func offerBytes(offer any, binding command.DeviceBinding) ([]byte, bool) {
	valid := false
	switch value := offer.(type) {
	case protocol.OperationOfferV1:
		valid = protocol.VerifyOperationOfferDigestV1(value) && value.TargetBinding.EndpointID == binding.EndpointID && value.TargetBinding.DeviceKeyID == binding.KeyID
	case protocol.TapOperationOfferV1:
		valid = protocol.VerifyTapOperationOfferDigestV1(value) && value.TargetBinding.EndpointID == binding.EndpointID && value.TargetBinding.DeviceKeyID == binding.KeyID
	}
	if !valid {
		return nil, false
	}
	raw, err := json.Marshal(offer)
	if err != nil || uint64(len(raw)) > protocol.OperationTransportOfferIngressBytes {
		return nil, false
	}
	return raw, true
}

func writeCommandError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, command.ErrInvalid), errors.Is(err, tap.ErrInvalid):
		writeError(w, http.StatusBadRequest)
	case errors.Is(err, command.ErrUnauthorized), errors.Is(err, command.ErrNotFound), errors.Is(err, tap.ErrUnauthorized), errors.Is(err, tap.ErrNotFound):
		writeError(w, http.StatusUnauthorized)
	case errors.Is(err, command.ErrConflict), errors.Is(err, tap.ErrConflict):
		writeError(w, http.StatusConflict)
	default:
		writeError(w, http.StatusServiceUnavailable)
	}
}
func writeError(w http.ResponseWriter, status int) {
	value := "unavailable"
	switch status {
	case http.StatusBadRequest:
		value = "invalid-request"
	case http.StatusUnauthorized:
		value = "unauthorized"
	case http.StatusConflict:
		value = "invalid-state"
	case http.StatusRequestEntityTooLarge:
		value = "request-too-large"
	}
	writeJSON(w, status, map[string]string{"error": value})
}
func writeJSON(w http.ResponseWriter, status int, value any) {
	raw, err := json.Marshal(value)
	if err != nil {
		if status != http.StatusServiceUnavailable {
			writeError(w, http.StatusServiceUnavailable)
		}
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}

func bearerDigest(request *http.Request) ([]byte, bool) {
	value, ok := singleton(request, "Authorization")
	const prefix = "Bearer "
	if !ok || !strings.HasPrefix(value, prefix) || len(value) == len(prefix) {
		return nil, false
	}
	encoded := value[len(prefix):]
	token, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || uint64(len(token)) != deviceauthv2.DeviceAuthenticationV2CredentialBytes || base64.RawURLEncoding.EncodeToString(token) != encoded {
		return nil, false
	}
	digest := sha256.Sum256(token)
	return digest[:], true
}
func exactJSON(request *http.Request) bool {
	value, ok := singleton(request, "Content-Type")
	return ok && value == "application/json" && !headerPresent(request, "Content-Encoding") && !headerPresent(request, "Idempotency-Key")
}
func singleton(request *http.Request, name string) (string, bool) {
	values := request.Header.Values(name)
	return func() (string, bool) {
		if len(values) != 1 {
			return "", false
		}
		return values[0], true
	}()
}
func headerPresent(request *http.Request, name string) bool {
	return len(request.Header.Values(name)) != 0
}
func validPollFraming(request *http.Request) bool {
	return request.Body == http.NoBody && request.ContentLength == 0 && len(request.TransferEncoding) == 0 && !headerPresent(request, "Transfer-Encoding")
}
func readBounded(body io.ReadCloser, maximum uint64) ([]byte, int) {
	if body == nil {
		return nil, http.StatusBadRequest
	}
	if maximum >= uint64(math.MaxInt64) {
		return nil, http.StatusServiceUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(body, int64(maximum)+1))
	if err != nil {
		return nil, http.StatusBadRequest
	}
	if uint64(len(raw)) > maximum {
		return nil, http.StatusRequestEntityTooLarge
	}
	return raw, 0
}

func pathMatches(request *http.Request, input any) bool {
	id := chi.URLParam(request, "operationId")
	if !canonicalUUID(id) {
		return false
	}
	switch value := input.(type) {
	case protocol.OperationAcknowledgementRequestV1:
		return id == value.OperationID
	case protocol.OperationStartRequestV1:
		return id == value.OperationID
	case protocol.OperationOutputChunkV1:
		return id == value.OperationID
	case protocol.OperationResultV1:
		return id == value.OperationID
	case protocol.OperationFailureRequestV1:
		return id == value.OperationID
	}
	return false
}
func canonicalUUID(value string) bool { return canonicalid.Valid(value) }
