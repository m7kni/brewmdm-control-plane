package command

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net/http"

	"github.com/google/uuid"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/plist"
)

// maximumResultsBytes is the one guard against abuse on a device's reply, and
// maximumResultsReadBytes how much of a reply is read so that one over the guard
// can still be authenticated and recorded.
var (
	maximumResultsBytes     = inventory.ReplyBytes()
	maximumResultsReadBytes = inventory.ReplyReadBytes()
)

var ErrUnauthenticated = errors.New("unauthenticated MDM command request")

type SignatureVerifier interface {
	VerifyRequest(*http.Request, []byte) (*x509.Certificate, error)
}

// ProtocolService carries the verified signer through every Connect transaction,
// including the obsolete-result Idle retry. Initial resolution is not a lease.
type ProtocolService interface {
	ResolveEnrolment(context.Context, *x509.Certificate, *mdm.Enrollment) (uuid.UUID, error)
	ReportAndNextWithCertificate(context.Context, uuid.UUID, *x509.Certificate, *mdm.Enrollment, Result) (Reply, error)
}

type HandlerConfig struct {
	Verifier SignatureVerifier
	Service  ProtocolService
}

type handler struct{ config HandlerConfig }

func NewHandler(config HandlerConfig) http.Handler { return &handler{config: config} }

func (handler *handler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	ctx, end := obs.StartStep(request.Context(), obs.SurfaceMDMConnect, obs.StepDeviceConnect)
	defer end()
	request = request.WithContext(ctx)
	if request.Method != http.MethodPut || request.URL.Path != mdmboundary.ConnectPath || request.URL.RawQuery != "" || handler.config.Verifier == nil || handler.config.Service == nil {
		recordConnectRefusal(ctx, obs.CauseConnectAdmissionRefused, http.StatusBadRequest)
		badRequest(writer)
		return
	}
	body, err := io.ReadAll(io.LimitReader(request.Body, int64(maximumResultsReadBytes)+1))
	if err != nil || len(body) > maximumResultsReadBytes {
		recordConnectRefusal(ctx, obs.CauseConnectBodyRefused, http.StatusBadRequest)
		badRequest(writer)
		return
	}
	certificate, err := handler.config.Verifier.VerifyRequest(request, body)
	if err != nil {
		if !errors.Is(err, mdmboundary.ErrInvalidMDMSignature) && !errors.Is(err, ErrUnauthenticated) {
			recordConnectRefusal(ctx, obs.CauseConnectSignatureUnavailable, http.StatusServiceUnavailable)
			writer.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		cause := obs.CauseConnectSignatureRefused
		if len(request.Header.Values("Mdm-Signature")) == 0 {
			cause = obs.CauseConnectSignatureMissing
		}
		recordConnectRefusal(ctx, cause, http.StatusBadRequest)
		badRequest(writer)
		return
	}
	results, err := mdm.DecodeCommandResults(body)
	if err != nil {
		recordConnectRefusal(ctx, obs.CauseConnectDecodeRefused, http.StatusBadRequest)
		badRequest(writer)
		return
	}
	obs.ObserveConnectStatus(ctx, results.Status)
	enrolmentID, err := handler.config.Service.ResolveEnrolment(request.Context(), certificate, &results.Enrollment)
	if err != nil {
		if errors.Is(err, ErrUnauthenticated) {
			recordConnectRefusal(ctx, obs.CauseConnectResolutionRefused, http.StatusBadRequest)
			badRequest(writer)
		} else {
			recordConnectRefusal(ctx, obs.CauseConnectResolutionUnavailable, http.StatusServiceUnavailable)
			writer.WriteHeader(http.StatusServiceUnavailable)
		}
		return
	}
	result := Result{CommandUUID: results.CommandUUID, Status: results.Status, Raw: results.Raw}
	if len(body) > maximumResultsBytes && result.CommandUUID != "" {
		// Refusing the request would leave the command at the head of the
		// queue, to be sent and answered again. Record that it failed and why,
		// keep none of the reply, and let the queue move on.
		recordConnectRefusal(ctx, obs.CauseConnectBodyRefused, http.StatusOK)
		result, err = overBoundResult(result.CommandUUID)
		if err != nil {
			writer.WriteHeader(http.StatusServiceUnavailable)
			return
		}
	}
	reply, err := handler.config.Service.ReportAndNextWithCertificate(request.Context(), enrolmentID, certificate, &results.Enrollment, result)
	if errors.Is(err, ErrUnknownCommand) {
		// Keep this service error on a separate step, so a failed Idle retry
		// cannot overwrite the obsolete-result cause. HTTP status is absent:
		// this recovered branch does not choose a transport response.
		obs.RecordRefusal(ctx, obs.Refusal{Surface: obs.SurfaceMDMConnect, Step: obs.StepConnectObsoleteResult, Cause: obs.CauseConnectObsoleteResult})
		// Reauthentication clears the previous queue. The authenticated Mac may
		// still send its cached final result; discard it and drain current work.
		reply, err = handler.config.Service.ReportAndNextWithCertificate(request.Context(), enrolmentID, certificate, &results.Enrollment, Result{Status: "Idle"})
	}
	if err != nil {
		// The status report was not committed, so the device must retain and
		// retry its cached result.
		if errors.Is(err, ErrUnauthenticated) {
			recordConnectRefusal(ctx, obs.CauseConnectReportUnauthenticated, http.StatusBadRequest)
			badRequest(writer)
		} else {
			recordConnectRefusal(ctx, obs.CauseConnectReportUnavailable, http.StatusServiceUnavailable)
			writer.WriteHeader(http.StatusServiceUnavailable)
		}
		return
	}
	if reply.EndSession || len(reply.Body) == 0 {
		return
	}
	if reply.Command != nil {
		obs.ObserveConnectDelivery(ctx, reply.Command.RequestType)
	}
	writer.Header().Set("Content-Type", "application/x-apple-aspen-mdm")
	_, _ = writer.Write(reply.Body)
	// A delivery-time body can carry a secret (a FileVault rotation's current
	// recovery key, a Recovery Lock password). Write must not retain it, so
	// the queue's only copy is cleared here. Copies the Go runtime made are
	// freed by the garbage collector.
	clear(reply.Body)
}

// overBoundResult is what is recorded for a reply over maximumResultsBytes.
func overBoundResult(commandUUID string) (Result, error) {
	raw, err := plist.Marshal(map[string]any{
		"CommandUUID": commandUUID,
		"Status":      "Error",
		"ErrorChain": []map[string]any{{
			"ErrorCode":            http.StatusRequestEntityTooLarge,
			"ErrorDomain":          "BrewMDMServer",
			"LocalizedDescription": "The device's reply is larger than the server accepts",
			"USEnglishDescription": "The device's reply is larger than the server accepts",
		}},
	})
	return Result{CommandUUID: commandUUID, Status: "Error", Raw: raw}, err
}

func recordConnectRefusal(ctx context.Context, cause obs.Cause, status obs.StatusCode) {
	obs.RecordRefusal(ctx, obs.Refusal{Surface: obs.SurfaceMDMConnect, Step: obs.StepDeviceConnect, Cause: cause, Status: status})
}

func badRequest(writer http.ResponseWriter) { writer.WriteHeader(http.StatusBadRequest) }
