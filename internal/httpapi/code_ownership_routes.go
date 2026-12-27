package httpapi

import (
	"context"
	"errors"
	"io"
	"net/http"

	"github.com/go-chi/chi/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
)

type CodeOwnershipService interface {
	Suspend(context.Context, codeownership.SuspendInput) (*codeownership.Metadata, error)
}

type CodeOwnershipRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        CodeOwnershipService
	ExpectedOrigin string
}

func MountCodeOwnershipRoutes(router chi.Router, config CodeOwnershipRoutesConfig) error {
	limits, err := adminapi.FleetConfigLimitsV1()
	if err != nil || router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("code ownership routes require browser sessions, service and canonical origin")
	}
	browser := ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}
	suspend := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		class, id := chi.URLParam(r, "resourceClass"), chi.URLParam(r, "resourceId")
		if !browser.validSchemaRequest(r) || r.URL.RawQuery != "" || headerPresent(r, "Content-Encoding") || headerPresent(r, "Idempotency-Key") || headerPresent(r, "Authorization") || !canonicalid.Valid(id) || !codeownership.ValidClass(class) || r.Body == nil {
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
			return
		}
		session, ok := browser.authorizeRequest(w, r)
		if !ok {
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(limits.TransportBytes))) // #nosec G115 -- the limits authority validates signed integer representability.
		if err != nil {
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
			return
		}
		fields, err := decodeStrictObject(raw, strictObject{fields: map[string]strictRule{"reason": {kind: strictString}}, required: required("reason")})
		if err != nil {
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
			return
		}
		reason, ok := decodeJSONString(fields["reason"])
		if !ok || uint64(len(reason)) > limits.GeneralStringUTF8Bytes {
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
			return
		}
		metadata, err := config.Service.Suspend(r.Context(), codeownership.SuspendInput{UserID: session.UserID, SessionID: session.ID, Class: class, ResourceID: id, Reason: reason})
		if err != nil {
			switch {
			case errors.Is(err, codeownership.ErrForbidden):
				writeFailure(w, FailureSet{Authorization: err})
			case errors.Is(err, codeownership.ErrInvalid):
				writeFailure(w, FailureSet{Schema: err})
			case errors.Is(err, codeownership.ErrNotFound):
				writeFailure(w, FailureSet{Resource: err})
			case errors.Is(err, codeownership.ErrConflict):
				writeFailure(w, FailureSet{State: err})
			default:
				writeFailure(w, FailureSet{Dependency: err})
			}
			return
		}
		if metadata == nil || metadata.State != "suspended" {
			writeFailure(w, FailureSet{Dependency: codeownership.ErrUnavailable})
			return
		}
		writeNoStoreJSON(w, http.StatusOK, map[string]any{"ownership": metadata})
	}
	router.Method(http.MethodPost, "/api/v1/fleet-config/ownership/{resourceClass}/{resourceId}/suspend", agentOperation{"", suspend})
	return nil
}
