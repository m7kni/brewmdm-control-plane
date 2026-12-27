package httpapi

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/devicemessage"
)

// NoticeSender queues display-only messages and reads recorded device receipts
// for the admitted console actor.
type NoticeSender interface {
	Send(context.Context, auth.Session, devicemessage.Target, devicemessage.SendInput, string) (devicemessage.SendResult, error)
	ListForDevice(context.Context, auth.Session, string) ([]devicemessage.DeviceMessageRecord, error)
}

// CompanionNoticeRoutesConfig pairs the authoring/read and device-session surfaces.
// AgentOrigin is the existing startup-bound agent origin, not a second trust path.
type CompanionNoticeRoutesConfig struct {
	PublicOrigin string
	AgentOrigin  string
	Sessions     OwnerEnrollmentSessions
	Sender       NoticeSender
	Agent        AgentNoticeRoutesConfig
}

const (
	noticeSendPath     = "/api/v1/device-messages/{targetKind}/{targetId}"
	deviceMessagesPath = "/api/v1/devices/{deviceId}/messages"
)

// MountCompanionNoticeRoutes mounts both halves together. Device-session routes
// serve only at AgentOrigin; console authoring and receipt reads serve only at
// PublicOrigin.
func MountCompanionNoticeRoutes(router chi.Router, config CompanionNoticeRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Sender == nil || !validHTTPSOrigin(config.PublicOrigin) {
		return errors.New("complete companion notice sender and origin dependencies are required")
	}
	if !validHTTPSOrigin(config.AgentOrigin) {
		return errors.New("device origin is invalid")
	}
	if err := MountAgentNoticeRoutes(router.With(noticeOrigin(config.AgentOrigin)), config.Agent); err != nil {
		return err
	}
	routes := noticeSenderRoutes{sender: config.Sender, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.PublicOrigin}}
	router.With(noticeOrigin(config.PublicOrigin)).Method(http.MethodPost, noticeSendPath, agentOperation{authz.OperationsCreate, routes.send})
	router.With(noticeOrigin(config.PublicOrigin)).Method(http.MethodGet, deviceMessagesPath, agentOperation{authz.OperationsRead, routes.listDevice})
	return nil
}

func noticeOrigin(origin string) func(http.Handler) http.Handler {
	host := strings.TrimPrefix(origin, "https://")
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !strings.EqualFold(r.Host, host) || r.URL.RawPath != "" {
				w.Header().Set("Cache-Control", "no-store")
				http.NotFound(w, r)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

type noticeSenderRoutes struct {
	sender  NoticeSender
	browser ownerEnrollmentRoutes
}

var noticeSendSchema = strictObject{
	fields: map[string]strictRule{
		"title": {kind: strictString}, "body": {kind: strictString}, "deadlineText": {kind: strictString},
	},
	required: required("title", "body"),
}

func (routes noticeSenderRoutes) send(w http.ResponseWriter, r *http.Request) {
	key, keyOK := exactNonEmptyVisibleHeader(r, "Idempotency-Key")
	target := devicemessage.Target{Kind: chi.URLParam(r, "targetKind"), ID: chi.URLParam(r, "targetId")}
	if !routes.browser.validSchemaRequest(r) || r.URL.RawQuery != "" || r.URL.ForceQuery || headerPresent(r, "Content-Encoding") ||
		!keyOK || !validAgentIdempotencyKey(key) || !canonicalid.Valid(target.ID) || target.Kind != "device" && target.Kind != "group" {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	actor, ok := routes.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	fields, ok := routes.browser.strictBody(w, r, noticeSendSchema)
	if !ok {
		return
	}
	title, titleOK := decodeJSONString(fields["title"])
	body, bodyOK := decodeJSONString(fields["body"])
	if !titleOK || !bodyOK {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	input := devicemessage.SendInput{Title: title, Body: body}
	if raw, exists := fields["deadlineText"]; exists {
		deadline, ok := decodeJSONString(raw)
		if !ok {
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
			return
		}
		input.DeadlineText = &deadline
	}
	result, err := routes.sender.Send(r.Context(), actor, target, input, key)
	switch {
	case err == nil:
		writeNoStoreJSON(w, http.StatusCreated, result)
	case errors.Is(err, devicemessage.ErrInvalid):
		writeFailure(w, FailureSet{Schema: err})
	case errors.Is(err, devicemessage.ErrForbidden):
		writeFailure(w, FailureSet{Authorization: err})
	case errors.Is(err, devicemessage.ErrNotFound):
		writeFailure(w, FailureSet{Resource: err})
	case errors.Is(err, devicemessage.ErrSendConflict):
		writeFailure(w, FailureSet{State: err})
	default:
		writeFailure(w, FailureSet{Dependency: err})
	}
}

func (routes noticeSenderRoutes) listDevice(w http.ResponseWriter, r *http.Request) {
	deviceID := chi.URLParam(r, "deviceId")
	if !validOwnerOrAgentGET(r, routes.browser.expectedOrigin) || !canonicalid.Valid(deviceID) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	actor, ok := routes.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	items, err := routes.sender.ListForDevice(r.Context(), actor, deviceID)
	switch {
	case err == nil:
		if items == nil {
			items = []devicemessage.DeviceMessageRecord{}
		}
		writeNoStoreJSON(w, http.StatusOK, map[string]any{"items": items})
	case errors.Is(err, devicemessage.ErrInvalid):
		writeFailure(w, FailureSet{Schema: err})
	case errors.Is(err, devicemessage.ErrForbidden):
		writeFailure(w, FailureSet{Authorization: err})
	case errors.Is(err, devicemessage.ErrNotFound):
		writeFailure(w, FailureSet{Resource: err})
	default:
		writeFailure(w, FailureSet{Dependency: err})
	}
}
