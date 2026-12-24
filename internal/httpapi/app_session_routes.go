package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/appsession"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/devicemessage"
)

// The routes of the management app on an iPhone or iPad. ServerURL in its
// managed configuration is the device origin, so they are served there only.
const (
	appSessionPath      = "/app/v1/session"
	appOrganisationPath = "/app/v1/organisation"
	appDevicePath       = "/app/v1/device"
	appNoticesPath      = "/app/v1/notices"
	appNoticeReadPath   = "/app/v1/notices/{id}/read"
)

// AppSessionService exchanges a device's bootstrap for its session.
type AppSessionService interface {
	Exchange(context.Context, string) (appsession.Session, error)
}

// AppContent reads what the session's own device may see.
type AppContent interface {
	Organisation(context.Context, appsession.Caller) (appsession.Organisation, error)
	Device(context.Context, appsession.Caller) (appsession.Device, error)
	Notices(context.Context, appsession.Caller) ([]devicemessage.AppNotice, error)
	ReadNotice(context.Context, appsession.Caller, uuid.UUID) error
}

// AppRoutesConfig composes the management app's routes.
type AppRoutesConfig struct {
	DeviceOrigin string
	Sessions     AppSessionService
	Content      AppContent
}

// MountAppRoutes mounts the management app's routes on the device origin.
func MountAppRoutes(router chi.Router, config AppRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Content == nil || !validHTTPSOrigin(config.DeviceOrigin) {
		return errors.New("app session, content and device origin dependencies are required")
	}
	routes := appRoutes{sessions: config.Sessions, content: config.Content}
	device := router.With(noticeOrigin(config.DeviceOrigin))
	device.Post(appSessionPath, routes.exchange)
	device.Get(appOrganisationPath, routes.organisation)
	device.Get(appDevicePath, routes.device)
	device.Get(appNoticesPath, routes.notices)
	device.Post(appNoticeReadPath, routes.readNotice)
	return nil
}

type appRoutes struct {
	sessions AppSessionService
	content  AppContent
}

// appCaller reads the bearer token and the app's version from User-Agent.
func appCaller(r *http.Request) appsession.Caller {
	var caller appsession.Caller
	if values := r.Header.Values("Authorization"); len(values) == 1 {
		caller.Token, _ = strings.CutPrefix(values[0], "Bearer ")
		if caller.Token == values[0] {
			caller.Token = ""
		}
	}
	if version, ok := strings.CutPrefix(r.UserAgent(), "BrewMDM-App/"); ok &&
		!strings.ContainsFunc(version, func(c rune) bool { return c <= ' ' || c > '~' }) {
		caller.AppVersion = version
	}
	return caller
}

func (routes appRoutes) organisation(w http.ResponseWriter, r *http.Request) {
	organisation, err := routes.content.Organisation(r.Context(), appCaller(r))
	answerApp(w, err, map[string]any{"schemaVersion": 1, "organisation": organisation})
}

func (routes appRoutes) device(w http.ResponseWriter, r *http.Request) {
	device, err := routes.content.Device(r.Context(), appCaller(r))
	answerApp(w, err, map[string]any{"schemaVersion": 1, "device": device.Device, "compliance": device.Compliance})
}

func (routes appRoutes) notices(w http.ResponseWriter, r *http.Request) {
	notices, err := routes.content.Notices(r.Context(), appCaller(r))
	answerApp(w, err, map[string]any{"schemaVersion": 1, "notices": notices})
}

// readNotice answers alike for an id that is not one and one that is not the
// device's; the body is not read.
func (routes appRoutes) readNotice(w http.ResponseWriter, r *http.Request) {
	id, err := canonicalid.Read(chi.URLParam(r, "id"))
	if err != nil {
		id = uuid.Nil
	}
	err = routes.content.ReadNotice(r.Context(), appCaller(r), id)
	answerApp(w, err, map[string]any{"schemaVersion": 1})
}

func answerApp(w http.ResponseWriter, err error, value map[string]any) {
	switch {
	case err == nil:
		writeAppJSON(w, http.StatusOK, value)
	case errors.Is(err, appsession.ErrUnauthorized):
		writeAppError(w, http.StatusUnauthorized, "unauthorized")
	case errors.Is(err, devicemessage.ErrNotFound):
		writeAppError(w, http.StatusNotFound, "not-found")
	default:
		writeAppError(w, http.StatusServiceUnavailable, "unavailable")
	}
}

func (routes appRoutes) exchange(w http.ResponseWriter, r *http.Request) {
	// Exchange limits attempts for each device and bounds the audit rows that
	// refusals write. Limits for each client address belong to the TLS edge.
	session, err := routes.sessions.Exchange(r.Context(), appBootstrap(w, r))
	var limited *appsession.RateLimitedError
	switch {
	case err == nil:
		writeAppJSON(w, http.StatusOK, map[string]any{"schemaVersion": 1, "session": map[string]any{
			"token": session.Token, "expiresAt": session.ExpiresAt.UTC().Format(time.RFC3339),
		}})
	case errors.Is(err, appsession.ErrRefused):
		writeAppError(w, http.StatusUnauthorized, "refused")
	case errors.As(err, &limited):
		w.Header().Set("Retry-After", strconv.Itoa(max(1, int(math.Ceil(limited.RetryAfter.Seconds())))))
		writeAppError(w, http.StatusTooManyRequests, "rate-limited")
	default:
		writeAppError(w, http.StatusServiceUnavailable, "unavailable")
	}
}

// appBootstrap reads the value of an exchange request. Anything wrong with the
// request answers empty, which is refused by the same lookup as an unknown value.
func appBootstrap(w http.ResponseWriter, r *http.Request) string {
	limits := appsession.LimitsV1()
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || r.URL.RawQuery != "" || r.Header.Get("Content-Encoding") != "" {
		return ""
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, int64(limits.RequestMaxBytes)))
	decoder.DisallowUnknownFields()
	var body struct {
		SchemaVersion int    `json:"schemaVersion"`
		Bootstrap     string `json:"bootstrap"`
	}
	if decoder.Decode(&body) != nil || body.SchemaVersion != 1 || len(body.Bootstrap) > limits.BootstrapMaxBytes ||
		strings.ContainsFunc(body.Bootstrap, func(c rune) bool { return c <= ' ' || c > '~' }) {
		return ""
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return ""
	}
	return body.Bootstrap
}

func writeAppJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, value)
}

// writeAppError writes a body with nothing particular to the request in it, so
// that every refusal is the same bytes.
func writeAppError(w http.ResponseWriter, status int, code string) {
	writeAppJSON(w, status, map[string]any{"schemaVersion": 1, "error": code})
}
