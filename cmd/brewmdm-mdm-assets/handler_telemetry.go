package main

import (
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

const (
	assetPrefix   = "/mdm/v1/assets/"
	profilePrefix = "/mdm/v1/profiles/"
	assetRoute    = assetPrefix + "{declarationId}"
	profileRoute  = profilePrefix + "{token}"
)

var contentRoutes = obs.NewRouteVocabulary([]string{assetRoute, profileRoute})

// The HTTP authority selects the private origin; it does not authenticate the
// enrolment. Only the isolated mTLS ingress may reach this listener and assert
// the verified leaf certificate. Never use caller-supplied forwarding headers
// to select a content handler.
func (handler trustedMDMContentHandler) content(request *http.Request) (http.Handler, obs.Route) {
	if request != nil && request.URL != nil && handler.authority != "" && strings.EqualFold(request.Host, handler.authority) {
		switch {
		case strings.HasPrefix(request.URL.Path, assetPrefix) && handler.assets != nil:
			return handler.assets, contentRoutes.Lookup(assetRoute)
		case strings.HasPrefix(request.URL.Path, profilePrefix) && handler.profiles != nil:
			return handler.profiles, contentRoutes.Lookup(profileRoute)
		}
	}
	return http.HandlerFunc(refuseContent), ""
}

func refuseContent(writer http.ResponseWriter, _ *http.Request) {
	writer.Header().Set("Content-Length", "0")
	writer.WriteHeader(http.StatusBadRequest)
}

// ServeHTTP records the closed route template and starts a local trace.
// Client trace state and baggage can contain private request material.
func (handler trustedMDMContentHandler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Referrer-Policy", "no-referrer")
	serve, route := handler.content(request)
	if handler.gateway == nil || request == nil {
		serve.ServeHTTP(writer, request)
		return
	}
	started := time.Now()
	method := contentMethod(request.Method)
	requestID := uuid.NewString()
	ctx := obs.WithRequestID(obs.WithLogger(request.Context(), handler.logger), requestID)
	// Passing no raw path also prevents a stray probe-looking content request
	// from being suppressed by the shared control-plane probe sampler.
	ctx, span := handler.gateway.RequestStarted(ctx, method, "", requestID)
	request = request.WithContext(ctx)
	captured := &contentStatusWriter{ResponseWriter: writer, status: http.StatusOK}
	defer func() {
		panicValue := recover()
		status := captured.status
		if panicValue != nil {
			status = http.StatusInternalServerError
		}
		errorType := obs.ErrorNone
		if status >= 500 {
			errorType = obs.ErrorUnexpected
		}
		event := obs.RequestEvent{Method: method, Route: route, StatusCode: status, ErrorType: errorType, Duration: time.Since(started), Vocabulary: &contentRoutes}
		// Both handlers return 200 only after existing identity and assignment
		// checks. Observe the canonical header key, never its value.
		if status == http.StatusOK && (route == assetRoute || route == profileRoute) {
			_, present := request.Header["Mdm-Signature"]
			event.MDMSignatureHeaderPresent = &present
		}
		handler.gateway.RequestCompleted(ctx, event)
		// End outside the active panic so an injected SDK cannot capture free text.
		span.End()
		if panicValue != nil {
			panic(panicValue)
		}
	}()
	serve.ServeHTTP(captured, request)
}

func contentMethod(value string) obs.Method {
	switch value {
	case http.MethodGet:
		return obs.MethodGet
	case http.MethodHead:
		return obs.MethodHead
	case http.MethodPost:
		return obs.MethodPost
	case http.MethodPut:
		return obs.MethodPut
	case http.MethodDelete:
		return obs.MethodDelete
	case http.MethodOptions:
		return obs.MethodOptions
	case http.MethodPatch:
		return obs.MethodPatch
	case http.MethodConnect:
		return obs.MethodConnect
	case http.MethodTrace:
		return obs.MethodTrace
	default:
		return obs.MethodOther
	}
}

type contentStatusWriter struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (w *contentStatusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *contentStatusWriter) WriteHeader(status int) {
	if !w.wroteHeader && status >= 200 {
		w.status = status
		w.wroteHeader = true
	}
	w.ResponseWriter.WriteHeader(status)
}
func (w *contentStatusWriter) Write(data []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(data)
}
