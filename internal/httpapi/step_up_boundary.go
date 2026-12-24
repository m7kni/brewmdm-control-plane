package httpapi

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

// The step-up refusal (#1550). A check that refuses only for lack of a fresh
// proof marks the request (auth.RecordStepUpRequired). For a marked 401, 403 or
// 503, stepUpWriter gives the console one refusal code so it can confirm the
// current session in place and retry the original request. The composition
// supplies the matching guidance. Other requests and statuses pass through.
const (
	stepUpRequiredCode      = "step-up-required"
	stepUpRequiredCause     = "This action needs a recent passkey confirmation. Choose it again and confirm with your passkey when asked. Nothing was changed."
	stepUpRequiredOIDCCause = "This action needs a recent confirmation with your organisation's identity provider. Choose it again and confirm in the sign-in window when asked. Nothing was changed."
)

type stepUpWriter struct {
	http.ResponseWriter
	context     context.Context
	cause       string
	wroteHeader bool
	replaced    bool
}

// Unwrap keeps net/http.ResponseController and the attribution walk working
// through this wrapper.
func (writer *stepUpWriter) Unwrap() http.ResponseWriter { return writer.ResponseWriter }

func (writer *stepUpWriter) WriteHeader(status int) {
	if writer.wroteHeader {
		if !writer.replaced {
			writer.ResponseWriter.WriteHeader(status)
		}
		return
	}
	writer.wroteHeader = true
	if !stepUpRefusalStatus(status) || !auth.StepUpRequired(writer.context) {
		writer.ResponseWriter.WriteHeader(status)
		return
	}
	writer.replaced = true
	header := writer.Header()
	requestID := header.Get(requestIDHeader)
	if requestID == "" {
		requestID = ensureRequestID(writer.ResponseWriter)
	}
	header.Del("Content-Length")
	header.Del("Content-Encoding")
	header.Set("Content-Type", "application/json")
	header.Set("Cache-Control", "no-store")
	header.Set("X-Content-Type-Options", "nosniff")
	writer.ResponseWriter.WriteHeader(http.StatusForbidden)
	_ = json.NewEncoder(writer.ResponseWriter).Encode(map[string]any{
		"error": stepUpRequiredCode, "cause": writer.cause, "retryable": false, "requestId": requestID,
	})
}

// Write discards the route's own refusal body once it has been replaced.
func (writer *stepUpWriter) Write(body []byte) (int, error) {
	if !writer.wroteHeader {
		writer.WriteHeader(http.StatusOK)
	}
	if writer.replaced {
		return len(body), nil
	}
	return writer.ResponseWriter.Write(body)
}

func stepUpRefusalStatus(status int) bool {
	return status == http.StatusUnauthorized || status == http.StatusForbidden || status == http.StatusServiceUnavailable
}

// stepUpBoundary installs the per-request step-up signal.
func stepUpBoundary(oidcOnly bool) func(http.Handler) http.Handler {
	cause := stepUpRequiredCause
	if oidcOnly {
		cause = stepUpRequiredOIDCCause
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			ctx := auth.WithStepUpSignal(request.Context())
			next.ServeHTTP(&stepUpWriter{ResponseWriter: writer, context: ctx, cause: cause}, request.WithContext(ctx))
		})
	}
}
