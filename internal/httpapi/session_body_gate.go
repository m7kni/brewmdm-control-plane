package httpapi

import (
	"io"
	"net/http"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

// sessionBodyGate keeps a console route's body unread until its caller is
// known. Most console handlers decode the body and then ask for the session,
// which would let a stranger hold a read for as long as the length they declare
// earns. The first read here checks the session instead. When there is none the
// connection is not read and the answer is the ordinary 401, or 503 when the
// session could not be checked.
//
// Everything a handler decides without the body stays its own: a request with
// the wrong headers is still a 400, and a handler that checks the caller first
// is not asked to do so twice unless the body was slow to arrive. The routes in publicBodies are left alone,
// because their check needs the body.
func sessionBodyGate(sessions OwnerEnrollmentSessions) func(http.Handler) http.Handler {
	public := publicBodies()
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			entry, matched := routeAuthorityFromContext(request.Context())
			_, listed := publicBodyFor(request, public)
			if !matched || !consoleSessionRoute(entry.kind) || listed || !bodyReadDeadlineApplies(request) {
				next.ServeHTTP(writer, request)
				return
			}
			gated := request.WithContext(auth.WithCallerCheck(request.Context()))
			body := &sessionCheckedBody{ReadCloser: request.Body, request: gated, sessions: sessions}
			gated.Body = body
			answer := &sessionGateWriter{ResponseWriter: writer, body: body}
			next.ServeHTTP(answer, gated)
			if body.refusal != nil && !answer.wroteHeader {
				answer.WriteHeader(http.StatusUnauthorized)
			}
		})
	}
}

func consoleSessionRoute(kind routeAuthorityKind) bool {
	return kind == routeCapability || kind == routeStructural || kind == routeSession
}

type sessionCheckedBody struct {
	io.ReadCloser
	request  *http.Request
	sessions OwnerEnrollmentSessions
	admitted bool
	refusal  error // why the body stays unread
}

func (body *sessionCheckedBody) Read(buffer []byte) (int, error) {
	if !body.admitted && body.refusal == nil {
		if _, body.admitted = auth.CheckedCaller(body.request.Context()); !body.admitted {
			_, body.refusal = checkBrowserSession(body.request, body.sessions)
			body.admitted = body.refusal == nil
		}
	}
	if body.refusal != nil {
		return 0, auth.ErrSessionUnavailable
	}
	return body.ReadCloser.Read(buffer)
}

// sessionGateWriter answers the session failure in place of whatever the handler makes of a
// body it was not allowed to read.
type sessionGateWriter struct {
	http.ResponseWriter
	body        *sessionCheckedBody
	wroteHeader bool
	replaced    bool
}

// Unwrap keeps net/http.ResponseController and the attribution walk working
// through this wrapper.
func (writer *sessionGateWriter) Unwrap() http.ResponseWriter { return writer.ResponseWriter }

func (writer *sessionGateWriter) WriteHeader(status int) {
	if writer.wroteHeader {
		if !writer.replaced {
			writer.ResponseWriter.WriteHeader(status)
		}
		return
	}
	writer.wroteHeader = true
	if writer.body.refusal == nil {
		writer.ResponseWriter.WriteHeader(status)
		return
	}
	writer.replaced = true
	writer.Header().Del("Content-Length")
	writeSessionFailure(writer.ResponseWriter, writer.body.refusal)
}

// Write discards the handler's own answer once it has been replaced.
func (writer *sessionGateWriter) Write(content []byte) (int, error) {
	if !writer.wroteHeader {
		writer.WriteHeader(http.StatusOK)
	}
	if writer.replaced {
		return len(content), nil
	}
	return writer.ResponseWriter.Write(content)
}
