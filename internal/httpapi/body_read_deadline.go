package httpapi

import (
	"errors"
	"io"
	"net/http"
	"sync/atomic"
	"time"
)

// BodyReadLimits bounds how long the server waits for one request body. These
// are server bounds, not protocol bounds, so they have no limits.v1.json entry.
type BodyReadLimits struct {
	// Base is the allowance for any body.
	Base time.Duration
	// MinimumBytesPerSecond adds one second of allowance per this many
	// declared Content-Length bytes.
	MinimumBytesPerSecond int64
	// UnknownLength is the allowance when the body length is not declared.
	UnknownLength time.Duration
	// Maximum caps every allowance, so a false Content-Length cannot buy hours.
	Maximum time.Duration
	// ProgressWindow is the longest a read may go without progressBytes more on
	// a route that must keep making progress. Zero means 30 seconds. It is
	// separate from the allowance, which a slow but steady sender keeps.
	ProgressWindow time.Duration
}

// progressBytes is how much more of a body has to arrive within each window on
// a route that must keep making progress. At the default 30 seconds that is
// about 550 bytes a second, far below the rate the total allowance assumes.
const (
	progressBytes         = 16 << 10
	defaultProgressWindow = 30 * time.Second
)

// DefaultBodyReadLimits returns the production bounds: a 30 second base (the
// read timeout the two small sibling binaries use), 16 KiB/s of extra
// allowance per declared byte (a 12 MiB plan gets about 13 minutes), 2 minutes
// for an undeclared length and a 15 minute cap.
func DefaultBodyReadLimits() BodyReadLimits {
	return BodyReadLimits{
		Base:                  30 * time.Second,
		MinimumBytesPerSecond: 16 << 10,
		UnknownLength:         2 * time.Minute,
		Maximum:               15 * time.Minute,
	}
}

func (limits BodyReadLimits) validate() error {
	if limits.Base <= 0 || limits.MinimumBytesPerSecond <= 0 || limits.UnknownLength <= 0 || limits.Maximum <= 0 {
		return errors.New("httpapi: body read limits must all be positive")
	}
	return nil
}

// allowance returns how long a body of the declared length may take. The
// result is always in (0, Maximum].
func (limits BodyReadLimits) allowance(contentLength int64) time.Duration {
	allowed := limits.UnknownLength
	if contentLength >= 0 {
		// Divide first and compare in whole seconds so a huge declared length
		// cannot overflow a time.Duration.
		extraSeconds := contentLength / limits.MinimumBytesPerSecond
		if extraSeconds >= int64(limits.Maximum/time.Second) {
			return limits.Maximum
		}
		allowed = limits.Base + time.Duration(extraSeconds)*time.Second
	}
	if allowed > limits.Maximum {
		return limits.Maximum
	}
	return allowed
}

// ComposeBodyReadDeadline bounds how long a handler may wait for a request
// body that was declared. It sets a per-request transport read deadline from
// the declared Content-Length, held to the route's largest honest body on a
// public route, and clears it on the first body EOF, on Close,
// and when the handler returns, so a long-running handler (a long-poll that
// already has its body) is never cut off and a keep-alive connection never
// inherits it. The MDM connect route also ends a read that stops making
// progress, well inside that deadline. A public route's body is not read at all when its declared
// length is above that largest body. A server-wide ReadTimeout cannot do this:
// it stays armed while the handler runs and cancels the request context when it
// fires.
//
// Requests without a body (WebSocket upgrades, bodiless long-polls) pass
// through untouched. The endpoint update package route lifts its own deadline
// after Owner authentication. The MDM catalogue upload instead uses a longer,
// still finite deadline only once its service starts reading.
func ComposeBodyReadDeadline(base http.Handler, limits BodyReadLimits) (http.Handler, error) {
	if base == nil {
		return nil, errors.New("httpapi: body read deadline needs a base handler")
	}
	if err := limits.validate(); err != nil {
		return nil, err
	}
	public := publicBodies()
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if !bodyReadDeadlineApplies(request) {
			base.ServeHTTP(writer, request)
			return
		}
		controller := http.NewResponseController(writer)
		if route, ok := publicBodyFor(request, public); ok && request.ContentLength > route.bytes {
			body := &oversizedBody{ReadCloser: request.Body, controller: controller, limit: route.bytes}
			defer func() { _ = body.Close() }()
			refused := request.WithContext(request.Context())
			refused.Body = body
			base.ServeHTTP(writer, refused)
			return
		}
		// An unsupported writer (an in-process recorder) keeps no transport
		// deadline; ErrNotSupported is the only expected failure.
		deadline := time.Now().Add(limits.readAllowance(request, public))
		// The HTTP/1 reader may replace a nil Trailer map on the original
		// request at EOF. Keep its address across this and chi's request copies.
		body := &deadlineBody{ReadCloser: request.Body, trailer: &request.Trailer, controller: controller, deadline: deadline}
		if route, ok := publicBodyFor(request, public); ok && route.progress {
			body.window = defaultProgressWindow
			if limits.ProgressWindow > 0 {
				body.window = limits.ProgressWindow
			}
		}
		body.arm()
		defer func() {
			// Drain any small unread remainder with the deadline still armed,
			// as net/http would after the handler, then clear it.
			_ = body.Close()
			_ = controller.SetReadDeadline(time.Time{})
		}()
		bounded := request.WithContext(request.Context())
		bounded.Body = body
		base.ServeHTTP(writer, bounded)
	}), nil
}

// bodyReadDeadlineApplies reports whether the request declares a body that
// the deadline should bound.
func bodyReadDeadlineApplies(request *http.Request) bool {
	if request.Body == nil || request.Body == http.NoBody {
		return false
	}
	if request.ContentLength == 0 && len(request.TransferEncoding) == 0 {
		return false
	}
	return true
}

// deadlineBody clears the read deadline once the body is finished.
type deadlineBody struct {
	io.ReadCloser
	trailer    *http.Header
	controller *http.ResponseController
	deadline   time.Time
	cleared    atomic.Bool
	// window, when set, is how long the body may go without progressBytes more
	// arriving. arrived counts towards the next of those.
	window  time.Duration
	arrived int
}

// arm sets the transport deadline: the whole allowance, or the end of the
// current window when that is sooner.
func (body *deadlineBody) arm() {
	deadline := body.deadline
	if next := time.Now().Add(body.window); body.window > 0 && next.Before(deadline) {
		deadline = next
	}
	_ = body.controller.SetReadDeadline(deadline)
}

// requestTrailers reads the transport's trailer map before body reads or after EOF.
func requestTrailers(request *http.Request) http.Header {
	if body, ok := request.Body.(*deadlineBody); ok {
		return *body.trailer
	}
	return request.Trailer
}

func (body *deadlineBody) Read(buffer []byte) (int, error) {
	count, err := body.ReadCloser.Read(buffer)
	if errors.Is(err, io.EOF) {
		body.clear()
	} else if err == nil && body.window > 0 {
		if body.arrived += count; body.arrived >= progressBytes {
			body.arrived = 0
			body.arm()
		}
	}
	return count, err
}

func (body *deadlineBody) Close() error {
	err := body.ReadCloser.Close()
	body.clear()
	return err
}

func (body *deadlineBody) clear() {
	if body.cleared.CompareAndSwap(false, true) {
		_ = body.controller.SetReadDeadline(time.Time{})
	}
}
