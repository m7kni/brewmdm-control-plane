package httpapi

import (
	"bufio"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"testing"
	"testing/synctest"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
)

// connectionRecorder keeps the read deadline a server connection would hold.
type connectionRecorder struct {
	*httptest.ResponseRecorder
	deadline time.Time
}

func (recorder *connectionRecorder) SetReadDeadline(deadline time.Time) error {
	recorder.deadline = deadline
	return nil
}

// pacedBody arrives at a steady rate and may stop part way. Like a connection,
// it fails a read once the deadline passes.
type pacedBody struct {
	connection     *connectionRecorder
	bytesPerSecond int
	stopAfter      int
	length, sent   int
}

func (body *pacedBody) Read(buffer []byte) (int, error) {
	if body.sent == body.length {
		return 0, io.EOF
	}
	count := min(len(buffer), body.length-body.sent, body.bytesPerSecond)
	if body.stopAfter > 0 {
		count = min(count, body.stopAfter-body.sent)
	}
	wait := time.Duration(count) * time.Second / time.Duration(body.bytesPerSecond)
	if left := time.Until(body.connection.deadline); count == 0 || wait > left {
		time.Sleep(left)
		return 0, os.ErrDeadlineExceeded
	}
	time.Sleep(wait)
	body.sent += count
	return count, nil
}

func (*pacedBody) Close() error { return nil }

// pacedConnect sends a connect body through the production bounds on a test
// clock and reports how long the handler waited for it.
func pacedConnect(t *testing.T, handler http.Handler, body *pacedBody) (status int, took time.Duration) {
	t.Helper()
	composed, err := ComposeBodyReadDeadline(handler, DefaultBodyReadLimits())
	if err != nil {
		t.Fatal(err)
	}
	body.connection = &connectionRecorder{ResponseRecorder: httptest.NewRecorder()}
	request := httptest.NewRequest(http.MethodPut, "/mdm/v1/connect", body)
	request.ContentLength = int64(body.length)
	start := time.Now()
	composed.ServeHTTP(body.connection, request)
	return body.connection.Code, time.Since(start)
}

// unreachedConnectHandler is the real connect handler over dependencies that
// panic, so an ended request that got past the read fails the test.
func unreachedConnectHandler() http.Handler {
	return command.NewHandler(command.HandlerConfig{
		Verifier: struct{ command.SignatureVerifier }{},
		Service:  struct{ command.ProtocolService }{},
	})
}

// A connect request that stops sending is ended long before the allowance its
// declared length earns, and never reaches the signature check or the service.
func TestStalledConnectReadIsEnded(t *testing.T) {
	t.Parallel()
	for name, sent := range map[string]int{"after one byte": 1, "part way": 1 << 20} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				body := &pacedBody{length: 14 << 20, stopAfter: sent, bytesPerSecond: 1 << 20}
				status, took := pacedConnect(t, unreachedConnectHandler(), body)
				if status != http.StatusBadRequest || took > time.Minute {
					t.Fatalf("status %d after %s, want 400 within a minute", status, took)
				}
			})
		})
	}
}

// The largest reply on a slow but steady link still arrives whole.
func TestSlowSteadyConnectReplyArrives(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		count := int64(0)
		body := &pacedBody{length: 14 << 20, bytesPerSecond: 16 << 10}
		status, took := pacedConnect(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			var err error
			if count, err = io.Copy(io.Discard, request.Body); err != nil {
				writer.WriteHeader(http.StatusBadRequest)
			}
		}), body)
		if status != http.StatusOK || count != 14<<20 || took > DefaultBodyReadLimits().Maximum {
			t.Fatalf("status %d, %d bytes after %s", status, count, took)
		}
	})
}

// The same over a real connection, with a short window. The allowance is a
// minute, so only the lack of progress can end the read in time.
func TestStalledConnectConnectionIsAnswered(t *testing.T) {
	t.Parallel()
	composed, err := ComposeBodyReadDeadline(unreachedConnectHandler(), BodyReadLimits{
		Base: time.Minute, MinimumBytesPerSecond: 1, UnknownLength: time.Minute, Maximum: time.Minute,
		ProgressWindow: 300 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(composed)
	t.Cleanup(server.Close)
	conn := dialBodyReadServer(t, server)
	if _, err := io.WriteString(conn, "PUT /mdm/v1/connect HTTP/1.1\r\nHost: example.test\r\nContent-Length: 1000000\r\n\r\nA"); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("no answer while the body is withheld: %v", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusBadRequest {
		t.Fatalf("status %d", response.StatusCode)
	}
}

// Each window that brings enough more of the body earns the next one.
func TestConnectConnectionKeepsReadingWhileItProgresses(t *testing.T) {
	t.Parallel()
	const chunk, chunks = 32 << 10, 8
	composed, err := ComposeBodyReadDeadline(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if count, err := io.Copy(io.Discard, request.Body); err != nil || count != chunk*chunks {
			writer.WriteHeader(http.StatusBadRequest)
		}
	}), BodyReadLimits{
		Base: time.Minute, MinimumBytesPerSecond: 1, UnknownLength: time.Minute, Maximum: time.Minute,
		ProgressWindow: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(composed)
	t.Cleanup(server.Close)
	conn := dialBodyReadServer(t, server)
	if _, err := io.WriteString(conn, "PUT /mdm/v1/connect HTTP/1.1\r\nHost: example.test\r\nContent-Length: "+strconv.Itoa(chunk*chunks)+"\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	// Two seconds in all, so twice the window.
	for range chunks {
		time.Sleep(250 * time.Millisecond)
		if _, err := conn.Write(make([]byte, chunk)); err != nil {
			t.Fatal(err)
		}
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status %d", response.StatusCode)
	}
}
