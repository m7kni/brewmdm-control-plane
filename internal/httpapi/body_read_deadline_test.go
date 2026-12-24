package httpapi

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
)

// bodyReadTestLimits are millisecond limits for real-connection tests. The
// extra-per-byte term is zero for the tiny bodies used, so the allowance for a
// declared body is bodyReadTestBase.
const bodyReadTestBase = 250 * time.Millisecond

func bodyReadTestLimits() BodyReadLimits {
	return BodyReadLimits{Base: bodyReadTestBase, MinimumBytesPerSecond: 1 << 20, UnknownLength: bodyReadTestBase, Maximum: 5 * time.Second}
}

func startBodyReadDeadlineServer(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	composed, err := ComposeBodyReadDeadline(handler, bodyReadTestLimits())
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(composed)
	t.Cleanup(server.Close)
	return server
}

func dialBodyReadServer(t *testing.T, server *httptest.Server) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	return conn
}

func TestBodyReadDeadlineEndsStalledUpload(t *testing.T) {
	t.Parallel()
	cases := []struct{ name, head, firstWrite string }{
		{"declared length", "POST /sign-in HTTP/1.1\r\nHost: example.test\r\nContent-Length: 10\r\n\r\n", "A"},
		{"unknown length", "POST /sign-in HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n", "1\r\nA\r\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			type result struct {
				err     error
				elapsed time.Duration
			}
			results := make(chan result, 1)
			server := startBodyReadDeadlineServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				started := time.Now()
				_, err := io.ReadAll(r.Body)
				results <- result{err, time.Since(started)}
				w.WriteHeader(http.StatusBadRequest)
			}))
			conn := dialBodyReadServer(t, server)
			if _, err := io.WriteString(conn, c.head+c.firstWrite); err != nil {
				t.Fatal(err)
			}
			// The client now stalls for ever; only the deadline can release the handler.
			select {
			case got := <-results:
				if !errors.Is(got.err, os.ErrDeadlineExceeded) {
					t.Fatalf("body read error = %v, want a deadline timeout", got.err)
				}
				if got.elapsed < bodyReadTestBase/2 || got.elapsed > 5*time.Second {
					t.Fatalf("body read ended after %v, want about %v", got.elapsed, bodyReadTestBase)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("a stalled body was never cut off")
			}
		})
	}
}

func TestBodyReadDeadlineAllowance(t *testing.T) {
	t.Parallel()
	limits := BodyReadLimits{Base: 30 * time.Second, MinimumBytesPerSecond: 16384, UnknownLength: 2 * time.Minute, Maximum: 15 * time.Minute}
	cases := []struct {
		name   string
		length int64
		want   time.Duration
	}{
		{"empty declared body gets the base", 0, 30 * time.Second},
		{"small body gets the base", 100, 30 * time.Second},
		{"one second per 16 KiB", 160 * 16384, 30*time.Second + 160*time.Second},
		{"12 MiB plan", 12 << 20, 30*time.Second + 768*time.Second},
		{"unknown length", -1, 2 * time.Minute},
		{"false huge length is capped", 1 << 40, 15 * time.Minute},
		{"largest length does not overflow", 1<<63 - 1, 15 * time.Minute},
	}
	for _, c := range cases {
		if got := limits.allowance(c.length); got != c.want {
			t.Errorf("%s: allowance(%d) = %v, want %v", c.name, c.length, got, c.want)
		}
	}
	capped := BodyReadLimits{Base: time.Minute, MinimumBytesPerSecond: 1, UnknownLength: time.Hour, Maximum: 2 * time.Minute}
	if got := capped.allowance(-1); got != 2*time.Minute {
		t.Errorf("unknown length above the cap = %v, want the cap", got)
	}
	if got := DefaultBodyReadLimits(); got != limits {
		t.Errorf("default limits = %+v, want %+v", got, limits)
	}
}

func TestBodyReadDeadlineRejectsInvalidConfiguration(t *testing.T) {
	t.Parallel()
	good := DefaultBodyReadLimits()
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	for name, mutate := range map[string]func(*BodyReadLimits){
		"zero base":        func(l *BodyReadLimits) { l.Base = 0 },
		"negative base":    func(l *BodyReadLimits) { l.Base = -time.Second },
		"zero rate":        func(l *BodyReadLimits) { l.MinimumBytesPerSecond = 0 },
		"negative rate":    func(l *BodyReadLimits) { l.MinimumBytesPerSecond = -1 },
		"zero unknown":     func(l *BodyReadLimits) { l.UnknownLength = 0 },
		"negative unknown": func(l *BodyReadLimits) { l.UnknownLength = -time.Second },
		"zero maximum":     func(l *BodyReadLimits) { l.Maximum = 0 },
		"negative maximum": func(l *BodyReadLimits) { l.Maximum = -time.Second },
	} {
		limits := good
		mutate(&limits)
		if handler, err := ComposeBodyReadDeadline(next, limits); err == nil || handler != nil {
			t.Errorf("%s: handler=%v err=%v, want a rejection", name, handler, err)
		}
	}
	if _, err := ComposeBodyReadDeadline(nil, good); err == nil {
		t.Error("a nil base handler was accepted")
	}
	if _, err := ComposeBodyReadDeadline(next, good); err != nil {
		t.Errorf("default limits rejected: %v", err)
	}
}

func TestBodyReadDeadlineClearsAfterBody(t *testing.T) {
	t.Parallel()
	type result struct {
		contextErr error
		bodyErr    error
	}
	results := make(chan result, 1)
	server := startBodyReadDeadlineServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, bodyErr := io.ReadAll(r.Body)
		// A long-running handler that already has its whole body: the deadline
		// must not fire into the request context while it works.
		select {
		case <-r.Context().Done():
		case <-time.After(4 * bodyReadTestBase):
		}
		results <- result{r.Context().Err(), bodyErr}
		w.WriteHeader(http.StatusOK)
	}))
	response, err := http.Post(server.URL+"/work", "text/plain", strings.NewReader("0123456789"))
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	got := <-results
	if got.bodyErr != nil || got.contextErr != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("body err=%v context err=%v status=%d, want a live request that answers 200", got.bodyErr, got.contextErr, response.StatusCode)
	}
}

func TestBodyReadDeadlineClearsWhenHandlerStopsAtTheLastByte(t *testing.T) {
	t.Parallel()
	// A decoder can consume exactly Content-Length bytes without asking again,
	// so the final read carries the data and EOF together; that read must clear.
	results := make(chan error, 1)
	server := startBodyReadDeadlineServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buffer := make([]byte, 10)
		if _, err := io.ReadFull(r.Body, buffer); err != nil {
			results <- err
			return
		}
		select {
		case <-r.Context().Done():
		case <-time.After(4 * bodyReadTestBase):
		}
		results <- r.Context().Err()
		w.WriteHeader(http.StatusOK)
	}))
	response, err := http.Post(server.URL+"/work", "text/plain", strings.NewReader("0123456789"))
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if err := <-results; err != nil {
		t.Fatalf("request context after an exact read = %v, want live", err)
	}
}

func TestBodyReadDeadlineSkipsBodiless(t *testing.T) {
	t.Parallel()
	wait := 4 * bodyReadTestBase
	t.Run("bodiless long-poll", func(t *testing.T) {
		results := make(chan error, 1)
		server := startBodyReadDeadlineServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(wait):
			}
			results <- r.Context().Err()
			w.WriteHeader(http.StatusNoContent)
		}))
		response, err := http.Get(server.URL + "/poll")
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
		if err := <-results; err != nil {
			t.Fatalf("bodiless long-poll context = %v, want live past the allowance", err)
		}
	})
	t.Run("websocket upgrade", func(t *testing.T) {
		results := make(chan error, 1)
		server := startBodyReadDeadlineServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			conn, buffered, err := http.NewResponseController(w).Hijack()
			if err != nil {
				results <- err
				return
			}
			defer func() { _ = conn.Close() }()
			_, _ = buffered.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
			_ = buffered.Flush()
			// A read blocked past the allowance fails if a deadline was armed.
			one := make([]byte, 1)
			_, err = conn.Read(one)
			results <- err
		}))
		conn := dialBodyReadServer(t, server)
		if _, err := io.WriteString(conn, "GET /stream HTTP/1.1\r\nHost: example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		if _, err := bufio.NewReader(conn).ReadString('\n'); err != nil {
			t.Fatal(err)
		}
		time.Sleep(wait)
		if _, err := conn.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		if err := <-results; err != nil {
			t.Fatalf("hijacked upgrade read = %v, want the late byte", err)
		}
	})
	t.Run("package route paths keep the deadline before the handler lifts it", func(t *testing.T) {
		for _, c := range []struct{ method, path string }{
			{"PUT", "/api/v1/endpoint-update/packages/0d0f5d2a-6f4d-4f0e-9c2e-2d1c7a1d8f10"},
			{"POST", "/api/v1/endpoint-update/packages/abc"},
			{"PUT", "/api/v1/endpoint-update/packages/"},
			{"PUT", "/api/v1/endpoint-update/packages/abc/extra"},
			{"PUT", "/api/v1/endpoint-update/packages/.."},
			{"PUT", "/api/v1/endpoint-update/manifests/abc"},
		} {
			results := make(chan error, 1)
			server := startBodyReadDeadlineServer(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				_, err := io.ReadAll(r.Body)
				results <- err
			}))
			conn := dialBodyReadServer(t, server)
			if _, err := io.WriteString(conn, c.method+" "+c.path+" HTTP/1.1\r\nHost: example.test\r\nContent-Length: 4\r\n\r\nA"); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-results:
				if !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Errorf("%s %s: read err = %v, want a deadline timeout", c.method, c.path, err)
				}
			case <-time.After(10 * time.Second):
				t.Errorf("%s %s: stalled body was never cut off", c.method, c.path)
			}
		}
	})
}

// deadlineRecorder is a ResponseWriter whose transport accepts deadlines.
type deadlineRecorder struct {
	*httptest.ResponseRecorder
	mutex     sync.Mutex
	deadlines []time.Time
}

func (recorder *deadlineRecorder) SetReadDeadline(deadline time.Time) error {
	recorder.mutex.Lock()
	defer recorder.mutex.Unlock()
	recorder.deadlines = append(recorder.deadlines, deadline)
	return nil
}

func (recorder *deadlineRecorder) last() time.Time {
	recorder.mutex.Lock()
	defer recorder.mutex.Unlock()
	if len(recorder.deadlines) == 0 {
		return time.Now() // never touched: not zero, so a caller asserting zero fails
	}
	return recorder.deadlines[len(recorder.deadlines)-1]
}

func TestBodyReadDeadlineDoesNotLeakToNextRequest(t *testing.T) {
	t.Parallel()
	t.Run("deadline is armed then cleared whatever the handler does", func(t *testing.T) {
		for name, handler := range map[string]http.HandlerFunc{
			"reads nothing":  func(http.ResponseWriter, *http.Request) {},
			"reads the body": func(_ http.ResponseWriter, r *http.Request) { _, _ = io.ReadAll(r.Body) },
			"panics":         func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) },
		} {
			composed, err := ComposeBodyReadDeadline(handler, bodyReadTestLimits())
			if err != nil {
				t.Fatal(err)
			}
			recorder := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
			request := httptest.NewRequest(http.MethodPost, "/sign-in", strings.NewReader("body"))
			func() {
				defer func() { _ = recover() }()
				composed.ServeHTTP(recorder, request)
			}()
			if len(recorder.deadlines) < 2 || recorder.deadlines[0].IsZero() {
				t.Errorf("%s: deadlines=%v, want one armed deadline first", name, recorder.deadlines)
			}
			if !recorder.last().IsZero() {
				t.Errorf("%s: last deadline = %v, want cleared", name, recorder.last())
			}
		}
	})
	t.Run("deadline stays armed while the body is still arriving", func(t *testing.T) {
		recorder := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
		composed, err := ComposeBodyReadDeadline(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			one := make([]byte, 1)
			if _, err := r.Body.Read(one); err != nil {
				t.Errorf("first byte: %v", err)
			}
			if recorder.last().IsZero() {
				t.Error("deadline cleared before the body finished")
			}
		}), bodyReadTestLimits())
		if err != nil {
			t.Fatal(err)
		}
		composed.ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/x", strings.NewReader("abcdef")))
	})
	t.Run("deadline is cleared at body EOF while the handler keeps running", func(t *testing.T) {
		recorder := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
		composed, err := ComposeBodyReadDeadline(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			if _, err := io.ReadAll(r.Body); err != nil {
				t.Errorf("read body: %v", err)
			}
			// The handler is still running, as a long-running one would be.
			if !recorder.last().IsZero() {
				t.Errorf("deadline after body EOF = %v, want cleared", recorder.last())
			}
		}), bodyReadTestLimits())
		if err != nil {
			t.Fatal(err)
		}
		composed.ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/x", strings.NewReader("abcdef")))
	})
	t.Run("keep-alive connection", func(t *testing.T) {
		server := startBodyReadDeadlineServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/slow" {
				time.Sleep(3 * bodyReadTestBase)
			}
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusNoContent)
		}))
		client := server.Client()
		var reused []bool
		for _, c := range []struct{ path, body string }{{"/first", "abcd"}, {"/slow", ""}, {"/third", "abcd"}} {
			var body io.Reader
			if c.body != "" {
				body = strings.NewReader(c.body)
			}
			request, err := http.NewRequestWithContext(context.Background(), http.MethodPost, server.URL+c.path, body)
			if err != nil {
				t.Fatal(err)
			}
			request = request.WithContext(httptrace.WithClientTrace(request.Context(), &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { reused = append(reused, info.Reused) }}))
			response, err := client.Do(request)
			if err != nil {
				t.Fatalf("%s: %v", c.path, err)
			}
			_ = response.Body.Close()
		}
		if len(reused) != 3 || reused[0] || !reused[1] || !reused[2] {
			t.Fatalf("connection reuse = %v, want one connection carrying all three requests", reused)
		}
	})
}

// startPackageUploadServer serves the real package routes behind the body read
// deadline. authorise decides the owner session; the service reports what it
// read on stored.
func startPackageUploadServer(t *testing.T, authorise func() (auth.Session, error), stored chan<- packageUploadResult) *httptest.Server {
	t.Helper()
	router := endpointUpdatePackageTestRouter(t, EndpointUpdatePackageRoutesConfig{
		Sessions: endpointUpdatePackageSessionFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
			return authorise()
		}),
		Authority: endpointUpdatePackageAuthorityFunc(func(context.Context, endpoint.SessionTokenDigest) (string, error) {
			return "", errors.New("agent authority must not be called")
		}),
		Service: endpointUpdatePackageServiceStub{store: func(_ context.Context, _ auth.Session, _ string, body io.Reader) error {
			data, err := io.ReadAll(body)
			stored <- packageUploadResult{data: string(data), err: err}
			return err
		}},
		ExpectedOrigin: endpointUpdatePackageTestOrigin,
	})
	server := startBodyReadDeadlineServer(t, router)
	// Cleanups run last in first out: cut any connection still stuck on a
	// stalled body so a regression fails here instead of hanging Close.
	t.Cleanup(server.CloseClientConnections)
	return server
}

type packageUploadResult struct {
	data string
	err  error
}

type packageUploadOutcome struct {
	status int
	err    error
}

// stalledPackageUpload starts an owner upload that declares four bytes and
// sends one. The caller feeds or withholds the rest through the returned
// writer; the outcome arrives once the server answers.
func stalledPackageUpload(t *testing.T, server *httptest.Server, mutate func(*http.Request)) (*io.PipeWriter, <-chan packageUploadOutcome) {
	t.Helper()
	reader, writer := io.Pipe()
	t.Cleanup(func() { _ = writer.Close() })
	url := server.URL + "/api/v1/endpoint-update/packages/0d0f5d2a-6f4d-4f0e-9c2e-2d1c7a1d8f10"
	request, err := http.NewRequest(http.MethodPut, url, reader)
	if err != nil {
		t.Fatal(err)
	}
	request.ContentLength = 4
	request.Header = endpointUpdatePackageOwnerRequest(http.MethodPut, "/", nil).Header.Clone()
	mutate(request)
	go func() { _, _ = writer.Write([]byte("A")) }()
	outcome := make(chan packageUploadOutcome, 1)
	go func() {
		client := &http.Client{Timeout: 10 * time.Second}
		response, err := client.Do(request)
		if err != nil {
			outcome <- packageUploadOutcome{err: err}
			return
		}
		_ = response.Body.Close()
		outcome <- packageUploadOutcome{status: response.StatusCode}
	}()
	return writer, outcome
}

// A package request the route refuses before it reads the body must not hold
// its connection for ever: the deadline is only lifted once the owner is known.
func TestBodyReadDeadlineBoundsRefusedPackageUpload(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		mutate    func(*http.Request)
		authorise func() (auth.Session, error)
	}{
		"wrong origin": {
			mutate:    func(r *http.Request) { r.Header.Set("Origin", "https://elsewhere.example.test") },
			authorise: func() (auth.Session, error) { return auth.Session{}, errors.New("session must not be asked") },
		},
		"no owner session": {
			mutate:    func(*http.Request) {},
			authorise: func() (auth.Session, error) { return auth.Session{}, auth.ErrSessionUnavailable },
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			stored := make(chan packageUploadResult, 1)
			server := startPackageUploadServer(t, c.authorise, stored)
			_, outcome := stalledPackageUpload(t, server, c.mutate)
			var got packageUploadOutcome
			select {
			case got = <-outcome:
			case <-time.After(10 * time.Second):
				t.Fatal("a refused upload with a stalled body was held past the allowance")
			}
			if got.err != nil {
				t.Fatalf("refused upload failed: %v", got.err)
			}
			if got.status < 400 || got.status > 499 {
				t.Fatalf("status = %d, want a refusal", got.status)
			}
			select {
			case read := <-stored:
				t.Fatalf("service read a refused upload: %+v", read)
			default:
			}
		})
	}
}

// An authenticated owner streaming a large package is the one slow body the
// server must not cut off.
func TestBodyReadDeadlineLiftedForAuthorisedPackageUpload(t *testing.T) {
	t.Parallel()
	stored := make(chan packageUploadResult, 1)
	session := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}
	server := startPackageUploadServer(t, func() (auth.Session, error) { return session, nil }, stored)
	writer, outcome := stalledPackageUpload(t, server, func(*http.Request) {})
	// Stall well past the allowance, then send the rest.
	time.Sleep(4 * bodyReadTestBase)
	select {
	case read := <-stored:
		t.Fatalf("upload ended during the stall with %+v, want it still waiting for the body", read)
	default:
	}
	if _, err := writer.Write([]byte("BCD")); err != nil {
		t.Fatal(err)
	}
	_ = writer.Close()
	read := <-stored
	if read.err != nil || read.data != "ABCD" {
		t.Fatalf("slow authorised upload read err=%v body=%q, want the whole body", read.err, read.data)
	}
	if got := <-outcome; got.err != nil || got.status != http.StatusNoContent {
		t.Fatalf("upload outcome = %+v, want 204", got)
	}
}
