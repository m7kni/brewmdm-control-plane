package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
)

func TestMDMPackageCatalogueUploadDeadline(t *testing.T) {
	t.Parallel()
	const payload = "inert package bytes"
	for _, tc := range []struct {
		name       string
		wantStatus int
		wantBody   string
	}{
		{"admission off", http.StatusServiceUnavailable, ""},
		{"no software.manage", http.StatusForbidden, ""},
		{"admitted for reading", http.StatusCreated, payload},
		{"service stops reading", http.StatusBadRequest, payload[:1]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var beforeRead time.Time
			var received []byte
			var wire catalogueDeadlineWriter
			var service MDMPackageCatalogueService = &pkgcatalogue.Service{}
			if tc.wantStatus != http.StatusServiceUnavailable {
				service = catalogueUploadService{admit: func(body io.Reader) (bool, error) {
					beforeRead = wire.last()
					switch tc.wantStatus {
					case http.StatusForbidden:
						return false, pkgcatalogue.ErrForbidden
					case http.StatusBadRequest:
						received = make([]byte, 1)
						if _, err := io.ReadFull(body, received); err != nil {
							return false, err
						}
						return false, pkgcatalogue.ErrInvalid
					default:
						var err error
						received, err = io.ReadAll(body)
						return true, err
					}
				}}
			}
			router := chi.NewRouter()
			if err := MountMDMPackageCatalogueRoutes(router, MDMPackageCatalogueRoutesConfig{
				Sessions: &catalogueRouteSessions{}, Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin,
			}); err != nil {
				t.Fatal(err)
			}
			limits := BodyReadLimits{Base: 2 * time.Second, MinimumBytesPerSecond: 1 << 20, UnknownLength: 2 * time.Second, Maximum: 5 * time.Second}
			handler, err := ComposeBodyReadDeadline(router, limits)
			if err != nil {
				t.Fatal(err)
			}
			observed := make(chan *catalogueDeadlineProbe, 1)
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				wire.ResponseWriter = writer
				body := &catalogueDeadlineProbe{ReadCloser: request.Body, deadline: wire.last}
				request = request.WithContext(request.Context())
				request.Body = body
				handler.ServeHTTP(&wire, request)
				observed <- body
			}))
			t.Cleanup(server.Close)
			path := "/api/v1/mdm/package-catalogue/items/11111111-1111-4111-8111-111111111111/revisions"
			headers := ownerEnrollmentRequest(http.MethodPost, path, "", bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)).Header
			request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+path, strings.NewReader(payload))
			if err != nil {
				t.Fatal(err)
			}
			request.Header = headers
			request.Header.Set("Content-Type", "application/octet-stream")
			client := server.Client()
			client.Timeout = 5 * time.Second
			response, err := client.Do(request)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = response.Body.Close() }()
			if response.StatusCode != tc.wantStatus {
				t.Fatalf("upload = %d, want %d", response.StatusCode, tc.wantStatus)
			}
			var body *catalogueDeadlineProbe
			select {
			case body = <-observed:
			case <-time.After(client.Timeout):
				t.Fatal("handler did not complete")
			}
			if wire.initial.IsZero() || !wire.last().IsZero() || string(received) != tc.wantBody {
				t.Fatalf("initial=%v, final=%v, read=%q; want finite initial deadline, cleanup, and %q", wire.initial, wire.last(), received, tc.wantBody)
			}
			if tc.wantBody == "" && body.read {
				t.Fatal("service read on refusal")
			}
			if tc.wantStatus != http.StatusCreated && !body.atClose.Equal(wire.initial) {
				t.Fatalf("deadline at close=%v, want initial deadline %v", body.atClose, wire.initial)
			}
			if tc.wantBody != "" && (!beforeRead.Equal(wire.initial) || !body.atFirstRead.After(wire.initial)) {
				t.Fatalf("initial=%v, before read=%v, at first read=%v; want finite extension only on reading", wire.initial, beforeRead, body.atFirstRead)
			}
		})
	}
}

type catalogueUploadService struct {
	MDMPackageCatalogueService
	admit func(io.Reader) (bool, error)
}

func (s catalogueUploadService) AdmitRevision(_ context.Context, _ auth.Session, _ uuid.UUID, body io.Reader, _ int64, _ *[sha256.Size]byte) (pkgcatalogue.Revision, bool, error) {
	created, err := s.admit(body)
	return pkgcatalogue.Revision{}, created, err
}

// Observe what the real server is told without sending a partial request.
type catalogueDeadlineWriter struct {
	http.ResponseWriter
	initial, deadline time.Time
}

func (w *catalogueDeadlineWriter) SetReadDeadline(deadline time.Time) error {
	if w.initial.IsZero() {
		w.initial = deadline
	}
	w.deadline = deadline
	return http.NewResponseController(w.ResponseWriter).SetReadDeadline(deadline)
}

func (w *catalogueDeadlineWriter) last() time.Time { return w.deadline }

type catalogueDeadlineProbe struct {
	io.ReadCloser
	deadline             func() time.Time
	read                 bool
	atFirstRead, atClose time.Time
}

func (body *catalogueDeadlineProbe) Read(p []byte) (int, error) {
	if !body.read {
		body.atFirstRead = body.deadline()
		body.read = true
	}
	return body.ReadCloser.Read(p)
}

func (body *catalogueDeadlineProbe) Close() error {
	body.atClose = body.deadline()
	return body.ReadCloser.Close()
}
