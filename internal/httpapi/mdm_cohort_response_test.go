package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/cohort"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/softwareupdate"
)

func TestCohortResponseWireByteBoundary(t *testing.T) {
	t.Parallel()
	limits, err := adminapi.CohortLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	value := softwareupdate.BuildPreview(softwareupdate.PreviewInput{
		Now: time.Date(2026, time.October, 28, 12, 0, 0, 0, time.UTC), Complete: true,
	})
	document, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	// The successful HTTP body is the JSON document plus Encoder.Encode's newline.
	wire := string(document) + "\n"
	for _, test := range []struct {
		name   string
		budget uint64
		status int
	}{
		{"below wire budget", uint64(len(wire) + 1), http.StatusOK},
		{"exact wire budget", uint64(len(wire)), http.StatusOK},
		{"exact JSON budget exceeds wire budget", uint64(len(document)), http.StatusServiceUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			bounded := limits
			bounded.ResponseBytes = test.budget
			recorder := httptest.NewRecorder()
			(mdmCohortRoutes{limits: bounded}).respond(recorder, value, nil)
			if recorder.Code != test.status {
				t.Fatalf("status=%d want=%d; wire bytes=%d budget=%d body=%s", recorder.Code, test.status, recorder.Body.Len(), test.budget, recorder.Body.String())
			}
			assertCohortResponseHeaders(t, recorder)
			if test.status == http.StatusOK {
				if recorder.Body.String() != wire || uint64(len(recorder.Body.Bytes())) > test.budget {
					t.Fatalf("successful body changed or exceeded wire budget: %s", recorder.Body.String())
				}
			} else {
				assertCohortResponseError(t, recorder, "cohort-response-bound")
			}
		})
	}
}

func TestCohortResponseErrorMappings(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		err    error
		status int
		code   string
	}{
		{pgx.ErrNoRows, http.StatusNotFound, "cohort-not-found"},
		{cohort.ErrInvalid, http.StatusBadRequest, "invalid-cohort-request"},
		{cohort.ErrForbidden, http.StatusForbidden, "cohort-forbidden"},
		{cohort.ErrConflict, http.StatusConflict, "cohort-preview-stale"},
		{cohort.ErrBlocked, http.StatusConflict, "cohort-targets-blocked"},
		{errors.New("unavailable"), http.StatusServiceUnavailable, "cohort-unavailable"},
	} {
		t.Run(test.code, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			(mdmCohortRoutes{}).respond(recorder, map[string]string{"success": "must not be written"}, test.err)
			if recorder.Code != test.status {
				t.Fatalf("status=%d want=%d body=%s", recorder.Code, test.status, recorder.Body.String())
			}
			assertCohortResponseHeaders(t, recorder)
			assertCohortResponseError(t, recorder, test.code)
		})
	}
}

func assertCohortResponseHeaders(t *testing.T, recorder *httptest.ResponseRecorder) {
	t.Helper()
	if recorder.Header().Get("Cache-Control") != "no-store" || recorder.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("response headers changed: %v", recorder.Header())
	}
}

func assertCohortResponseError(t *testing.T, recorder *httptest.ResponseRecorder, code string) {
	t.Helper()
	var body map[string]json.RawMessage
	if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
		t.Fatalf("error body is not one JSON document (partial success?): %v; body=%s", err, recorder.Body.String())
	}
	var got string
	if err := json.Unmarshal(body["error"], &got); err != nil || got != code {
		t.Fatalf("error=%s want=%s body=%s", got, code, recorder.Body.String())
	}
	// Only the error envelope may be emitted, never any successful preview fields.
	for key := range body {
		switch key {
		case "error", "cause", "requestId", "retryable":
		default:
			t.Fatalf("unexpected success field %q in error body: %s", key, recorder.Body.String())
		}
	}
}
