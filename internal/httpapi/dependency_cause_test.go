package httpapi

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/device"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/setupprogress"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
)

func TestDependencyWarningNamesOnlyClosedCauses(t *testing.T) {
	t.Parallel()
	for name, err := range map[string]error{
		"policy-unavailable":         policy.ErrPolicyUnavailable,
		"reader-pair-busy":           device.ErrReaderPairBusy,
		"setup-progress-unavailable": setupprogress.ErrUnavailable,
		"command-unavailable":        command.ErrUnavailable,
		"deadline":                   context.DeadlineExceeded,
		"serialization":              &pgconn.PgError{Code: "40001", Message: failureAttributionSentinel},
		"query-cancelled":            &pgconn.PgError{Code: "57014", Message: failureAttributionSentinel},
		"unclassified":               errors.New(failureAttributionSentinel),
	} {
		t.Run(name, func(t *testing.T) {
			h := newObservedFailureHarness(t, map[string]FailureSet{"/failed": {Dependency: fmt.Errorf("%s: %w", failureAttributionSentinel, err)}, "/other": {Dependency: errors.New("other")}})
			response, records, _ := h.serve("/failed")
			logs := recordsNamed(records, "brewmdm.http.failure.uncaused")
			if len(logs) != 1 || logs[0]["error.type"] != name || logs[0]["level"] != "WARN" || logs[0]["code.function.name"] == nil {
				t.Errorf("warning lacks a safe cause or caller for %s", name)
			}
			if strings.Contains(h.logs.String(), failureAttributionSentinel) {
				t.Fatal("driver or error text in log")
			}
			other, _, _ := h.serve("/other")
			if normalizedResponse(t, response) != normalizedResponse(t, other) {
				t.Error("private cause changed public response")
			}
		})
	}
}

// The responses are suppressed in both cases. Their causes should remain
// distinct even for a challenge refusal that has no dependency warning.
func TestInterruptedRequestAccessLog(t *testing.T) {
	t.Parallel()
	for _, want := range []string{"cancelled", "deadline"} {
		t.Run(want, func(t *testing.T) {
			var output bytes.Buffer
			h := RequestLoggingMiddleware(slog.New(slog.NewJSONHandler(&output, nil)))(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				writeDeviceAuthenticationFailure(w, device.ErrDeviceAuthenticationUnavailable)
			}))
			var ctx context.Context
			var cancel context.CancelFunc
			if want == "deadline" {
				ctx, cancel = context.WithDeadline(t.Context(), time.Unix(0, 0))
			} else {
				ctx, cancel = context.WithCancel(t.Context())
			}
			cancel()
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequestWithContext(ctx, http.MethodPost, "/agent/v1/authentication/challenges", nil))
			event := decodeRequestLog(t, output.Bytes())
			if event["http.response.status_code"] != float64(499) || event["error.type"] != want || rec.Body.Len() != 0 {
				t.Fatalf("closed request cause = %v, want %s and no response", event["error.type"], want)
			}
		})
	}
}
