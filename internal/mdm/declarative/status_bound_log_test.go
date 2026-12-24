package declarative

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/google/uuid"

	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

type acceptingStatusStore struct{ declarativeStore }

func (acceptingStatusStore) enabled(context.Context, uuid.UUID, mdmboundary.EnrolmentChannel) error {
	return nil
}

func (acceptingStatusStore) status(context.Context, statusIngestion) error { return nil }

// A report over one of the engine's bounds is refused and never stored, so the
// refusal has to say which Mac and which bound.
func TestStatusReportOverABoundNamesTheEnrolment(t *testing.T) {
	t.Parallel()
	const canary = "synthetic-report-content"
	manyItems := make([]string, 0, maxStatusItems+1)
	for index := 0; index <= maxStatusItems; index++ {
		manyItems = append(manyItems, fmt.Sprintf(`"future.item-%d":%q`, index, canary))
	}
	for _, test := range []struct{ name, report, reason string }{
		{"size", `{"StatusItems":{"` + statusReportBuildItem + `":"` + canary + strings.Repeat("x", maxReportBytes) + `"},"Errors":[]}`, "exceeds maximum size"},
		{"items", `{"StatusItems":{` + strings.Join(manyItems, ",") + `},"Errors":[]}`, "too many status items"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var logs bytes.Buffer
			ctx := obs.WithLogger(t.Context(), slog.New(slog.NewJSONHandler(&logs, nil)))
			enrolment := uuid.New()
			_, err := newService(acceptingStatusStore{}).Serve(ctx, Request{EnrolmentID: enrolment, Endpoint: endpointStatus, Data: []byte(test.report)})
			if err == nil || !strings.Contains(err.Error(), test.reason) {
				t.Fatalf("Serve() error = %v, want a refusal containing %q", err, test.reason)
			}
			var line struct {
				Message   string `json:"msg"`
				Enrolment string `json:"enrolment_id"`
				Reason    string `json:"reason"`
				Bytes     int    `json:"report_bytes"`
			}
			if decodeErr := json.Unmarshal(logs.Bytes(), &line); decodeErr != nil {
				t.Fatalf("want one log line for the refused report, got %q: %v", logs.String(), decodeErr)
			}
			if line.Message != "declarative status report refused" || line.Enrolment != enrolment.String() || !strings.Contains(line.Reason, test.reason) || line.Bytes != len(test.report) {
				t.Fatalf("log line = %+v", line)
			}
			if strings.Contains(logs.String(), canary) {
				t.Fatal("the log line carries report content")
			}
		})
	}
}
