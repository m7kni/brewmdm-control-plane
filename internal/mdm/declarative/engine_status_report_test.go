package declarative

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

// The reports below are synthetic, written from the pinned Apple StatusReport
// schema (declarative/protocol/statusreport.yaml): StatusItems and Errors are
// required, FullReport is an optional boolean, an error needs a string
// StatusItem and optional Reasons, a reason needs a string Code. They are not
// device captures. Nothing in the repository or the Apple documentation says
// what a device does with a non-200 answer to a status report, so these tests
// pin which reports the server accepts, which it refuses, and why.

const statusReportBuildItem = "device.operating-system.build-version"

func statusIngestionFor(data string) (statusIngestion, error) {
	return newStatusIngestion(Request{EnrolmentID: uuid.New(), Channel: testEnrolmentChannel, Endpoint: endpointStatus, Data: []byte(data)})
}

func TestStatusReportsValidAgainstAppleSchemaAreAccepted(t *testing.T) {
	t.Parallel()
	for _, test := range []struct{ name, report string }{
		{"empty Errors with FullReport omitted", `{"StatusItems":{},"Errors":[]}`},
		{"empty full report", `{"StatusItems":{},"Errors":[],"FullReport":true}`},
		{"empty incremental report", `{"StatusItems":{},"Errors":[],"FullReport":false}`},
		{"known flat item", `{"StatusItems":{"` + statusReportBuildItem + `":"22A100"},"Errors":[],"FullReport":true}`},
		{"known nested item", `{"StatusItems":{"device":{"operating-system":{"build-version":"22A100"}}},"Errors":[]}`},
		{"unknown item is tallied, not refused", `{"StatusItems":{"future.item":"value","future":{"nested":1}},"Errors":[]}`},
		{"error without Reasons", `{"StatusItems":{},"Errors":[{"StatusItem":"device.model.identifier"}]}`},
		{"error with empty Reasons", `{"StatusItems":{},"Errors":[{"StatusItem":"device.model.identifier","Reasons":[]}]}`},
		{"error with Code only", `{"StatusItems":{},"Errors":[{"StatusItem":"device.model.identifier","Reasons":[{"Code":"Error.Unavailable"}]}]}`},
		{"error with Description and Details", `{"StatusItems":{},"Errors":[{"StatusItem":"device.model.identifier","Reasons":[{"Code":"Error.Unavailable","Description":"Unavailable","Details":{"key":"value"}}]}],"FullReport":false}`},
		{"error for an unknown item", `{"StatusItems":{},"Errors":[{"StatusItem":"future.item"}]}`},
		{"unknown top-level key", `{"StatusItems":{},"Errors":[],"FutureKey":{"a":[1,2]}}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := canonicalStatusReport([]byte(test.report)); err != nil {
				t.Fatalf("canonicalStatusReport refused a schema-valid report: %v", err)
			}
			if _, err := statusIngestionFor(test.report); err != nil {
				t.Fatalf("newStatusIngestion refused a schema-valid report: %v", err)
			}
		})
	}
}

// Apple marks Errors as required, so a report without it is not schema-valid.
// Whether a shipped OS ever omits an empty Errors is unknown; this test is the
// place to relax the rule if a device capture shows it does.
func TestStatusReportsViolatingAppleSchemaAreRefused(t *testing.T) {
	t.Parallel()
	for _, test := range []struct{ name, report, want string }{
		{"empty body", ``, "not JSON"},
		{"not JSON", `not json`, "not JSON"},
		{"top-level array", `[]`, "must be a JSON object"},
		{"top-level null", `null`, "must be a JSON object"},
		{"StatusItems omitted", `{"Errors":[]}`, "missing StatusItems"},
		{"StatusItems null", `{"StatusItems":null,"Errors":[]}`, "StatusItems must be a dictionary"},
		{"StatusItems array", `{"StatusItems":[],"Errors":[]}`, "StatusItems must be a dictionary"},
		{"Errors omitted", `{"StatusItems":{}}`, "missing Errors"},
		{"Errors omitted on a full report", `{"StatusItems":{},"FullReport":true}`, "missing Errors"},
		{"Errors null", `{"StatusItems":{},"Errors":null}`, "Errors must be an array"},
		{"Errors dictionary", `{"StatusItems":{},"Errors":{}}`, "Errors must be an array"},
		{"FullReport string", `{"StatusItems":{},"Errors":[],"FullReport":"true"}`, "FullReport must be a boolean"},
		{"FullReport null", `{"StatusItems":{},"Errors":[],"FullReport":null}`, "FullReport must be a boolean"},
		{"error without StatusItem", `{"StatusItems":{},"Errors":[{"Reasons":[]}]}`, "StatusItem"},
		{"reason without Code", `{"StatusItems":{},"Errors":[{"StatusItem":"a","Reasons":[{"Description":"d"}]}]}`, "Code"},
		{"Reasons not an array", `{"StatusItems":{},"Errors":[{"StatusItem":"a","Reasons":{}}]}`, "reasons must be an array"},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := statusIngestionFor(test.report)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("newStatusIngestion error = %v, want one containing %q", err, test.want)
			}
		})
	}
}

// These reports satisfy Apple's schema and still never succeed: the bounds and
// the duplicate rules live in ProjectStatusReport, not in canonicalStatusReport.
// A device that sends one is answered 503 on every attempt (see the checkin
// package's signed status test), so this list is the honest answer to whether a
// schema-valid report can be refused: yes, by size, count or duplication.
func TestSchemaValidStatusReportsCanStillBeRefusedByProjectionBounds(t *testing.T) {
	t.Parallel()
	var incremental string
	names := make([]string, 0, len(statusItems().incremental))
	for name := range statusItems().incremental {
		names = append(names, name)
	}
	sort.Strings(names)
	if len(names) == 0 {
		t.Fatal("no incremental status item to build a duplicate-identifier report from")
	}
	incremental = names[0]

	tooMany := make([]string, 0, maxStatusItems+1)
	for index := 0; index <= maxStatusItems; index++ {
		tooMany = append(tooMany, fmt.Sprintf(`"future.item-%d":1`, index))
	}
	atLimit := tooMany[:maxStatusItems]

	for _, test := range []struct {
		name, report string
		wantRefused  bool
		want         string
	}{
		{"exactly the item limit is accepted", `{"StatusItems":{` + strings.Join(atLimit, ",") + `},"Errors":[]}`, false, ""},
		{"one item over the limit", `{"StatusItems":{` + strings.Join(tooMany, ",") + `},"Errors":[]}`, true, "too many status items"},
		{"report over the size limit", `{"StatusItems":{"` + statusReportBuildItem + `":"` + strings.Repeat("x", maxReportBytes) + `"},"Errors":[]}`, true, "exceeds maximum size"},
		{"the same item flat and nested", `{"StatusItems":{"` + statusReportBuildItem + `":"a","device":{"operating-system":{"build-version":"b"}}},"Errors":[]}`, true, "occurs twice"},
		{"duplicate identifier in an incremental item", `{"StatusItems":{"` + incremental + `":[{"identifier":"a"},{"identifier":"a"}]},"Errors":[]}`, true, "duplicate identifier"},
		{"distinct identifiers in an incremental item", `{"StatusItems":{"` + incremental + `":[{"identifier":"a"},{"identifier":"b"}]},"Errors":[]}`, false, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := canonicalStatusReport([]byte(test.report)); err != nil {
				t.Fatalf("report must be schema-valid, canonicalStatusReport refused it: %v", err)
			}
			_, err := statusIngestionFor(test.report)
			if test.wantRefused != (err != nil) || (test.wantRefused && !strings.Contains(err.Error(), test.want)) {
				t.Fatalf("newStatusIngestion error = %v, want refused=%t containing %q", err, test.wantRefused, test.want)
			}
		})
	}
}

type statusReportRecordingStore struct {
	memoryDeclarativeStore
	enabledErr error
	statuses   int
}

func (store *statusReportRecordingStore) status(ctx context.Context, input statusIngestion) error {
	store.statuses++
	return store.memoryDeclarativeStore.status(ctx, input)
}

func (store *statusReportRecordingStore) enabled(context.Context, uuid.UUID, mdmboundary.EnrolmentChannel) error {
	return store.enabledErr
}

// Serve hands the check-in transport a plain error for every refusal, never
// ErrDeclarationNotFound, so the transport answers a status refusal 503. A
// refused report never reaches the store.
func TestServeStatusRefusalsCarryNoNotFoundSentinel(t *testing.T) {
	t.Parallel()
	notEnabled := fmt.Errorf("declarative management is not enabled: %w", pgx.ErrNoRows)
	for _, test := range []struct {
		name       string
		enabledErr error
		report     string
		wantErr    bool
		wantStored bool
	}{
		{"accepted report", nil, `{"StatusItems":{},"Errors":[]}`, false, true},
		{"content refusal", nil, `{"StatusItems":{}}`, true, false},
		{"valid report for an enrolment that is not enabled", notEnabled, `{"StatusItems":{},"Errors":[]}`, true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := &statusReportRecordingStore{enabledErr: test.enabledErr}
			response, err := newService(store).Serve(context.Background(), Request{EnrolmentID: uuid.New(), Channel: testEnrolmentChannel, Endpoint: endpointStatus, Data: []byte(test.report)})
			if (err != nil) != test.wantErr {
				t.Fatalf("Serve error = %v, want error %t", err, test.wantErr)
			}
			if errors.Is(err, ErrDeclarationNotFound) {
				t.Fatalf("status refusal %v must not carry ErrDeclarationNotFound", err)
			}
			if (store.statuses == 1) != test.wantStored || len(response.Body) != 0 || response.ContentType != "" {
				t.Fatalf("store calls = %d (want stored %t), response = %#v", store.statuses, test.wantStored, response)
			}
			if test.enabledErr != nil && !errors.Is(err, pgx.ErrNoRows) {
				t.Fatalf("not-enabled error = %v, want it to wrap pgx.ErrNoRows", err)
			}
		})
	}
}
