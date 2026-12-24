package declarative

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

func incrementalItem(name string, count int, element string) string {
	elements := make([]string, count)
	for index := range elements {
		elements[index] = fmt.Sprintf(element, index)
	}
	return `"` + name + `":[` + strings.Join(elements, ",") + `]`
}

// A full report from a Mac with many background tasks, apps and certificates is
// several hundred kilobytes and fits one check-in message. All of it is stored.
func TestStatusReportFromALargeMacIsAccepted(t *testing.T) {
	t.Parallel()
	certificate := base64.StdEncoding.EncodeToString(make([]byte, 1500))
	report := `{"FullReport":true,"Errors":[],"StatusItems":{` + strings.Join([]string{
		incrementalItem("services.background-task", 500, `{"identifier":"task-%d","uid":501,"path":"/Library/LaunchDaemons/com.example.daemon.plist","state":"enabled","type":"daemon","launchd":{"label":"com.example.daemon","program":"/usr/local/bin/example-daemon","program-arguments":["/usr/local/bin/example-daemon","--config","/etc/example/config.json"],"checksum":"a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6"}}`),
		incrementalItem("app.managed.list", 300, `{"identifier":"com.example.application-%d","name":"Example Application","version":"1234.5.6","short-version":"12.3","state":"managed","update-state":"up-to-date"}`),
		incrementalItem("security.certificate.list", 200, `{"identifier":"certificate-%d","subject-summary":"Example Device Certificate","is-identity":true,"data":"`+certificate+`"}`),
	}, ",") + `}}`
	if len(report) <= 512<<10 || len(report) >= 768<<10 {
		t.Fatalf("fixture is %d bytes, want between 512 KiB and 768 KiB", len(report))
	}
	input, err := statusIngestionFor(report)
	if err != nil {
		t.Fatalf("newStatusIngestion() error = %v", err)
	}
	if len(input.projection.Facts) != 1000 || input.projection.DroppedTally != 0 {
		t.Fatalf("facts = %d, dropped = %d, want 1000 and 0", len(input.projection.Facts), input.projection.DroppedTally)
	}
}

// Past the fact bound the report is still stored. Whole items keep their facts,
// the list entries over the bound are marked absent, and the log names the Mac.
func TestStatusReportOverTheFactBoundStoresTheRest(t *testing.T) {
	t.Parallel()
	items := []string{`"passcode.is-present":true`}
	for _, name := range []string{"app.managed.list", "mdm.app", "package.list", "security.certificate.list", "services.background-task"} {
		items = append(items, incrementalItem(name, 1024, `{"identifier":"entry-%d"}`))
	}
	report := `{"FullReport":true,"Errors":[],"StatusItems":{` + strings.Join(items, ",") + `}}`
	input, err := statusIngestionFor(report)
	if err != nil {
		t.Fatalf("newStatusIngestion() error = %v", err)
	}
	projection := input.projection
	const stored, dropped = 4096, 5*1024 + 1 - 4096
	if len(projection.Facts) != stored || projection.DroppedTally != dropped || len(projection.DeletedPaths) != dropped {
		t.Fatalf("facts = %d, dropped = %d, deleted paths = %d", len(projection.Facts), projection.DroppedTally, len(projection.DeletedPaths))
	}
	if !slices.ContainsFunc(projection.Facts, func(fact StatusFact) bool { return fact.Path == "passcode.is-present" }) {
		t.Fatal("a whole-item fact was dropped before list entries")
	}

	var logs bytes.Buffer
	ctx := obs.WithLogger(t.Context(), slog.New(slog.NewJSONHandler(&logs, nil)))
	enrolment := uuid.New()
	if _, err := newService(acceptingStatusStore{}).Serve(ctx, Request{EnrolmentID: enrolment, Endpoint: endpointStatus, Data: []byte(report)}); err != nil {
		t.Fatalf("Serve() error = %v", err)
	}
	var line struct {
		Message   string `json:"msg"`
		Enrolment string `json:"enrolment_id"`
		Dropped   int    `json:"facts_over_bound"`
	}
	if err := json.Unmarshal(logs.Bytes(), &line); err != nil {
		t.Fatalf("want one log line, got %q: %v", logs.String(), err)
	}
	if line.Message != "declarative status report stored without some entries" || line.Enrolment != enrolment.String() || line.Dropped != dropped {
		t.Fatalf("log line = %+v", line)
	}
}
