package command

import (
	"bytes"
	"context"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/plist"
)

// replyRecorder keeps the result the handler hands to the queue.
type replyRecorder struct{ got Result }

func (*replyRecorder) ResolveEnrolment(context.Context, *x509.Certificate, *mdm.Enrollment) (uuid.UUID, error) {
	return uuid.New(), nil
}

func (service *replyRecorder) ReportAndNextWithCertificate(_ context.Context, _ uuid.UUID, _ *x509.Certificate, _ *mdm.Enrollment, result Result) (Reply, error) {
	service.got = result
	return Reply{}, nil
}

func sendReply(t *testing.T, body []byte) (int, Result) {
	t.Helper()
	service := &replyRecorder{}
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPut, mdmboundary.ConnectPath, bytes.NewReader(body))
	NewHandler(HandlerConfig{Verifier: commandAcceptingVerifier{}, Service: service}).ServeHTTP(recorder, request)
	return recorder.Code, service.got
}

func acknowledgedReply(t *testing.T, extra map[string]any) []byte {
	t.Helper()
	reply := map[string]any{"UDID": "synthetic-mac", "Status": "Acknowledged", "CommandUUID": "synthetic-command"}
	for key, value := range extra {
		reply[key] = value
	}
	raw, err := plist.Marshal(reply)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// #4545 AC2: a Mac with several thousand apps sends a reply of a few MiB.
func TestConnectAcceptsALongApplicationList(t *testing.T) {
	apps := make([]any, 0, 5000)
	for index := range 5000 {
		apps = append(apps, map[string]any{"Identifier": fmt.Sprintf("com.example.application%d", index), "Name": strings.Repeat("n", 200), "ShortVersion": "1.0", "Version": "100", "BundleSize": int64(1024), "Installing": false})
	}
	body := acknowledgedReply(t, map[string]any{"InstalledApplicationList": apps})
	status, got := sendReply(t, body)
	if status != http.StatusOK || got.Status != "Acknowledged" || !bytes.Equal(got.Raw, body) {
		t.Fatalf("a %d byte reply got status %d and result %q of %d bytes, want it taken whole", len(body), status, got.Status, len(got.Raw))
	}
}

// #4545 AC2: a reply over the abuse bound is recorded as a failed command, so
// the device's queue moves on, and nothing of the list is kept.
func TestConnectRecordsAReplyOverTheBoundAsAnError(t *testing.T) {
	body := acknowledgedReply(t, map[string]any{"Padding": strings.Repeat("x", maximumResultsBytes)})
	status, got := sendReply(t, body)
	if status != http.StatusOK || got.Status != "Error" || got.CommandUUID != "synthetic-command" || len(got.Raw) > 4096 || !bytes.Contains(got.Raw, []byte("ErrorChain")) {
		t.Fatalf("an over-bound reply got status %d and result %q for %q of %d bytes, want a short recorded error", status, got.Status, got.CommandUUID, len(got.Raw))
	}
}
