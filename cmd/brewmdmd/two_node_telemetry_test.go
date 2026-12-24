//go:build two_node_proof

package main

import (
	"compress/gzip"
	"io"
	"net/http"
	"slices"
	"sync"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	logspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/protobuf/proto"
)

// twoNodeTelemetry keeps the log records the nodes export. A serving node
// writes nothing to its container's log.
type twoNodeTelemetry struct {
	mu      sync.Mutex
	records []twoNodeLogRecord
}

type twoNodeLogRecord struct{ instance, message, step, cause string }

// serve refuses every request, after keeping what a log export holds. Pushes
// and every other outbound request stop here too.
func (telemetry *twoNodeTelemetry) serve(t *testing.T) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		defer writer.WriteHeader(http.StatusForbidden)
		if request.Method != http.MethodPost || request.URL.Path != "/v1/logs" {
			return
		}
		var reader io.Reader = request.Body
		if request.Header.Get("Content-Encoding") == "gzip" {
			unzipped, err := gzip.NewReader(request.Body)
			if err != nil {
				t.Errorf("a node's log export is not valid gzip: %v", err)
				return
			}
			reader = unzipped
		}
		raw, err := io.ReadAll(io.LimitReader(reader, 8<<20))
		if err != nil {
			return // A killed node can leave half a request.
		}
		var export logspb.ExportLogsServiceRequest
		if err := proto.Unmarshal(raw, &export); err != nil {
			t.Errorf("a node's log export cannot be read: %v", err)
			return
		}
		telemetry.mu.Lock()
		defer telemetry.mu.Unlock()
		for _, resource := range export.ResourceLogs {
			instance := startupAttribute(resource.GetResource().GetAttributes(), "service.instance.id")
			for _, scope := range resource.ScopeLogs {
				for _, record := range scope.LogRecords {
					telemetry.records = append(telemetry.records, twoNodeLogRecord{
						instance: instance, message: record.GetBody().GetStringValue(),
						step: startupAttribute(record.Attributes, "brewmdm.step"), cause: startupAttribute(record.Attributes, "error.type"),
					})
				}
			}
		}
	})
}

// refusedStorage returns the node that recorded the storage refusal, and
// everything that node logged. The id is empty when no node recorded one.
func (telemetry *twoNodeTelemetry) refusedStorage() (string, []twoNodeLogRecord) {
	telemetry.mu.Lock()
	defer telemetry.mu.Unlock()
	refusal := slices.IndexFunc(telemetry.records, func(record twoNodeLogRecord) bool {
		return record.step == string(obs.StepPackageStorage) && record.cause == string(obs.CausePackageStorageNotShared)
	})
	if refusal < 0 {
		return "", nil
	}
	instance := telemetry.records[refusal].instance
	return instance, slices.DeleteFunc(slices.Clone(telemetry.records), func(record twoNodeLogRecord) bool { return record.instance != instance })
}
