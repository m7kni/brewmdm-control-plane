package sbom

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"testing"
)

func TestServiceLogsBoundedExportFailureStage(t *testing.T) {
	var output bytes.Buffer
	service := &Service{logger: slog.New(slog.NewJSONHandler(&output, nil))}
	want := unavailable("persist artifact", errors.New("database detail"))

	if _, err := service.failCreate(context.Background(), want); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("failCreate() error = %v, want unavailable", err)
	}
	var event map[string]any
	if err := json.Unmarshal(output.Bytes(), &event); err != nil {
		t.Fatalf("decode failure log: %v", err)
	}
	if event["msg"] != "brewmdm.sbom.export.failed" || event["error.type"] != "unavailable" || event["error.subsystem"] != "sbom" || event["error.stage"] != "persist artifact" {
		t.Fatalf("failure log = %#v", event)
	}
	if _, leaked := event["error.cause"]; leaked {
		t.Fatalf("failure log leaked cause: %#v", event)
	}
}
