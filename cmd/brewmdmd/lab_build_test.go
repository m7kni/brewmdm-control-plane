package main

import (
	"bytes"
	"log/slog"
	"os"
	"strings"
	"testing"
)

func TestLabBuildIsMarkedInTheStartupLog(t *testing.T) {
	t.Parallel()
	for _, lab := range []bool{false, true} {
		var logs bytes.Buffer
		warnLabBuild(lab, slog.New(slog.NewJSONHandler(&logs, nil)))
		if got, want := strings.Count(logs.String(), `"build.lab_capture":true`), map[bool]int{false: 0, true: 1}[lab]; got != want {
			t.Errorf("lab=%v: %d lab build log lines, want %d: %s", lab, got, want, logs.String())
		}
	}
	// Startup passes the compiled build, not a setting.
	source, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(source), "\twarnLabBuild(capture.LabBuild(), logger)\n"); got != 1 {
		t.Errorf("main.go logs the compiled lab build %d times at startup, want 1", got)
	}
}
