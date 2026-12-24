package obs

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	logspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	metricspb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	tracespb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

const diagnosticCanary = "synthetic-private-diagnostic-canary"

// Subprocesses preserve the real SDK's initial stderr logger and isolate all
// process globals. These are real exporter constructors, not otel.Handle mocks.
func TestTelemetryClosedDiagnosticProducers(t *testing.T) {
	if producer := os.Getenv("BREWMDM_TEST_DIAGNOSTIC_PRODUCER"); producer != "" {
		exerciseDiagnosticProducer(t, producer)
		return
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal("resolve current diagnostic test executable")
	}
	for _, producer := range []string{"HEADERS", "METRICS_HEADERS", "TRACES_HEADERS", "ENDPOINT", "METRICS_ENDPOINT", "TRACES_ENDPOINT", "transport", "startup-transport", "startup-bridge"} {
		t.Run(producer, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, executable, "-test.run=^TestTelemetryClosedDiagnosticProducers$", "-test.timeout=25s") // #nosec G204 -- Relaunch the OS-resolved current test binary with fixed test arguments, never diagnostic or request input.
			cmd.Env = append(os.Environ(), "BREWMDM_TEST_DIAGNOSTIC_PRODUCER="+producer)
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			err := cmd.Run()
			if stderr.Len() != 0 {
				t.Error("real SDK producer wrote to stderr")
			}
			if bytes.Contains(stdout.Bytes(), []byte(diagnosticCanary)) {
				t.Error("raw producer bytes escaped to stdout")
			}
			if err != nil {
				t.Fatalf("producer subprocess: %v\n%s", err, stdout.Bytes())
			}
		})
	}
}

type observedDiagnosticWriter struct {
	io.Writer
	observed chan struct{}
	once     sync.Once
}

func (w *observedDiagnosticWriter) Write(p []byte) (int, error) {
	n, err := w.Writer.Write(p)
	if bytes.Contains(p, []byte(diagnosticCanary)) {
		w.once.Do(func() { close(w.observed) })
	}
	return n, err
}

func exerciseDiagnosticProducer(t *testing.T, producer string) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var mu sync.Mutex
	bodies := map[string][][]byte{}
	releasePeer := make(chan struct{})
	metricResponse := make(chan struct{})
	startup := strings.HasPrefix(producer, "startup-")
	var inject sync.Once
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var reader io.Reader = r.Body
		if r.Header.Get("Content-Encoding") == "gzip" {
			gz, err := gzip.NewReader(r.Body)
			if err != nil {
				t.Error(err)
				return
			}
			defer func() {
				if err := gz.Close(); err != nil {
					t.Error("close diagnostic gzip reader")
				}
			}()
			reader = gz
		}
		body, err := io.ReadAll(reader)
		if err != nil {
			t.Error(err)
			return
		}
		mu.Lock()
		bodies[r.URL.Path] = append(bodies[r.URL.Path], body)
		mu.Unlock()
		injected := false
		if (producer == "transport" && r.URL.Path == "/v1/logs") || (startup && r.URL.Path == "/v1/metrics") {
			inject.Do(func() { injected = true })
		}
		if !injected {
			w.WriteHeader(http.StatusOK)
			return
		}
		// Use the real exporter's keepalive transport: release unsolicited peer
		// bytes only after its first successful export has returned the connection idle.
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		// Cleanup after the peer-disconnect diagnostic exercise; close errors do not change its assertions.
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		_, _ = rw.WriteString("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
		_ = rw.Flush()
		if startup {
			close(metricResponse)
		}
		select {
		case <-releasePeer:
		case <-ctx.Done():
			return
		}
		_, _ = rw.WriteString(diagnosticCanary + "\r\n")
		_ = rw.Flush()
		// The client closes the connection after its unsolicited-response diagnostic.
		_, _ = io.Copy(io.Discard, conn)
	}))
	defer server.Close()
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", server.URL)
	if startup {
		// A real periodic worker, not an application-triggered Export call, must
		// reach the collector while provider publication is still withheld.
		t.Setenv("OTEL_METRIC_EXPORT_INTERVAL", "100")
	}
	if producer != "transport" && !startup {
		value := diagnosticCanary // missing '=': the SDK internal logger reports it
		if strings.HasSuffix(producer, "ENDPOINT") {
			value = "http://%zz/" + diagnosticCanary
		}
		t.Setenv("OTEL_EXPORTER_OTLP_"+producer, value)
		// Override generic malformed endpoint at the signal layer to avoid external IO.
		if producer == "ENDPOINT" {
			for _, signal := range []string{"METRICS", "TRACES", "LOGS"} {
				t.Setenv("OTEL_EXPORTER_OTLP_"+signal+"_ENDPOINT", server.URL+"/v1/"+strings.ToLower(signal))
			}
		}
		// A malformed per-signal endpoint falls back to the local generic endpoint.
	}
	logger := NewLogger(slog.LevelInfo)
	config := Resource{ReleaseVersion: "test", DeploymentEnvironment: EnvironmentTest, RuntimeName: RuntimeGo}
	var telemetry *Telemetry
	var err error
	if startup {
		telemetry, err = newTelemetry(config, logger)
	} else {
		telemetry, err = NewTelemetry(config, logger)
	}
	if err != nil {
		t.Fatal("constructor failed")
	}
	if startup {
		if producer == "startup-bridge" {
			// Hold the actual non-atomic SetDefault/SetOutput interval open with
			// live metric workers and an active log provider. This is the same
			// bridge handler used by production, not a synthetic log.Print.
			otel.SetLoggerProvider(telemetry.LoggerProvider)
			slog.SetDefault(standardLogSafeLogger(logger, telemetry.diagnostics))
		}
		observed := &observedDiagnosticWriter{Writer: log.Writer(), observed: make(chan struct{})}
		log.SetOutput(observed)
		select {
		case <-metricResponse:
		case <-ctx.Done():
			t.Fatal("periodic metric worker did not export before global publication")
		}
		// The complete zero-length response precedes these bytes on the wire.
		// Require the actual transport diagnostic below, not merely a successful
		// response or an elapsed interval, as proof of the idle-reader producer.
		close(releasePeer)
		select {
		case <-observed.observed:
		case <-ctx.Done():
			t.Fatal("startup metric transport diagnostic not observed")
		}
		telemetry.RegisterGlobals(logger)
	}
	logger.Info("diagnostic producer positive control")
	if producer == "transport" {
		observed := &observedDiagnosticWriter{Writer: log.Writer(), observed: make(chan struct{})}
		log.SetOutput(observed)
		if err := telemetry.LoggerProvider.ForceFlush(ctx); err != nil {
			t.Fatal(err)
		}
		close(releasePeer)
		select {
		case <-observed.observed:
		case <-ctx.Done():
			t.Fatal("real HTTP transport diagnostic not observed")
		}
		// A second route must share the same one-shot guard, including recursion.
		otel.Handle(errors.New(diagnosticCanary))
		log.Print(diagnosticCanary)
	}
	if err := telemetry.Shutdown(ctx); err != nil {
		t.Fatal("shutdown failed")
	}
	mu.Lock()
	defer mu.Unlock()
	positive, closed := false, 0
	for path, requests := range bodies {
		for _, body := range requests {
			var message proto.Message
			switch path {
			case "/v1/logs":
				message = &logspb.ExportLogsServiceRequest{}
			case "/v1/traces":
				message = &tracespb.ExportTraceServiceRequest{}
			case "/v1/metrics":
				message = &metricspb.ExportMetricsServiceRequest{}
			default:
				t.Fatalf("unexpected export path %q", path)
			}
			if err := proto.Unmarshal(body, message); err != nil {
				t.Fatal(err)
			}
			encoded, err := protojson.Marshal(message)
			if err != nil {
				t.Fatal(err)
			}
			// Inspect the entire decoded payload: bodies, events, attributes, resources.
			if bytes.Contains(encoded, []byte(diagnosticCanary)) {
				t.Error("raw producer bytes escaped into OTLP")
			}
			if logs, ok := message.(*logspb.ExportLogsServiceRequest); ok {
				for _, resource := range logs.ResourceLogs {
					for _, scope := range resource.ScopeLogs {
						for _, record := range scope.LogRecords {
							switch record.Body.GetStringValue() {
							case "diagnostic producer positive control":
								positive = true
							case "OpenTelemetry export unavailable":
								closed++
							}
						}
					}
				}
			}
		}
	}
	if !positive {
		t.Error("positive control never reached real OTLP receiver")
	}
	if (producer == "transport" || producer == "startup-bridge") && closed != 1 {
		t.Errorf("shared diagnostic ingress emitted %d records, want one", closed)
	}
}
