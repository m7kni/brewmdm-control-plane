package push

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"go.opentelemetry.io/otel"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestDispatcherRecordsSendOutcomesWithoutDeliverySecrets(t *testing.T) {
	exporter := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
	mp := sdkmetric.NewMeterProvider()
	old, oldMP := otel.GetTracerProvider(), otel.GetMeterProvider()
	otel.SetTracerProvider(tp)
	otel.SetMeterProvider(mp)
	defer func() {
		otel.SetTracerProvider(old)
		otel.SetMeterProvider(oldMP)
		_ = tp.Shutdown(context.Background())
		_ = mp.Shutdown(context.Background())
	}()
	h, d, id := dispatchHarness(t)
	dispatchEnqueue(t, h, id, "observed-push")
	var logs bytes.Buffer
	ctx := obs.WithLogger(t.Context(), slog.New(slog.NewJSONHandler(&logs, nil)))
	for index, test := range []struct {
		outcome Outcome
		err     error
	}{
		{OutcomeUnknown, errors.New("secret-token push-magic credential-value")},
		{OutcomeRetry, context.DeadlineExceeded},
		{OutcomeDelivered, nil},
	} {
		logs.Reset()
		dispatchDue(t, h)
		d.send = func(context.Context, dispatchClaim, *PostgresOutcomeRecorder) (Outcome, error) {
			return test.outcome, test.err
		}
		if worked, err := d.RunNext(ctx); err != nil || !worked {
			t.Fatalf("dispatch: worked=%v err=%v", worked, err)
		}
		// Testcontainers also exports Docker HTTP spans through the globals.
		// Assert this producer's scope, not unrelated infrastructure traffic.
		var spans tracetest.SpanStubs
		for _, span := range exporter.GetSpans() {
			if span.InstrumentationScope.Name == "brewmdm/outbound" {
				spans = append(spans, span)
			}
		}
		if len(spans) != index+1 || len(spans[index].Events) != 1 {
			t.Fatalf("dispatcher attempt %d: want %d spans with one event each, got %d", index, index+1, len(spans))
		}
		if strings.Contains(fmt.Sprint(spans), "secret-token") || strings.Contains(fmt.Sprint(spans), "push-magic") || strings.Contains(fmt.Sprint(spans), "credential-value") {
			t.Fatal("private send error exported")
		}
		var record map[string]any
		if err := json.Unmarshal(bytes.TrimSpace(logs.Bytes()), &record); err != nil {
			t.Fatalf("missing dispatch outcome: %q (%v)", logs.String(), err)
		}
		if record["mdm.push.outcome"] != string(test.outcome) || record["mdm.enrolment.id"] != id.String() {
			t.Fatalf("outcome record: %v", record)
		}
		if strings.Contains(logs.String(), "secret-token") || strings.Contains(logs.String(), "push-magic") || strings.Contains(logs.String(), "credential-value") {
			t.Fatalf("send error disclosed: %s", logs.String())
		}
	}
}
