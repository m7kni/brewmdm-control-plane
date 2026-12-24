package layerread

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"go.opentelemetry.io/otel/attribute"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

// A 503 from the per-enrolment configuration read must say, in the request's
// trace, which read failed. The event carries a closed cause and nothing else.
func TestLayerReadFailureDiagnostics(t *testing.T) {
	privateErr := errors.New("synthetic private database detail")
	for _, tc := range []struct {
		name  string
		rows  []layerFixtureRow
		cause string
	}{
		{name: "device state", rows: []layerFixtureRow{{err: privateErr}}, cause: "device_state"},
		{name: "evaluation", rows: []layerFixtureRow{{latest: true}, {err: privateErr}}, cause: "evaluation"},
		{name: "withheld null", rows: []layerFixtureRow{{latest: true}, {withheld: `null`}}, cause: "withheld_decode"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			recorder := tracetest.NewSpanRecorder()
			provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
			t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
			ctx, span := provider.Tracer("test").Start(t.Context(), "request")
			err := (&Service{maximum: 1}).layer(ctx, &layerFixtureTx{rows: tc.rows}, uuid.New(), &Configuration{}, true)
			span.End()
			if !errors.Is(err, ErrUnavailable) || err.Error() != ErrUnavailable.Error() {
				t.Fatalf("layer read returned %v, want unadorned ErrUnavailable", err)
			}
			events := recorder.Ended()[0].Events()
			if len(events) != 1 || events[0].Name != "mdm.layerread.layer.failed" ||
				len(events[0].Attributes) != 1 || events[0].Attributes[0].Key != "cause" ||
				events[0].Attributes[0].Value.Type() != attribute.STRING || events[0].Attributes[0].Value.AsString() != tc.cause {
				t.Fatalf("layer read events = %v, want only closed cause %q", events, tc.cause)
			}
		})
	}
}

// layerFixtureTx answers each QueryRow in order from a script.
type layerFixtureTx struct {
	pgx.Tx
	rows []layerFixtureRow
	next int
}

type layerFixtureRow struct {
	err      error
	latest   bool
	withheld string
}

func (tx *layerFixtureTx) QueryRow(context.Context, string, ...any) pgx.Row {
	row := tx.rows[tx.next]
	tx.next++
	return row
}

func (r layerFixtureRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	if r.latest {
		id := uuid.New()
		*dest[2].(**uuid.UUID) = &id
		return nil
	}
	*dest[4].(*[]byte) = []byte(r.withheld)
	return nil
}
