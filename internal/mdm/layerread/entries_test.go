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

func TestEntryReadFailureDiagnostics(t *testing.T) {
	const valid = `[{"revision":2}]`
	privateErr := errors.New("synthetic private database detail")
	for _, tc := range []struct {
		name       string
		suppressed []string
		scanErr    error
		rowsErr    error
		cause      string
	}{
		{name: "scan", suppressed: []string{valid, valid}, scanErr: privateErr, cause: "scan"},
		{name: "decode", suppressed: []string{valid, `[{"revision":"synthetic private source"}]`}, cause: "suppressed_sources_decode"},
		{name: "null", suppressed: []string{valid, `null`}, cause: "suppressed_sources_null"},
		{name: "suppressed limit", suppressed: []string{`[{"revision":2},{"revision":3}]`}, cause: "suppressed_sources_limit"},
		{name: "iteration", suppressed: []string{valid}, rowsErr: privateErr, cause: "rows"},
		{name: "entry limit", suppressed: []string{valid, valid}, cause: "entry_limit"},
		{name: "normal at limit", suppressed: []string{valid}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			recorder := tracetest.NewSpanRecorder()
			provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
			t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
			ctx, span := provider.Tracer("test").Start(t.Context(), "request")
			rows := &entryReadFixtureRows{suppressed: tc.suppressed, scanErr: tc.scanErr, rowsErr: tc.rowsErr}
			view := Configuration{AcceptedGeneration: 1}
			err := (&Service{maximum: 1}).entries(ctx, entryReadFixtureTx{rows: rows}, uuid.New(), &view, true)
			span.End()
			if !rows.closed {
				t.Fatal("entry query rows were not closed")
			}
			events := recorder.Ended()[0].Events()
			if tc.cause == "" {
				if err != nil || len(events) != 0 {
					t.Fatalf("successful entry read: err=%v events=%v", err, events)
				}
				if len(view.Entries) != 1 || view.Entries[0].Key != "opaque/profile/example" ||
					len(view.Entries[0].SuppressedSources) != 1 || view.Entries[0].SuppressedSources[0].Revision != 2 {
					t.Fatalf("successful read lost entry provenance: %+v", view.Entries)
				}
				return
			}
			if !errors.Is(err, ErrUnavailable) || err.Error() != ErrUnavailable.Error() {
				t.Fatalf("entry read returned %v, want unadorned ErrUnavailable", err)
			}
			// Exact shape: no raw errors, values, identifiers or counts in the event.
			if len(events) != 1 || events[0].Name != "mdm.layerread.entries.failed" ||
				len(events[0].Attributes) != 1 || events[0].Attributes[0].Key != "cause" ||
				events[0].Attributes[0].Value.Type() != attribute.STRING || events[0].Attributes[0].Value.AsString() != tc.cause {
				t.Fatalf("entry read events = %v, want only closed cause %q", events, tc.cause)
			}
		})
	}
}

type entryReadFixtureTx struct {
	pgx.Tx
	rows *entryReadFixtureRows
}

func (tx entryReadFixtureTx) Query(context.Context, string, ...any) (pgx.Rows, error) {
	return tx.rows, nil
}

type entryReadFixtureRows struct {
	pgx.Rows
	suppressed []string
	read       int
	scanErr    error
	rowsErr    error
	closed     bool
}

func (r *entryReadFixtureRows) Next() bool { return r.read < len(r.suppressed) }
func (r *entryReadFixtureRows) Err() error { return r.rowsErr }
func (r *entryReadFixtureRows) Close()     { r.closed = true }

func (r *entryReadFixtureRows) Scan(dest ...any) error {
	r.read++
	if r.read == len(r.suppressed) && r.scanErr != nil {
		return r.scanErr
	}
	*dest[0].(*string) = "opaque/profile/example"
	*dest[12].(*[]byte) = []byte(r.suppressed[r.read-1])
	return nil
}
