package notification

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// Check the real message-data path for every advertised email event. With a
// missing record, an unavailable result alone cannot distinguish an event
// whose source has gone away from an event that never had a source reader.
func TestEveryEmailPresentationLooksUpSourceDetails(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := testdb.StartWithSchema(t, fullSchemaSource(t))
	config := h.ApplicationPool().Config()
	config.ConnConfig.Tracer = sourceLookupTracer{}
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	dispatcher := &Dispatcher{pool: pool, publicOrigin: "https://console.example.test"}
	for eventType := range notificationEmailPresentations {
		t.Run(string(eventType), func(t *testing.T) {
			check := sourceLookup{id: uuid.New()}
			ctx := context.WithValue(t.Context(), sourceLookupKey{}, &check)
			_, _, err := dispatcher.notificationMessageData(ctx, eventType, check.id)
			if !errors.Is(err, ErrUnavailable) {
				t.Errorf("message data without a source = %v, want ErrUnavailable", err)
			}
			if !check.read {
				t.Error("advertised email presentation did not look up source details")
			}
		})
	}
}

type sourceLookupKey struct{}

type sourceLookup struct {
	id   uuid.UUID
	read bool
}

type sourceLookupTracer struct{}

func (sourceLookupTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if lookup, ok := ctx.Value(sourceLookupKey{}).(*sourceLookup); ok {
		for _, arg := range data.Args {
			if id, ok := arg.(uuid.UUID); ok && id == lookup.id {
				lookup.read = true
			}
		}
	}
	return ctx
}

func (sourceLookupTracer) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}
