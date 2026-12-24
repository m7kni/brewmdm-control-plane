package obs

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

// NewOutboundTransport wraps only the transport: callers retain their timeout,
// redirect, credential and retry policies. Providers are explicit so construction
// does not depend on registration of process globals.
func NewOutboundTransport(base http.RoundTripper, tp trace.TracerProvider, mp metric.MeterProvider) (http.RoundTripper, error) {
	if tp == nil || mp == nil {
		return nil, errors.New("outbound telemetry providers required")
	}
	if base == nil {
		base = http.DefaultTransport
	}
	duration, err := mp.Meter("brewmdm/outbound").Float64Histogram("http.client.request.duration",
		metric.WithUnit("s"),
		metric.WithExplicitBucketBoundaries(0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 0.75, 1, 2.5, 5, 7.5, 10, 30, 60),
	)
	if err != nil {
		return nil, errors.New("outbound telemetry unavailable")
	}
	return &outboundTransport{base: base, tracer: tp.Tracer("brewmdm/outbound"), duration: duration}, nil
}

type outboundTransport struct {
	base     http.RoundTripper
	tracer   trace.Tracer
	duration metric.Float64Histogram
}

// CloseIdleConnections preserves http.Client's optional transport lifecycle.
func (t *outboundTransport) CloseIdleConnections() {
	if closer, ok := t.base.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

func (t *outboundTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	start := time.Now()
	method := request.Method
	switch method {
	case "":
		method = "GET"
	case "GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH":
	default:
		method = "_OTHER"
	}
	address := request.URL.Hostname()
	attrs := []attribute.KeyValue{attribute.String("server.address", address), attribute.String("http.request.method", method)}
	ctx, span := t.tracer.Start(request.Context(), "HTTP "+method, trace.WithSpanKind(trace.SpanKindClient), trace.WithAttributes(attrs...))
	cloned := request.Clone(ctx)
	// Delete case-insensitively even for callers constructing Header maps directly.
	for key := range cloned.Header {
		switch strings.ToLower(key) {
		case "traceparent", "tracestate", "baggage":
			delete(cloned.Header, key)
		}
	}
	if cloned.Header == nil {
		cloned.Header = make(http.Header)
	}
	if request.URL.Scheme == "https" && address == "signing.brewmdm.app" && (request.Host == "" || request.Host == request.URL.Host) {
		// Only trace identity crosses this boundary, never baggage or vendor tracestate.
		sc := trace.SpanContextFromContext(ctx).WithTraceState(trace.TraceState{})
		propagation.TraceContext{}.Inject(trace.ContextWithSpanContext(ctx, sc), propagation.HeaderCarrier(cloned.Header))
	}
	response, err := t.base.RoundTrip(cloned)
	status := 0
	if response != nil {
		status = response.StatusCode
	}
	var once sync.Once
	finish := func(cause string) {
		once.Do(func() {
			final := attrs
			metricAttrs := []attribute.KeyValue{attribute.String("server.address", address)}
			if response != nil {
				statusAttr := attribute.Int("http.response.status_code", status)
				final = append(final, statusAttr)
				metricAttrs = append(metricAttrs, statusAttr)
			}
			if cause == "" && status >= 400 {
				cause = "http_status"
			}
			if cause != "" {
				final = append(final, attribute.String("error.type", cause))
				span.SetStatus(codes.Error, cause)
			}
			span.SetAttributes(final...)
			t.duration.Record(ctx, time.Since(start).Seconds(), metric.WithAttributes(metricAttrs...))
			span.End()
		})
	}
	if err != nil {
		finish(outboundCause(err))
		return response, err
	}
	if response == nil || response.Body == nil {
		finish("")
		return response, nil
	}
	stop := context.AfterFunc(ctx, func() { finish(outboundCause(ctx.Err())) })
	response.Body = &outboundBody{ReadCloser: response.Body, finish: func(cause string) { stop(); finish(cause) }}
	return response, nil
}

func outboundCause(err error) string {
	switch {
	case err == nil, errors.Is(err, io.EOF):
		return ""
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	}
	var network net.Error
	if errors.As(err, &network) && network.Timeout() {
		return "timeout"
	}
	return "transport"
}

type outboundBody struct {
	io.ReadCloser
	finish func(string)
}

func (b *outboundBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil {
		b.finish(outboundCause(err))
	}
	return n, err
}
func (b *outboundBody) Close() error {
	err := b.ReadCloser.Close()
	b.finish(outboundCause(err))
	return err
}
