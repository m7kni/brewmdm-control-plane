package obs

import (
	"errors"
	"net/http"

	"go.opentelemetry.io/otel"
)

// OutboundTransport binds the existing process providers at request time, without
// registering globals or requiring a particular startup ordering. Instrument
// construction failure refuses the request; it never falls back to a plain client.
func OutboundTransport(base http.RoundTripper) http.RoundTripper {
	if _, wrapped := base.(*globalOutboundTransport); wrapped {
		return base
	}
	return &globalOutboundTransport{base: base}
}

type globalOutboundTransport struct{ base http.RoundTripper }

func (t *globalOutboundTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	transport, err := NewOutboundTransport(t.base, otel.GetTracerProvider(), otel.GetMeterProvider())
	if err != nil {
		return nil, errors.New("outbound telemetry unavailable")
	}
	return transport.RoundTrip(request)
}

// Keep http.Client.CloseIdleConnections effective through the wrapper.
func (t *globalOutboundTransport) CloseIdleConnections() {
	base := t.base
	if base == nil {
		base = http.DefaultTransport
	}
	if closer, ok := base.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}
