package obs

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/metric"
)

type failingOutboundMeterProvider struct{ metric.MeterProvider }

func (p failingOutboundMeterProvider) Meter(string, ...metric.MeterOption) metric.Meter {
	return failingOutboundMeter{}
}

type failingOutboundMeter struct{ metric.Meter }

func (m failingOutboundMeter) Float64Histogram(string, ...metric.Float64HistogramOption) (metric.Float64Histogram, error) {
	return nil, errors.New("sensitive-marker")
}
func (m failingOutboundMeter) Int64Counter(string, ...metric.Int64CounterOption) (metric.Int64Counter, error) {
	return nil, errors.New("sensitive-marker")
}

func TestOutboundInstrumentFailureRefusesNetworkWithClosedError(t *testing.T) {
	old := otel.GetMeterProvider()
	otel.SetMeterProvider(failingOutboundMeterProvider{})
	defer otel.SetMeterProvider(old)
	called := false
	transport := OutboundTransport(outboundRoundTripFunc(func(*http.Request) (*http.Response, error) { called = true; return nil, nil }))
	request, _ := http.NewRequest("GET", "https://signing.brewmdm.app", nil)
	response, err := transport.RoundTrip(request)
	if response != nil && response.Body != nil {
		if closeErr := response.Body.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	}
	if err == nil || strings.Contains(err.Error(), "sensitive-marker") || called {
		t.Fatal("instrument failure fell back or disclosed cause")
	}
	if _, err := NewOutboundTransport(nil, otel.GetTracerProvider(), otel.GetMeterProvider()); err == nil || strings.Contains(err.Error(), "sensitive-marker") {
		t.Fatal("explicit construction disclosed cause")
	}
	if _, end, err := StartMDMPushAttempt(context.Background()); err == nil || end != nil || strings.Contains(err.Error(), "sensitive-marker") {
		t.Fatal("push instrument failure not closed")
	}
}
