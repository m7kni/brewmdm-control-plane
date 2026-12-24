package main

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/credentialalarm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/nodes"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// Each serving node checks its own view of the device path. A valid TLS
// handshake with a proxy alone says nothing about the tunnel behind it.
type deviceWatch struct {
	origin string
	client *http.Client
	cutoff time.Time
	health *nodes.LocalHealth
	logger *slog.Logger
}

func newDeviceWatch(origin string, routes *httpapi.MDMRoutesConfig, health *nodes.LocalHealth, logger *slog.Logger) serviceRunner {
	if routes == nil || routes.SCEP == nil || origin == "" {
		return idleServiceRunner{}
	}
	// If the CA failed to load, the local routes return 503. A working
	// sibling behind the same load balancer must not hide this failure.
	handler, ok := routes.SCEP.(*mdmSCEPHandler)
	if !ok || handler.authority == nil || handler.authority.Certificate == nil {
		health.DevicePathUnavailable.Store(true)
		return idleServiceRunner{}
	}
	watch := &deviceWatch{
		origin: origin, health: health, logger: logger,
		client: &http.Client{
			Transport:     obs.OutboundTransport(http.DefaultTransport),
			Timeout:       mdmMaintenanceCadence,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
	// Issuance stops before the certificate expires. Give the operator
	// the normal credential lead time before that earlier date.
	watch.cutoff = handler.authority.Certificate.NotAfter.Add(-handler.authority.RenewalWindow)
	return watch
}

func (watch *deviceWatch) Run(ctx context.Context) error {
	ticker := time.NewTicker(mdmMaintenanceCadence)
	defer ticker.Stop()
	// Allow the local listener to start before sending the first request.
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			watch.check(ctx, time.Now())
		}
	}
}

func (watch *deviceWatch) check(ctx context.Context, now time.Time) {
	if !watch.cutoff.IsZero() {
		_, due := credentialalarm.WindowAt(now, watch.cutoff)
		if !watch.health.IssuerRenewalDue.Swap(due) && due {
			watch.logger.WarnContext(ctx, "Renew the enrolment issuing CA before its renewal guard starts")
		}
	}
	failed := !watch.reached(ctx)
	if ctx.Err() == nil && !watch.health.DevicePathUnavailable.Swap(failed) && failed {
		watch.logger.WarnContext(ctx, "Device origin SCEP check failed. Check DNS, TLS, the proxy or tunnel and the enrolment authority.")
	}
}

func (watch *deviceWatch) reached(ctx context.Context) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, watch.origin+"/mdm/v1/scep?operation=GetCACaps", nil)
	if err != nil || req.URL.Scheme != "https" || req.URL.User != nil {
		return false
	}
	req.Header.Set("Cache-Control", "no-cache")
	resp, err := watch.client.Do(req)
	if err != nil {
		return false
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	// Reject a sign-in page or a proxy's success page even with HTTP 200.
	data, err := io.ReadAll(io.LimitReader(resp.Body, int64(len(enrol.SCEPCapabilities)+1)))
	return err == nil && string(data) == enrol.SCEPCapabilities
}
