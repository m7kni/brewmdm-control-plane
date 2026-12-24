package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/appletrust"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/softwareupdate"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// The pool and transport are borrowed. Only Run's synchronous Poller stack and
// ticker belong to this service; legacy MDM sweeps remain independently paced.
type mdmCatalogueRunner struct {
	poller  *softwareupdate.Poller
	cadence time.Duration
	logger  *slog.Logger
}

func newMDMCatalogueRuntime(process config.Config, pool *pgxpool.Pool, transport http.RoundTripper, logger *slog.Logger) (serviceRunner, error) {
	if process.MDM == nil {
		return idleServiceRunner{}, nil
	}
	if pool == nil || transport == nil {
		return nil, errors.New("MDM catalogue dependencies are unavailable")
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &mdmCatalogueRunner{poller: softwareupdate.NewPoller(pool, transport), cadence: mdmMaintenanceCadence, logger: logger}, nil
}

func (runner *mdmCatalogueRunner) Run(ctx context.Context) error {
	if ctx == nil || runner == nil || runner.poller == nil || runner.cadence <= 0 || runner.logger == nil {
		return errors.New("MDM catalogue dependencies are unavailable")
	}
	ticker := time.NewTicker(runner.cadence)
	defer ticker.Stop()
	for {
		if ctx.Err() != nil {
			return nil
		}
		runner.poll(ctx)
		if ctx.Err() != nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

func (runner *mdmCatalogueRunner) poll(ctx context.Context) {
	result, err := runner.poller.PollIfDue(ctx)
	class := result.FailureClass
	if err != nil {
		class = "internal"
	}
	if ctx.Err() == nil && class != "" {
		runner.logger.WarnContext(ctx, "MDM catalogue poll skipped", "error_class", class)
	}
}

// cataloguePollTransport extends the shared transport's trust only in a clone.
// The poller fixes the HTTPS origin and does not follow redirects.
func cataloguePollTransport(base *http.Transport, root *x509.Certificate) (*http.Transport, error) {
	transport := base.Clone()
	if transport.TLSClientConfig == nil {
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	roots := transport.TLSClientConfig.RootCAs
	if roots == nil {
		var err error
		roots, err = x509.SystemCertPool()
		if err != nil {
			return nil, errors.New("MDM catalogue could not load system roots")
		}
	} else {
		roots = roots.Clone()
	}
	roots.AddCert(root)
	transport.TLSClientConfig.RootCAs = roots
	return transport, nil
}

// This is the final process handoff used by runServer. It deliberately does not
// move the old full-MDM service out of the legacy combined maintenance group.
func runSupervisedMDMServices(ctx context.Context, process config.Config, pool *pgxpool.Pool, transport http.RoundTripper, logger *slog.Logger, server httpServer, maintenance, delivery, outbox serviceRunner) error {
	// runServer supplies the standard HTTP transport. Fixtures can still supply
	// a synthetic RoundTripper at the process edge.
	if base, ok := transport.(*http.Transport); process.MDM != nil && ok {
		if base == nil {
			return errors.New("MDM catalogue transport is unavailable")
		}
		root, err := appletrust.RootCertificate()
		if err != nil {
			return err
		}
		dedicated, err := cataloguePollTransport(base, root)
		if err != nil {
			return err
		}
		defer dedicated.CloseIdleConnections()
		transport = dedicated
	}
	catalogue, err := newMDMCatalogueRuntime(process, pool, transport, logger)
	if err != nil {
		return err
	}
	var slot *catalogueJoinSlot
	if process.MDM != nil {
		if logger == nil {
			logger = slog.Default()
		}
		slot = &catalogueJoinSlot{service: observedServiceRunner{service: catalogue, domain: obs.WorkerMaintenance}, catalogueIOGrace: softwareupdate.PollerIOGrace(), logger: logger}
	}
	return superviseServicesWithCatalogue(ctx, server, maintenance, delivery, outbox, 20*time.Second, slot)
}

// Grace is only a diagnostic horizon. No post-start return may abandon this
// slot, even if an untimed local operation outlives its IO grace indefinitely.
type catalogueJoinSlot struct {
	service          serviceRunner
	catalogueIOGrace time.Duration
	logger           *slog.Logger
}
