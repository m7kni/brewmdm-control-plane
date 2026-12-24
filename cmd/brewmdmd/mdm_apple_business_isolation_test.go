package main

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

// A slow Apple Business pass must never hold the shared MDM maintenance sweep.
// A FIFO blocks the real resolver in open(2) until the fixture releases it.
func TestMDMMaintenanceSweepDoesNotWaitForAppleBusiness(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "v1.json")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skipf("FIFO unavailable on this host: %v", err)
	}
	business, runner := appleBusinessMaintenanceFixture(t, dir)
	started := make(chan struct{})
	business.pass = func(ctx context.Context) {
		close(started)
		// Probe only one custody read so shutdown has one open to release.
		_, _ = business.client.CredentialStatus(ctx)
	}
	ctx, stop := context.WithCancel(t.Context())
	workerDone := make(chan error, 1)
	go func() { workerDone <- business.Run(ctx) }()
	defer func() {
		stop()
		deadline := time.NewTimer(5 * time.Second)
		defer deadline.Stop()
		retry := time.NewTicker(10 * time.Millisecond)
		defer retry.Stop()
		for {
			select {
			case err := <-workerDone:
				if err != nil {
					t.Errorf("Apple Business fixture shutdown returned an unexpected error (%T)", err)
				}
				return
			case <-retry.C:
				// #nosec G304 -- the test's own FIFO under t.TempDir.
				if writer, err := os.OpenFile(path, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
					_ = writer.Close()
				}
			case <-deadline.C:
				t.Error("the Apple Business fixture did not stop after releasing custody")
				return
			}
		}
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("Apple Business pass did not start")
	}
	sweepCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- runner.sweep(sweepCtx) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("sweep: %v", err)
		}
	case <-sweepCtx.Done():
		t.Fatal("the shared maintenance sweep waited on Apple Business work")
	}
}

// The combined maintenance runner starts Apple Business beside the MDM
// sweep and stops both. Each pass has its own deadline.
func TestMDMMaintenanceRunsAppleBusinessPassesWithTheirOwnDeadline(t *testing.T) {
	business, runner := appleBusinessMaintenanceFixture(t, t.TempDir())
	maintenance := combinedServiceRunner{services: []serviceRunner{runner, business}}
	if business.passTimeout != mdmAppleBusinessPassTimeout || business.interval != mdmAppleBusinessInterval {
		t.Fatalf("pass timeout %s interval %s", business.passTimeout, business.interval)
	}
	business.interval = 20 * time.Millisecond
	passes := make(chan time.Duration, 16)
	business.pass = func(ctx context.Context) {
		deadline, bounded := ctx.Deadline()
		if !bounded {
			passes <- -1
			return
		}
		select {
		case passes <- time.Until(deadline):
		case <-ctx.Done():
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stopped := make(chan error, 1)
	go func() { stopped <- maintenance.Run(ctx) }()
	for range 2 {
		select {
		case remaining := <-passes:
			if remaining <= 0 || remaining > mdmAppleBusinessPassTimeout {
				t.Fatalf("a pass ran without its own deadline (%s left)", remaining)
			}
		case <-time.After(30 * time.Second):
			t.Fatal("the Apple Business loop did not run")
		}
	}
	cancel()
	select {
	case err := <-stopped:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(60 * time.Second):
		t.Fatal("the runner did not stop with its Apple Business loop")
	}
}

func appleBusinessMaintenanceFixture(t *testing.T, dir string) (*appleBusinessRuntime, *periodicMDMMaintenanceRunner) {
	t.Helper()
	h := startLedgerSchemaHarness(t)
	process := config.Config{PublicOrigin: firstOwnerOrigin, MDM: &config.MDMConfig{}, AppleBusinessCustodyDir: dir}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	publisher := &countingPublisher{}
	settings := runtimesettings.Static{runtimesettings.AppleBusinessBinding.Key(): "server-1@v1"}
	business, err := newAppleBusinessRuntime(t.Context(), process, settings, h.ApplicationPool(), publisher, logger, nil)
	if err != nil || business == nil {
		t.Fatalf("Apple Business composition: %v", err)
	}
	service, err := newMDMMaintenanceRuntime(process, h.ApplicationPool(), audit.NewPostgresAppender(), nil, publisher, logger)
	if err != nil {
		t.Fatal(err)
	}
	runner := service.(*periodicMDMMaintenanceRunner)
	runner.tlsExpiry = nil // no handshake to the synthetic origin
	return business, runner
}
