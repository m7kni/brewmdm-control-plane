package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"testing"
	"time"
)

type catalogueTestServer struct {
	stopped   chan struct{}
	returned  chan struct{}
	once      sync.Once
	trigger   <-chan struct{}
	listenErr error
	drainErr  error
	drainGate <-chan struct{}
	// deadline closes when the shutdown context the supervisor passed to
	// Shutdown is done; deadlineErr is that context's error, set before close.
	deadline    chan struct{}
	deadlineErr error
}

func (s *catalogueTestServer) ListenAndServe() error {
	defer close(s.returned)
	select {
	case <-s.stopped:
		return http.ErrServerClosed
	case <-s.trigger:
		return s.listenErr
	}
}
func (s *catalogueTestServer) Shutdown(ctx context.Context) error {
	s.once.Do(func() { close(s.stopped) })
	if s.deadline != nil {
		go func() {
			<-ctx.Done()
			s.deadlineErr = ctx.Err()
			close(s.deadline)
		}()
	}
	if s.drainGate != nil {
		select {
		case <-s.drainGate:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return s.drainErr
}

func TestMDMCatalogueSupervisorAllExitPathsJoin(t *testing.T) {
	for _, tc := range []struct{ name, want string }{
		{"parent", ""}, {"maintenance-error", "maintenance scheduler failed"}, {"maintenance-stop", "maintenance scheduler stopped unexpectedly"},
		{"delivery-error", "delivery worker failed"}, {"delivery-stop", "delivery worker stopped unexpectedly"},
		{"outbox-error", "outbox drainer failed"}, {"outbox-stop", "outbox drainer stopped unexpectedly"},
		{"server-error", "HTTP server failed"}, {"server-stop", ""}, {"drain-error", "HTTP server drain failed"},
		{"legacy-timeout", "service shutdown timed out"}, {"drain-timeout", "service shutdown timed out"},
		{"catalogue-error", "MDM catalogue service failed"}, {"catalogue-stop", "MDM catalogue service stopped unexpectedly"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			trigger := make(chan struct{})
			release := make(chan struct{})
			var releaseOnce sync.Once
			// The timeout cases hold the outbox on its own gate until the test
			// ends, so the supervisor's join can only end at its shutdown deadline.
			outboxRelease := make(chan struct{})
			var outboxOnce sync.Once
			drainRelease := make(chan struct{})
			var drainOnce sync.Once
			catalogueStarted := make(chan struct{})
			catalogueCancelled := make(chan struct{})
			catalogueReturned := make(chan struct{})
			var logs catalogueLogBuffer
			logger := slog.New(slog.NewTextHandler(&logs, nil))
			server := &catalogueTestServer{stopped: make(chan struct{}), returned: make(chan struct{})}
			workersReturned := map[string]chan struct{}{"maintenance": make(chan struct{}), "delivery": make(chan struct{}), "outbox": make(chan struct{})}
			if tc.name == "server-error" || tc.name == "server-stop" {
				server.trigger = trigger
				server.listenErr = http.ErrServerClosed
				if tc.name == "server-error" {
					server.listenErr = errors.New("sensitive-server")
				}
			}
			if tc.name == "drain-error" {
				server.drainErr = errors.New("sensitive-drain")
			}
			if tc.name == "drain-timeout" {
				server.drainGate = drainRelease
			}
			if tc.name == "legacy-timeout" || tc.name == "drain-timeout" {
				server.deadline = make(chan struct{})
			}
			service := func(kind string) serviceRunner {
				return catalogueServiceFunc(func(c context.Context) error {
					defer close(workersReturned[kind])
					if (tc.name == "legacy-timeout" || tc.name == "drain-timeout") && kind == "outbox" {
						<-outboxRelease
						return nil
					}
					if tc.name == kind+"-error" || tc.name == kind+"-stop" {
						select {
						case <-trigger:
							if tc.name == kind+"-error" {
								return errors.New("sensitive-worker")
							}
							return nil
						case <-c.Done():
							return nil
						}
					}
					<-c.Done()
					return nil
				})
			}
			catalogue := catalogueServiceFunc(func(c context.Context) error {
				defer close(catalogueReturned)
				close(catalogueStarted)
				if tc.name == "catalogue-error" || tc.name == "catalogue-stop" {
					select {
					case <-trigger:
						if tc.name == "catalogue-error" {
							return errors.New("sensitive-catalogue")
						}
						return nil
					case <-c.Done():
						return nil
					}
				}
				<-c.Done()
				close(catalogueCancelled)
				<-release
				return nil
			})
			// The two timeout cases assert the legacy 25ms deadline and keep it. Every
			// other case asserts the supervisor's own result after a complete join, and
			// the deadline is not under test there: it starts at cancellation, so on a
			// loaded runner it can expire before the joined workers are scheduled and
			// "service shutdown timed out" would win. Those cases get a deadline the
			// test context (5s) bounds, so only the observed joins decide the result.
			shutdownTimeout := 25 * time.Millisecond
			if tc.name != "legacy-timeout" && tc.name != "drain-timeout" {
				shutdownTimeout = 4 * time.Second
			}
			runCtx, stop := context.WithCancel(ctx)
			done := make(chan struct{})
			var result error
			go func() {
				defer close(done)
				result = superviseServicesWithCatalogue(runCtx, server, service("maintenance"), service("delivery"), service("outbox"), shutdownTimeout, &catalogueJoinSlot{service: catalogue, catalogueIOGrace: 5 * time.Millisecond, logger: logger})
			}()
			defer func() {
				stop()
				releaseOnce.Do(func() { close(release) })
				outboxOnce.Do(func() { close(outboxRelease) })
				drainOnce.Do(func() { close(drainRelease) })
				<-done // every test-owned gate has been released above
				// Legacy supervision may abandon workers at 25ms; the TEST still
				// owns and joins every released fixture invocation on all exits.
				<-server.returned
				for _, returned := range workersReturned {
					<-returned
				}
			}()
			select {
			case <-catalogueStarted:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			switch tc.name {
			case "parent", "drain-error", "legacy-timeout", "drain-timeout":
				stop()
			default:
				close(trigger)
			}
			if tc.name != "catalogue-error" && tc.name != "catalogue-stop" {
				select {
				case <-catalogueCancelled:
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
				catalogueAwait(ctx, t, func() bool { return logs.Count("MDM catalogue IO grace exhausted; waiting for service join") == 1 })
				// For the timeout case, wait until the ORIGINAL legacy 25ms shutdown
				// context has expired while the catalogue is still gated, so its outcome
				// must stay latched. Wall time is not that event: the context's timer
				// fires on its own goroutine, which a loaded runner can start late.
				if tc.name == "legacy-timeout" || tc.name == "drain-timeout" {
					select {
					case <-server.deadline:
					case <-ctx.Done():
						t.Fatal(ctx.Err())
					}
					if !errors.Is(server.deadlineErr, context.DeadlineExceeded) {
						t.Fatalf("shutdown context ended by %v, not its deadline", server.deadlineErr)
					}
				}
				select {
				case <-done:
					t.Fatal("returned at diagnostic/legacy horizon before catalogue join")
				default:
				}
				releaseOnce.Do(func() { close(release) })
			}
			select {
			case <-done:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			select {
			case <-catalogueReturned:
			default:
				t.Fatal("Run not joined")
			}
			got := ""
			if result != nil {
				got = result.Error()
			}
			if got != tc.want {
				t.Fatalf("result=%q want %q", got, tc.want)
			}
		})
	}
}

func TestMDMCatalogueSupervisorValidatesBeforeLaunch(t *testing.T) {
	var started bool
	service := catalogueServiceFunc(func(context.Context) error { started = true; return nil })
	for _, slot := range []*catalogueJoinSlot{{service: service, catalogueIOGrace: time.Second}, {service: service, logger: slog.Default()}, {catalogueIOGrace: time.Second, logger: slog.Default()}} {
		if err := superviseServicesWithCatalogue(context.Background(), newBlockingHTTPServer(), service, service, service, time.Second, slot); err == nil {
			t.Fatal("invalid slot accepted")
		}
	}
	if started {
		t.Fatal("invalid dependencies started a worker")
	}
}
