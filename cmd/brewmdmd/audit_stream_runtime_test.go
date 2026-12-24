package main

import (
	"context"
	"testing"
	"time"
)

type recordingStreamWorker struct{ ran chan struct{} }

func (worker recordingStreamWorker) Run(ctx context.Context, onError func()) {
	close(worker.ran)
	onError()
	<-ctx.Done()
}

// blockingBusyRunner stands in for an outbox drainer that always has work: it
// never returns until the context ends.
type blockingBusyRunner struct{}

func (blockingBusyRunner) Run(ctx context.Context) error {
	<-ctx.Done()
	return nil
}

func TestAuditStreamRunsBesideABusyOutboxAndStopsWithTheSupervisor(t *testing.T) {
	worker := recordingStreamWorker{ran: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	finished := make(chan error, 1)
	go func() {
		finished <- combinedServiceRunner{services: []serviceRunner{blockingBusyRunner{}, auditStreamRunner{worker: worker}}}.Run(ctx)
	}()
	select {
	case <-worker.ran:
	case <-time.After(5 * time.Second):
		t.Fatal("the stream worker did not start while another service was busy")
	}
	select {
	case err := <-finished:
		t.Fatalf("the supervised services returned early: %v", err)
	default:
	}
	cancel()
	select {
	case err := <-finished:
		if err != nil {
			t.Fatalf("shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the stream worker did not stop with its context")
	}
}

func TestAuditStreamRunnerRefusesMissingDependencies(t *testing.T) {
	if err := (auditStreamRunner{}).Run(context.Background()); err == nil {
		t.Fatal("a runner without a worker must refuse to start")
	}
}
