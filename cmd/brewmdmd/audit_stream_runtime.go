package main

import (
	"context"
	"errors"
	"log/slog"
)

// auditStreamWorker is the audit log stream's delivery loop
// (auditstream.Service.Run): it returns only when its context ends.
type auditStreamWorker interface {
	Run(ctx context.Context, onError func())
}

// auditStreamRunner runs the stream as its own supervised service, beside the
// magic-link and recovery delivery workers. It does not hang off the outbox
// drainer, so a drainer that always has work cannot starve the stream, and it
// stops with the same context as every other service.
type auditStreamRunner struct {
	worker auditStreamWorker
	logger *slog.Logger
}

func (runner auditStreamRunner) Run(ctx context.Context) error {
	if ctx == nil || runner.worker == nil {
		return errors.New("audit stream worker dependencies are unavailable")
	}
	runner.worker.Run(ctx, func() {
		if runner.logger != nil {
			runner.logger.Error("audit stream delivery unavailable", "error.type", "unavailable")
		}
	})
	return nil
}
