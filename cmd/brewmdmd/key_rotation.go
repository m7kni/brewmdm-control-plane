package main

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/nodes"
)

// Wrapping-key rotation across nodes (#4366). Every node reads the instance
// envelope on each seal and open, so the envelope moves to a new wrapping key
// only when no live node lacks it: at start when that is already so, and
// otherwise by the node that holds the maintenance lease.

// wrappingKeyAgreements is how many heartbeats in a row must find every live
// node on the new key before the lease holder moves the envelope. After a
// database outage the holder can look before the other nodes have recorded a
// heartbeat, when none of them counts as live; three more beats give them time.
const wrappingKeyAgreements = 3

// prepareInstanceEnvelope readies the instance envelope for a process that is
// starting, and reports whether it uses the current wrapping key. False means
// a live node does not hold that key yet and the envelope was left alone.
func prepareInstanceEnvelope(ctx context.Context, manager *brewcrypto.InstanceDEKManager) (bool, error) {
	return manager.PrepareWhen(ctx, nodes.EveryLiveNodeHoldsKey)
}

type envelopeRewrapper interface {
	RewrapWhen(context.Context, brewcrypto.RewrapGate) (bool, error)
}

// wrappingKeyRewrapRunner finishes a rotation that was held at start. It is
// scheduled work, so one node runs it, and it tries each interval until the
// envelope uses this node's current key.
type wrappingKeyRewrapRunner struct {
	envelope envelopeRewrapper
	gate     brewcrypto.RewrapGate
	interval time.Duration
	logger   *slog.Logger
}

func (runner wrappingKeyRewrapRunner) Run(ctx context.Context) error {
	if runner.envelope == nil || runner.gate == nil || runner.interval <= 0 || runner.logger == nil || ctx == nil {
		return errors.New("wrapping key rewrap dependencies are unavailable")
	}
	agreed := 0
	settled := func(ctx context.Context, tx pgx.Tx, stored, target uint32) (bool, error) {
		allowed, err := runner.gate(ctx, tx, stored, target)
		if err != nil || !allowed {
			agreed = 0
			return false, err
		}
		agreed++
		return agreed > wrappingKeyAgreements, nil
	}
	ticker := time.NewTicker(runner.interval)
	defer ticker.Stop()
	for held := false; ; {
		step, cancel := context.WithTimeout(ctx, runner.interval)
		current, err := runner.envelope.RewrapWhen(step, settled)
		cancel()
		switch {
		case err != nil:
			agreed = 0
			if ctx.Err() == nil {
				runner.logger.WarnContext(ctx, "the instance key envelope could not be moved to the current wrapping key", "error.type", "unavailable")
			}
		case current:
			if held {
				runner.logger.InfoContext(ctx, "the instance key envelope now uses the current wrapping key")
			}
			// The current key cannot change while this process runs.
			<-ctx.Done()
			return nil
		default:
			held = true
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}
