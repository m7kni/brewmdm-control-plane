package main

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
)

// A browser can lose contact with the provider after the redirect without
// sending another request to us. Check discovery from each serving node.
// Never replace the startup binding or make device traffic wait for sign-in.
type signInWatch struct {
	discovery *oidc.DiscoveryAcquirer
	binding   oidc.ClientBinding
	reference oidc.ClientSecretBinding
	failed    atomic.Bool
}

func (w *signInWatch) check(ctx context.Context) {
	probe, cancel := context.WithTimeout(ctx, oidc.DefaultLimits().ProviderRequestTimeout)
	defer cancel()
	_, err := w.discovery.Acquire(probe, w.binding, w.reference, false)
	failed := err != nil
	if ctx.Err() != nil || w.failed.Swap(failed) == failed {
		return
	}
	if failed {
		obs.Logger(ctx).WarnContext(ctx, "Sign-in discovery failed. Check the sign-in provider, DNS and TLS from this node.")
	} else {
		obs.Logger(ctx).InfoContext(ctx, "Sign-in provider discovery recovered.")
	}
}

func (w *signInWatch) Run(ctx context.Context) error {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			w.check(ctx)
		}
	}
}
