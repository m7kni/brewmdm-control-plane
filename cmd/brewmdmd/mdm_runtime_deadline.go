package main

import (
	"context"
	"net/http"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adebridge"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkinlimits"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
)

// mdmOperationHandler installs one operation context at the original HTTP
// boundary, before body reads, verification or preparation. All collaborators
// receive this SAME context through commit; an earlier caller deadline wins.
// Connect deliberately does not use this wrapper.
func mdmOperationHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), checkinlimits.MaximumOperationDuration())
		defer cancel()
		// A timer alone cannot interrupt a blocked network body read. Bound the
		// transport read too, and close the body on cancellation. Unsupported read
		// deadlines (e.g. in-process recorders) still retain context cancellation.
		controller := http.NewResponseController(w)
		deadline, _ := ctx.Deadline()
		_ = controller.SetReadDeadline(deadline)
		closed := make(chan struct{})
		stop := context.AfterFunc(ctx, func() {
			defer close(closed)
			// Close alone can block behind an in-flight body read. An earlier
			// caller cancellation must interrupt it, not wait for the full bound.
			interrupt := deadline
			if now := time.Now(); now.Before(interrupt) {
				interrupt = now
			}
			_ = controller.SetReadDeadline(interrupt)
			if r.Body != nil {
				_ = r.Body.Close()
			}
		})
		defer func() {
			// A refusal can leave a small unread body. Close/drain it with the
			// ORIGINAL deadline still installed, before net/http.finishRequest
			// gets a chance to drain it after this handler returns. The server
			// then sees EOF (keep-alive) or a closed failed body (teardown).
			if r.Body != nil {
				_ = r.Body.Close()
			}
			// Join an already-started cancellation callback before resetting the
			// transport, so it cannot poison the next keep-alive request.
			if !stop() {
				<-closed
			}
			_ = controller.SetReadDeadline(time.Time{})
		}()
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// Keep the original authority available for lifecycle signing without loading a
// second key or installing a different identity store.
type mdmSCEPHandler struct {
	authority *enrol.SCEPAuthority
	core      *adebridge.BridgeCore
	renewal   *enrol.IdentityRenewal
}

func (h *mdmSCEPHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	mdmOperationHandler(h.authority).ServeHTTP(w, r)
}
