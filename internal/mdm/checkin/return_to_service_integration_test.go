package checkin

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

// Synthetic, schema-derived Apple check-ins over real CMS-signed HTTP and the
// application-role Postgres service. This is not a device recording.
func TestCheckinPolicyWireBaseline(t *testing.T) {
	t.Parallel()
	h := signerHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	service := NewPostgresService(h.ApplicationPool(), nil)
	service.RequireIssuedIdentity()
	verifier, err := mdmboundary.NewSignatureVerifier(0)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(NewHandler(HandlerConfig{Verifier: verifier, Service: service}))
	defer server.Close()
	transport, _ := issuedSignerTransport(t, h, server)
	const channel = "synthetic-policy-baseline"
	requireSignedStatus(ctx, t, transport, raceAuthenticate(channel), 200)
	requireSignedStatus(ctx, t, transport, raceToken(t, channel, "baseline"), 200)
	for _, serviceType := range []string{"com.apple.maid", "com.apple.watch.pairing", "com.example.unknown"} {
		reply := runSignedCheckin(ctx, transport, map[string]any{"MessageType": "GetToken", "UDID": channel, "TokenServiceType": serviceType, "TokenParameters": map[string]any{"SecurityToken": "00000000-0000-4000-8000-000000000001", "PhoneUDID": channel, "WatchUDID": "synthetic-watch"}})
		if reply.err != nil || reply.status != 400 || len(reply.body) != 0 {
			t.Errorf("GetToken %s status=%d bytes=%d err=%v want400 empty", serviceType, reply.status, len(reply.body), reply.err)
		}
	}
	reply := runSignedCheckin(ctx, transport, map[string]any{"MessageType": "ReturnToService", "UDID": channel})
	requireRTS(t, reply, false)
}
