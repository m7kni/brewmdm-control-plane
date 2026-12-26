package checkin

import (
	"bytes"
	"context"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adebridge"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
	"github.com/micromdm/nanomdm/mdm"
)

func TestSignedPlatformAndGenerationEndpointFence(t *testing.T) {
	t.Parallel()
	h := signerHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	pool := h.ApplicationPool()
	var fault checkoutReadFault
	config := pool.Config()
	config.ConnConfig.Tracer = &fault
	traced, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(traced.Close)
	service := NewPostgresService(traced, nil)
	service.RequireIssuedIdentity()
	service.WithDeclarativeEngine(declarative.NewPostgresEngine(pool, false))
	verifier, err := mdmboundary.NewSignatureVerifier(0)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(NewHandler(HandlerConfig{Verifier: verifier, Service: service}))
	defer server.Close()
	a, cert := issuedSignerTransport(t, h, server)
	b, _ := issuedSuccessorTransport(t, h, server, cert)
	const channel = "platform-fence"
	requireSignedStatus(ctx, t, a, raceAuthenticate(channel), 200)
	requireSignedStatus(ctx, t, a, raceToken(t, channel, "A"), 200)
	var id, original uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT e.id,d.authentication_generation FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.normalised_id=$1`, channel).Scan(&id, &original); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'platform test')`, id); err != nil {
		t.Fatal(err)
	}
	endpoint, owner := uuid.New(), uuid.New()
	if _, err := rolefixture.Create(ctx, pool, rolefixture.RoleSpec{UserID: owner, Role: "owner"}); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,'agent','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, endpoint, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,$2,$3,'verified','verified','{}',$4,clock_timestamp())`, uuid.New(), channel, endpoint, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	message := &mdm.DeclarativeManagement{Enrollment: mdm.Enrollment{UDID: channel}, MessageType: mdm.MessageType{MessageType: "DeclarativeManagement"}, Endpoint: "status", Data: []byte(`{"StatusItems":{"device.model.family":"Mac","device.model.identifier":"VirtualMac2,1","device.operating-system.family":"macOS","device.operating-system.version":"26.0"},"Errors":[]}`)}
	before := statusStateSnapshot(t, h, id, channel)
	lifecycle := lifecycleSnapshot(t, h, channel)
	checkout := &mdm.CheckOut{Enrollment: mdm.Enrollment{UDID: channel}, MessageType: mdm.MessageType{MessageType: "CheckOut"}}
	holder, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(context.Background()) }()
	if _, err := holder.Exec(ctx, `SELECT id FROM managed_endpoints WHERE id=$1 FOR UPDATE`, endpoint); err != nil {
		t.Fatal(err)
	}
	requireSignedStatus(ctx, t, a, message, 503)
	requireSignedStatus(ctx, t, b, raceAuthenticate(channel), 503)
	requireSignedStatus(ctx, t, a, raceToken(t, channel, "retry"), 503)
	// CheckOut waits for this endpoint instead: TestSignedCheckOutWaitsForBusyEndpoint.
	if !bytes.Equal(before, statusStateSnapshot(t, h, id, channel)) || !bytes.Equal(lifecycle, lifecycleSnapshot(t, h, channel)) {
		t.Fatal("contested report or replacement left committed effects")
	}
	if err := holder.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	// Cancel only the post-lock statement, not the HTTP request. This is a
	// temporary lookup failure, not evidence against the authenticated signer.
	fault.armed.Store(true)
	requireSignedStatus(ctx, t, a, checkout, 503)
	if fault.armed.Load() {
		t.Fatal("post-lock channel read not reached")
	}
	if !bytes.Equal(lifecycle, lifecycleSnapshot(t, h, channel)) {
		t.Fatal("failed lookup changed enrolment")
	}
	requireSignedStatus(ctx, t, a, message, 200)
	var platform string
	if err := pool.QueryRow(ctx, `SELECT platform FROM mdm_devices WHERE device_channel_id=$1`, channel).Scan(&platform); err != nil || platform != "macos" {
		t.Fatalf("committed platform %q: %v", platform, err)
	}
	requireSignedStatus(ctx, t, b, raceAuthenticate(channel), 200)
	var rotated uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT authentication_generation FROM mdm_devices WHERE device_channel_id=$1`, channel).Scan(&rotated); err != nil || rotated == original {
		t.Fatalf("generation not replaced: %v", err)
	}
}

func TestSignedCheckOutInitialLookupFailure(t *testing.T) {
	t.Parallel()
	h := signerHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	for _, tc := range []struct{ name, query string }{
		{"automatic", "SELECT p.challenge_sha256,p.server_id,b.state"},
		{"manual", "-- name: GetMDMEnabledEnrolmentIDByNormalisedID"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fault := &checkoutReadFault{prefix: tc.query}
			config := h.ApplicationPool().Config()
			config.ConnConfig.Tracer = fault
			pool, err := pgxpool.NewWithConfig(ctx, config)
			if err != nil {
				t.Fatal(err)
			}
			defer pool.Close()
			service := NewPostgresService(pool, nil)
			service.RequireIssuedIdentity()
			// Enable discovery. Neither lookup should reach bridge maintenance.
			service.adeCore = &adebridge.BridgeCore{}
			verifier, err := mdmboundary.NewSignatureVerifier(0)
			if err != nil {
				t.Fatal(err)
			}
			server := httptest.NewServer(NewHandler(HandlerConfig{Verifier: verifier, Service: service}))
			defer server.Close()
			signer, _ := issuedSignerTransport(t, h, server)
			channel := "checkout-lookup-" + tc.name
			requireSignedStatus(ctx, t, signer, raceAuthenticate(channel), 200)
			requireSignedStatus(ctx, t, signer, raceToken(t, channel, "A"), 200)
			before := lifecycleSnapshot(t, h, channel)
			msg := &mdm.CheckOut{Enrollment: mdm.Enrollment{UDID: channel}, MessageType: mdm.MessageType{MessageType: "CheckOut"}}
			fault.armed.Store(true)
			requireSignedStatus(ctx, t, signer, msg, 503)
			if fault.armed.Load() {
				t.Fatal("expected lookup not reached")
			}
			if !bytes.Equal(before, lifecycleSnapshot(t, h, channel)) {
				t.Fatal("failed lookup changed enrolment")
			}
			requireSignedStatus(ctx, t, signer, msg, 200)
			// A subsequent request for a checked-out enrolment is a lifecycle rejection.
			requireSignedStatus(ctx, t, signer, msg, 400)
		})
	}
}

// A device does not reliably resend CheckOut, so a signed CheckOut waits for
// an agent request holding the linked endpoint, bounded by the request. It
// commits nothing while the endpoint is held and completes once it is free.
func TestSignedCheckOutWaitsForBusyEndpoint(t *testing.T) {
	t.Parallel()
	h := signerHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	pool := h.ApplicationPool()
	service := NewPostgresService(pool, nil)
	service.RequireIssuedIdentity()
	verifier, err := mdmboundary.NewSignatureVerifier(0)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(NewHandler(HandlerConfig{Verifier: verifier, Service: service}))
	defer server.Close()
	signer, _ := issuedSignerTransport(t, h, server)
	const channel = "checkout-wait"
	requireSignedStatus(ctx, t, signer, raceAuthenticate(channel), 200)
	requireSignedStatus(ctx, t, signer, raceToken(t, channel, "A"), 200)
	endpoint, owner := uuid.New(), uuid.New()
	if _, err := rolefixture.Create(ctx, pool, rolefixture.RoleSpec{UserID: owner, Role: "owner"}); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,'agent','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, endpoint, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,$2,$3,'verified','verified','{}',$4,clock_timestamp())`, uuid.New(), channel, endpoint, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	before := lifecycleSnapshot(t, h, channel)
	agent, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = agent.Rollback(context.Background()) }()
	if _, err := agent.Exec(ctx, `SELECT id FROM managed_endpoints WHERE id=$1 FOR UPDATE`, endpoint); err != nil {
		t.Fatal(err)
	}
	replied := make(chan signedReply, 1)
	go func() {
		replied <- runSignedCheckin(ctx, signer, map[string]any{"MessageType": "CheckOut", "UDID": channel})
	}()
	for waiting := false; !waiting; {
		select {
		case reply := <-replied:
			t.Fatalf("CheckOut did not wait for the busy endpoint: %+v", reply)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
		if err := h.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type='Lock' AND query LIKE '%managed_endpoints /* mdm_agent_device_correlations */%')`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(before, lifecycleSnapshot(t, h, channel)) {
		t.Fatal("CheckOut changed the enrolment while the endpoint was held")
	}
	if err := agent.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if reply := <-replied; reply.err != nil || reply.status != 200 {
		t.Fatalf("CheckOut after the endpoint cleared: %+v", reply)
	}
	var ended bool
	if err := pool.QueryRow(ctx, `SELECT NOT enabled AND checked_out FROM mdm_enrolments WHERE device_channel_id=$1`, channel).Scan(&ended); err != nil || !ended {
		t.Fatalf("CheckOut did not end the enrolment: %v", err)
	}
}

// Another writer may briefly hold only the linked Mac's channel. CheckOut
// keeps retrying that channel for a bounded time instead of refusing, and
// completes once it is free.
func TestSignedCheckOutRetriesBusyChannel(t *testing.T) {
	t.Parallel()
	h := signerHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	pool := h.ApplicationPool()
	service := NewPostgresService(pool, nil)
	service.RequireIssuedIdentity()
	verifier, err := mdmboundary.NewSignatureVerifier(0)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(NewHandler(HandlerConfig{Verifier: verifier, Service: service}))
	defer server.Close()
	signer, _ := issuedSignerTransport(t, h, server)
	const channel = "checkout-channel"
	requireSignedStatus(ctx, t, signer, raceAuthenticate(channel), 200)
	requireSignedStatus(ctx, t, signer, raceToken(t, channel, "A"), 200)
	endpoint, owner := uuid.New(), uuid.New()
	if _, err := rolefixture.Create(ctx, pool, rolefixture.RoleSpec{UserID: owner, Role: "owner"}); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,'agent','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, endpoint, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,$2,$3,'verified','verified','{}',$4,clock_timestamp())`, uuid.New(), channel, endpoint, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	before := lifecycleSnapshot(t, h, channel)
	holder, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(context.Background()) }()
	if err := mdmboundary.LockDeviceChannel(ctx, holder, channel); err != nil {
		t.Fatal(err)
	}
	replied := make(chan signedReply, 1)
	go func() {
		replied <- runSignedCheckin(ctx, signer, map[string]any{"MessageType": "CheckOut", "UDID": channel})
	}()
	select {
	case reply := <-replied:
		t.Fatalf("CheckOut refused a briefly busy channel: %+v", reply)
	case <-time.After(500 * time.Millisecond):
	}
	if !bytes.Equal(before, lifecycleSnapshot(t, h, channel)) {
		t.Fatal("CheckOut changed the enrolment while the channel was held")
	}
	if err := holder.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if reply := <-replied; reply.err != nil || reply.status != 200 {
		t.Fatalf("CheckOut after the channel cleared: %+v", reply)
	}
	var ended bool
	if err := pool.QueryRow(ctx, `SELECT NOT enabled AND checked_out FROM mdm_enrolments WHERE device_channel_id=$1`, channel).Scan(&ended); err != nil || !ended {
		t.Fatalf("CheckOut did not end the enrolment: %v", err)
	}
}

// After ADE target discovery the CheckOut transaction may fail to open. That
// is not a signer or lifecycle refusal, so the device must get a retryable
// 503 rather than an empty success with no transition.
func TestADECheckOutBeginFailureIsRetryable(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	graph, _, id := activeADEBridge(ctx, t)
	fault := &adeCheckoutBeginFault{}
	config := graph.f.pool.Config()
	config.ConnConfig.Tracer = fault
	traced, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(traced.Close)
	graph.service.pool = traced
	before := lifecycleSnapshot(t, graph.f.h, graph.f.channel)
	checkout := map[string]any{"MessageType": "CheckOut", "UDID": graph.f.channel}
	fault.armed.Store(true)
	reply := runSignedCheckin(ctx, graph.transport, checkout)
	if fault.armed.Load() || fault.discovered.Load() {
		t.Fatal("ADE CheckOut transaction open was not reached after discovery")
	}
	if reply.err != nil || reply.status != 503 {
		t.Fatalf("failed transaction open reply=%+v, want 503", reply)
	}
	if !bytes.Equal(before, lifecycleSnapshot(t, graph.f.h, graph.f.channel)) || adeBridgeState(ctx, t, graph) != "active" {
		t.Fatal("failed transaction open changed the enrolment or bridge")
	}
	if reply := runSignedCheckin(ctx, graph.transport, checkout); reply.err != nil || reply.status != 200 {
		t.Fatalf("CheckOut retry reply=%+v", reply)
	}
	var ended bool
	if err := graph.f.pool.QueryRow(ctx, `SELECT NOT enabled AND checked_out FROM mdm_enrolments WHERE id=$1`, id).Scan(&ended); err != nil || !ended || adeBridgeState(ctx, t, graph) != "checked-out" {
		t.Fatalf("CheckOut retry did not end the ADE epoch: ended=%v err=%v", ended, err)
	}
}

// adeCheckoutBeginFault cancels the first transaction open after the
// initial ADE discovery read, leaving discovery itself intact.
type adeCheckoutBeginFault struct{ armed, discovered atomic.Bool }

func (f *adeCheckoutBeginFault) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.HasPrefix(data.SQL, "SELECT p.challenge_sha256,p.server_id,b.state") && f.armed.CompareAndSwap(true, false) {
		f.discovered.Store(true)
	} else if strings.HasPrefix(strings.ToLower(data.SQL), "begin") && f.discovered.CompareAndSwap(true, false) {
		canceled, cancel := context.WithCancel(ctx)
		cancel()
		return canceled
	}
	return ctx
}
func (*adeCheckoutBeginFault) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

type checkoutReadFault struct {
	armed  atomic.Bool
	prefix string
}

func (f *checkoutReadFault) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	match := data.SQL == `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`
	if f.prefix != "" {
		match = strings.HasPrefix(data.SQL, f.prefix)
	}
	if match && f.armed.CompareAndSwap(true, false) {
		canceled, cancel := context.WithCancel(ctx)
		cancel()
		return canceled
	}
	return ctx
}
func (*checkoutReadFault) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}
