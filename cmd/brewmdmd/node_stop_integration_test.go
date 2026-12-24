package main

import (
	"context"
	"encoding/base64"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	operationtransport "github.com/m7kni/brewmdm-control-plane/internal/transport"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type idleAgent struct{ operationtransport.Service }

func (idleAgent) NextOffer(context.Context, command.DeviceBinding) (protocol.OperationOfferV1, error) {
	return protocol.OperationOfferV1{}, command.ErrNotFound
}

// oneDevice answers with the same binding each time, which a held poll checks.
type oneDevice struct{ binding command.DeviceBinding }

func (device oneDevice) Resolve(context.Context, endpoint.SessionTokenDigest) (command.DeviceBinding, error) {
	return device.binding, nil
}

type heldPolls struct{ held chan struct{} }

func (polls heldPolls) Wait(ctx context.Context, duration time.Duration) error {
	select {
	case polls.held <- struct{}{}:
	default:
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(duration):
		return nil
	}
}

// A container host kills a process that has not stopped 10 seconds after it was
// asked to, and an agent's poll is held for longer than that. The stop must not
// wait for it, or the node never removes its row.
func TestANodeWithAHeldPollStopsInTimeAndRemovesItsRow(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	pool := testdb.StartWithSchema(t, source).ApplicationPool()
	node := registerHandoverNode(ctx, t, pool, source, "node-a", "1.2.3")

	held := make(chan struct{}, 1)
	binding := command.DeviceBinding{EndpointID: uuid.NewString(), KeyID: uuid.NewString(), SessionID: uuid.NewString()}
	router := chi.NewRouter()
	if err := operationtransport.Mount(router, operationtransport.Config{
		Resolver: oneDevice{binding}, Service: idleAgent{}, TrustDevice: func(context.Context, string) {}, Waiter: heldPolls{held},
	}); err != nil {
		t.Fatal(err)
	}
	listening := make(chan string, 1)
	server := &http.Server{Addr: "127.0.0.1:0", ReadHeaderTimeout: 10 * time.Second, Handler: router, BaseContext: func(listener net.Listener) context.Context {
		listening <- listener.Addr().String()
		return context.Background()
	}}
	process, stop := context.WithCancel(ctx)
	defer stop()
	serving, release := drainBeforeStop(process, node.registry, func(context.Context) time.Duration { return 0 }, discardLogger())
	defer release()
	idle := serviceRunnerFunc(func(ctx context.Context) error { <-ctx.Done(); return nil })
	stopped := make(chan error, 1)
	go func() {
		err := superviseServicesWithTimeout(serving, listeningNodeServer{server: server, node: node.registry}, idle, idle, idle, 20*time.Second)
		deregisterNode(node.registry, discardLogger())
		stopped <- err
	}()
	var address string
	select {
	case address = <-listening:
	case <-time.After(30 * time.Second):
		t.Fatal("the node did not start serving")
	}

	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+address+"/agent/v1/operations/poll", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(make([]byte, deviceauthv2.DeviceAuthenticationV2CredentialBytes)))
	answered := make(chan int, 1)
	go func() {
		response, err := (&http.Client{Timeout: time.Minute}).Do(request)
		if err != nil {
			answered <- 0
			return
		}
		_ = response.Body.Close()
		answered <- response.StatusCode
	}()
	select {
	case <-held:
	case status := <-answered:
		t.Fatalf("the poll was answered %d and not held", status)
	case <-time.After(30 * time.Second):
		t.Fatal("the poll was not held")
	}

	stop()
	select {
	case err := <-stopped:
		if err != nil {
			t.Fatalf("stop error = %v", err)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("the node had not stopped 8 seconds after it was told to")
	}
	if status := <-answered; status != http.StatusNoContent {
		t.Fatalf("the held poll was answered %d, want %d", status, http.StatusNoContent)
	}
	var rows int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM control_plane_nodes`).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("rows after a clean stop = %d, %v; want none", rows, err)
	}
}
