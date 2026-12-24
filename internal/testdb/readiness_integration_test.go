package testdb

import (
	"context"
	"errors"
	"io"
	"net"
	"net/url"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/moby/moby/api/types/network"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"
)

// forwardedPostgres changes only the host forwarding edge. Logs, state and
// internal listening checks still come from the actual PostgreSQL container.
type forwardedPostgres struct {
	wait.StrategyTarget
	port network.Port
}

func (target forwardedPostgres) Host(context.Context) (string, error) {
	return "127.0.0.1", nil
}

func (target forwardedPostgres) MappedPort(context.Context, string) (network.Port, error) {
	return target.port, nil
}

func TestPostgresReadinessWaitsForHostForwarding(t *testing.T) {
	isolateDockerConfig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	container, err := postgres.Run(ctx, PostgresImage,
		postgres.WithDatabase("brewmdm_test"), postgres.WithUsername("postgres"),
		postgres.WithPassword("readiness-test"), postgresReadiness())
	if err != nil {
		t.Fatal(err)
	}
	testcontainers.CleanupContainer(t, container)
	upstreamURL, err := container.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(upstreamURL)
	if err != nil {
		t.Fatal(err)
	}

	// Allocate a forwarding address, then keep the forwarding listener absent
	// until the bounded pending witness has completed.
	reservation, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := reservation.Addr().String()
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		t.Fatal(err)
	}
	if err := reservation.Close(); err != nil {
		t.Fatal(err)
	}
	mapped, err := network.ParsePort(port + "/tcp")
	if err != nil {
		t.Fatal(err)
	}
	target := forwardedPostgres{StrategyTarget: container, port: mapped}
	request := testcontainers.GenericContainerRequest{}
	if err := postgresReadiness()(&request); err != nil {
		t.Fatal(err)
	}

	unavailable, unavailableCancel := context.WithTimeout(ctx, time.Second)
	defer unavailableCancel()
	if conn, err := (&net.Dialer{}).DialContext(unavailable, "tcp", address); err == nil {
		_ = conn.Close()
		t.Fatal("controlled forwarding endpoint unexpectedly available")
	} else if !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatalf("expected controlled connection refusal, got: %v", err)
	}
	result := make(chan error, 1)
	waitDone := make(chan struct{})
	go func() {
		defer close(waitDone)
		result <- request.WaitingFor.WaitUntilReady(ctx, target)
	}()
	t.Cleanup(func() {
		cancel()
		<-waitDone
	})
	// Deadline is an observation window, not a sleep used to infer connectivity:
	// the endpoint above is refused and no listener is started before release.
	select {
	case err := <-result:
		t.Fatalf("readiness admitted log-ready PostgreSQL before host forwarding release: %v", err)
	case <-unavailable.Done():
		t.Log("real PostgreSQL is log-ready; production readiness remains pending while host forwarding is refused")
	}

	listener, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	upstreamAddress := parsed.Host
	var forwards sync.WaitGroup
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			forwards.Add(1)
			go func() {
				defer forwards.Done()
				defer func() { _ = client.Close() }()
				server, err := (&net.Dialer{}).DialContext(ctx, "tcp", upstreamAddress)
				if err != nil {
					return
				}
				defer func() { _ = server.Close() }()
				stopClose := context.AfterFunc(ctx, func() {
					_ = client.Close()
					_ = server.Close()
				})
				defer stopClose()
				deadline, _ := ctx.Deadline()
				_ = client.SetDeadline(deadline)
				_ = server.SetDeadline(deadline)
				done := make(chan struct{})
				go func() {
					_, _ = io.Copy(server, client)
					_ = server.(*net.TCPConn).CloseWrite()
					close(done)
				}()
				_, _ = io.Copy(client, server)
				_ = client.(*net.TCPConn).CloseWrite()
				<-done
			}()
		}
	}()
	t.Cleanup(func() {
		cancel()
		_ = listener.Close()
		<-acceptDone
		forwards.Wait()
	})
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("readiness after forwarding release: %v", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	parsed.Host = address
	conn, err := pgx.Connect(ctx, parsed.String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }()
	var answer int
	if err := conn.QueryRow(ctx, "SELECT 42").Scan(&answer); err != nil || answer != 42 {
		t.Fatalf("real PostgreSQL query through released forwarding endpoint: answer=%d error=%v", answer, err)
	}
	t.Log("production readiness completed after release; real PostgreSQL query through mapped endpoint returned 42")
}
