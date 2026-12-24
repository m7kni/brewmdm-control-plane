//go:build oidc_binary_proof || two_node_proof

package main

import (
	"context"
	"io"
	"net"
	"net/netip"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// Fleet testdb can publish its port on a Docker gateway rather than loopback.
// Pin the relay to the numeric peer of an already-open harness connection, not
// an environment URL or a hostname that could resolve differently on the next dial.
func startBinaryProofDatabaseRelay(t *testing.T, h *testdb.Harness) string {
	t.Helper()
	pool := h.ApplicationPool()
	cfg := pool.Config().ConnConfig
	for _, role := range []*pgxpool.Pool{h.MigrationPool(), h.ReceiptMaintenancePool()} {
		if other := role.Config().ConnConfig; other.Host != cfg.Host || other.Port != cfg.Port || other.Database != cfg.Database {
			t.Fatal("the synthetic database roles must share one testdb endpoint")
		}
	}
	acquireCtx, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	conn, err := pool.Acquire(acquireCtx)
	if err != nil {
		t.Fatal("acquire the synthetic database connection")
	}
	peer, tcp := conn.Conn().PgConn().Conn().RemoteAddr().(*net.TCPAddr)
	conn.Release()
	if !tcp || peer.Port != int(cfg.Port) {
		t.Fatal("the synthetic database connection must use its harness TCP port")
	}
	target := peer.AddrPort()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal("listen on IPv4 loopback for the synthetic database")
	}
	// The daemon cleanup runs first; then close the listener and all active
	// streams and join the relay before the harness closes its role pools.
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	t.Cleanup(func() {
		cancel()
		_ = listener.Close()
		<-done
	})
	go func() {
		defer close(done)
		var streams sync.WaitGroup
		defer streams.Wait()
		for {
			client, err := listener.AcceptTCP()
			if err != nil {
				if ctx.Err() == nil {
					t.Error("accept synthetic database relay connection")
				}
				return
			}
			streams.Go(func() { relayBinaryProofDatabase(ctx, t, client, target) })
		}
	}()
	return listener.Addr().String()
}

func relayBinaryProofDatabase(ctx context.Context, t *testing.T, client *net.TCPConn, target netip.AddrPort) {
	defer func() { _ = client.Close() }()
	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", target.String())
	if err != nil {
		if ctx.Err() == nil {
			t.Error("connect relay to the synthetic database")
		}
		return
	}
	upstream := conn.(*net.TCPConn) // The dial above selects TCP only.
	defer func() { _ = upstream.Close() }()
	stop := context.AfterFunc(ctx, func() {
		_ = client.Close()
		_ = upstream.Close()
	})
	defer stop()

	copied := make(chan struct{})
	go func() {
		defer close(copied)
		_, _ = io.Copy(upstream, client)
		_ = upstream.CloseWrite()
	}()
	_, _ = io.Copy(client, upstream)
	_ = client.CloseWrite()
	<-copied
}

func binaryProofDatabaseURL(pool *pgxpool.Pool, address string) string {
	cfg := pool.Config().ConnConfig
	return (&url.URL{Scheme: "postgres", Host: address,
		User: url.UserPassword(cfg.User, cfg.Password), Path: "/" + cfg.Database, RawQuery: "sslmode=disable"}).String()
}
