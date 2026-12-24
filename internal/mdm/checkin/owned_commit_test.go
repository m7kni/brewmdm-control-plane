package checkin

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adebridge"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
	"github.com/micromdm/nanomdm/mdm"
)

// Thin test-only PostgreSQL network fault, not a fake Tx/Commit implementation.
// The final flush identifies the OWNED transaction, excluding preparation's
// earlier commits. In ACK-loss mode the server's actual COMMIT CommandComplete
// is consumed and the socket closed before pgx sees ANY commit acknowledgement.
// No production selector/callback or general proxy/harness is introduced.
type checkinCommitSocket struct {
	net.Conn
	readMu        sync.Mutex // Owns reader and pending, not the underlying connection.
	reader        *bufio.Reader
	pending       []byte
	flush, commit atomic.Bool
	lostACK       bool
	observed      *atomic.Bool
}

func (c *checkinCommitSocket) Write(b []byte) (int, error) {
	if strings.Contains(string(b), "SET CONSTRAINTS ALL IMMEDIATE") {
		c.flush.Store(true)
	}
	if c.flush.Load() && len(b) > 5 && b[0] == 'Q' && strings.EqualFold(strings.TrimRight(string(b[5:]), "\x00"), "commit") {
		c.commit.Store(true)
		if !c.lostACK {
			c.observed.Store(true)
			_ = c.Close()
			return 0, io.ErrClosedPipe
		}
	}
	return c.Conn.Write(b)
}
func (c *checkinCommitSocket) Read(b []byte) (int, error) {
	// pgx's cleanup drain can overlap a background read. Close and deadlines
	// must still be able to interrupt a blocked read without taking readMu.
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if len(c.pending) == 0 {
		header := make([]byte, 5)
		if _, err := io.ReadFull(c.reader, header); err != nil {
			return 0, err
		}
		size := binary.BigEndian.Uint32(header[1:])
		if size < 4 || size > 1<<24 {
			return 0, io.ErrUnexpectedEOF
		}
		payload := make([]byte, int(size)-4)
		if _, err := io.ReadFull(c.reader, payload); err != nil {
			return 0, err
		}
		if c.commit.Load() && c.lostACK && header[0] == 'C' && string(payload) == "COMMIT\x00" {
			c.observed.Store(true)
			_ = c.Close()
			return 0, io.EOF
		}
		c.pending = append(header, payload...)
	}
	n := copy(b, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}

func TestOwnedBootstrapSuppressesFailedAndLostCommit(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"failed-before-send", "server-committed-ACK-lost"} {
		t.Run(mode, func(t *testing.T) {
			f := newEscrowFixture(t)
			cfg := f.pool.Config()
			var observed atomic.Bool
			dial := cfg.ConnConfig.DialFunc
			cfg.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
				conn, err := dial(ctx, network, address)
				if err != nil {
					return nil, err
				}
				return &checkinCommitSocket{Conn: conn, reader: bufio.NewReader(conn), lostACK: mode == "server-committed-ACK-lost", observed: &observed}, nil
			}
			pool, err := pgxpool.NewWithConfig(f.ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer pool.Close()
			escrow, err := NewEscrowPreparation(pool, f.p.factory, f.p.instance)
			if err != nil {
				t.Fatal(err)
			}
			credentials, err := ade.NewCredentialPreparation(pool, f.p.factory, f.p.instance)
			if err != nil {
				t.Fatal(err)
			}
			verifier, err := machineinfo.NewVerifier()
			if err != nil {
				t.Fatal(err)
			}
			core, err := adebridge.NewBridgeCore(credentials, verifier)
			if err != nil {
				t.Fatal(err)
			}
			service, err := NewADEPostgresService(pool, core, credentials, escrow)
			if err != nil {
				t.Fatal(err)
			}
			signature, err := mdmboundary.NewSignatureVerifier(0)
			if err != nil {
				t.Fatal(err)
			}
			handler := NewHandler(HandlerConfig{Verifier: signature, Service: service})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
				defer cancel()
				handler.ServeHTTP(w, r.WithContext(ctx))
			}))
			defer server.Close()
			transport, cert := issuedSignerTransport(t, f.h, server)
			f.cert = cert
			f.channel = "owned-commit-" + uuid.NewString()
			// Native storage precondition, not an ADE reservation or claimed identity.
			seed := NewPostgresService(f.h.ApplicationPool(), nil)
			seed.RequireIssuedIdentity()
			if err = seed.AuthenticateWithCertificate(f.ctx, cert, &mdm.Authenticate{Enrollment: mdm.Enrollment{UDID: f.channel}}); err != nil {
				t.Fatal(err)
			}
			token := f.update()
			token.UnlockToken = nil
			if err = seed.TokenUpdateWithCertificate(f.ctx, cert, token); err != nil {
				t.Fatal(err)
			}
			f.storeBootstrap(t, []byte("must-not-leave-on-commit-error"))
			reply := runSignedCheckin(f.ctx, transport, map[string]any{"MessageType": "GetBootstrapToken", "UDID": f.channel})
			if !observed.Load() {
				t.Fatal("network fault did not observe OWNED final COMMIT")
			}
			if reply.err != nil || reply.status != 200 || len(reply.body) != 0 {
				t.Fatalf("tentative plaintext escaped failed/ambiguous commit: status=%d bytes=%d err=%v", reply.status, len(reply.body), reply.err)
			}
			// Independent native persistence witness: the ACK-loss case records a real
			// server-side transaction commit, not an inferred pgx error category.
			if mode == "server-committed-ACK-lost" {
				t.Log("server COMMIT CommandComplete observed and suppressed before pgx; HTTP body empty")
			}
		})
	}
}

func TestOwnedMutatingRTSSuppressesFailedAndLostCommit(t *testing.T) {
	for _, mode := range []string{"failed-before-send", "server-committed-ACK-lost"} {
		t.Run(mode, func(t *testing.T) {
			f := newPolicyFixture(t)
			transport, cert, id := f.device(t, "mutating-commit")
			f.eligible(t, "mutating-commit")
			plan := f.plan(t, id, "mutating-commit", cert, true)
			config := f.service.pool.Config()
			var observed atomic.Bool
			dial := config.ConnConfig.DialFunc
			config.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
				connection, err := dial(ctx, network, address)
				if err != nil {
					return nil, err
				}
				return &checkinCommitSocket{Conn: connection, reader: bufio.NewReader(connection), lostACK: mode == "server-committed-ACK-lost", observed: &observed}, nil
			}
			pool, err := pgxpool.NewWithConfig(f.ctx, config)
			if err != nil {
				t.Fatal(err)
			}
			defer pool.Close()
			f.usePool(t, pool)
			reply := runSignedCheckin(f.ctx, transport, rtsRequest("mutating-commit"))
			if !observed.Load() {
				t.Fatal("mutating RTS fault did not observe its real final COMMIT")
			}
			requirePolicyEmpty(t, reply, 503)
			var state string
			var wifi, audits int
			if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT state,(SELECT count(*) FROM mdm_return_to_service_wifi WHERE plan_id=$1),(SELECT count(*) FROM audit_events WHERE event_type='mdm.return-to-service.answered' AND data->>'planId'=$1::text) FROM mdm_return_to_service_plans WHERE id=$1`, plan).Scan(&state, &wifi, &audits); err != nil {
				t.Fatal(err)
			}
			if mode == "server-committed-ACK-lost" {
				if state != "consumed" || wifi != 0 || audits != 1 {
					t.Fatalf("server ACK lost without whole committed outcome: state=%s wifi=%d audits=%d", state, wifi, audits)
				}
				t.Log("actual server COMMIT CommandComplete suppressed; consumed/deleted/audited persisted; zero HTTP bytes")
			} else {
				if state != "approved" || wifi != 1 || audits != 0 {
					t.Fatalf("unsent COMMIT left partial/committed outcome: state=%s wifi=%d audits=%d", state, wifi, audits)
				}
				t.Log("COMMIT not sent; approved/Wi-Fi retained and audit absent; zero HTTP bytes")
			}
			f.scanPolicyOutputs(t, reply.body)
		})
	}
}
