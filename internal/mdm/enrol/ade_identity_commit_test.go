package enrol

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adebridge"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
	"github.com/smallstep/scep"
)

// A physical PostgreSQL socket fault: never a fake Tx/Commit. The owned flush
// excludes preparation commits; ACK-loss consumes real server CommandComplete.
type identityCommitSocket struct {
	net.Conn
	readMu        sync.Mutex // Owns reader and pending, not the underlying connection.
	reader        *bufio.Reader
	pending       []byte
	flush, commit atomic.Bool
	lostACK       bool
	observed      *atomic.Bool
}

func (c *identityCommitSocket) Write(b []byte) (int, error) {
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
func (c *identityCommitSocket) Read(b []byte) (int, error) {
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
func replaceIdentityPool(t *testing.T, f *identityFixture, pool *pgxpool.Pool) {
	t.Helper()
	prep, err := ade.NewCredentialPreparation(pool, f.factory, f.factory.InstanceID())
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := machineinfo.NewVerifier()
	if err != nil {
		t.Fatal(err)
	}
	core, err := adebridge.NewBridgeCore(prep, verifier)
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewADEIdentityStore(pool, core, prep)
	if err != nil {
		t.Fatal(err)
	}
	f.store = store
	f.authority.Challenges, f.authority.Revocations, f.authority.Recorder = store, store, store
}
func TestADESCEPPhysicalCommitSuppressesCertificate(t *testing.T) {
	t.Parallel()
	for _, phase := range []string{"initial", "renewal"} {
		for _, lost := range []bool{false, true} {
			name := "failed-before-send"
			if lost {
				name = "server-committed-ACK-lost"
			}
			t.Run(phase+"/"+name, func(t *testing.T) {
				f := newIdentityFixture(t)
				kind, signer, challenge := scep.PKCSReq, f.clientCert, f.challenge
				if phase == "renewal" {
					signer = f.issued(t)
					activateIdentityFixture(t, f, signer)
					kind, challenge = scep.RenewalReq, ""
				}
				cfg := f.pool.Config()
				dial := cfg.ConnConfig.DialFunc
				var observed atomic.Bool
				cfg.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
					conn, err := dial(ctx, network, address)
					if err != nil {
						return nil, err
					}
					return &identityCommitSocket{Conn: conn, reader: bufio.NewReader(conn), lostACK: lost, observed: &observed}, nil
				}
				pool, err := pgxpool.NewWithConfig(f.ctx, cfg)
				if err != nil {
					t.Fatal(err)
				}
				defer pool.Close()
				replaceIdentityPool(t, f, pool)
				out := f.request(f.ctx, t, kind, signer, f.clientKey, challenge)
				if !observed.Load() {
					t.Fatal("did not reach owned physical COMMIT")
				}
				requireSCEPRefusal(t, out.Code, out.Header().Get("Content-Type"), out.Body.Bytes())
				if phase == "initial" && !lost {
					assertInitialIdentityRollback(t, f)
					return
				}
				var identities, links, issued, renewals int
				err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM mdm_scep_identities),(SELECT count(*) FROM mdm_issued_profile_identities),(SELECT count(*) FROM mdm_ade_bridge_events WHERE kind='issued'),(SELECT count(*) FROM mdm_ade_bridge_renewals)`).Scan(&identities, &links, &issued, &renewals)
				wantIdentities, wantRenewals := 1, 0
				if phase == "renewal" && lost {
					wantIdentities, wantRenewals = 2, 1
				}
				if err != nil || identities != wantIdentities || links != wantIdentities || issued != 1 || renewals != wantRenewals {
					t.Fatalf("wrong independent commit outcome: %d %d %d %d %v", identities, links, issued, renewals, err)
				}
				t.Logf("%s real COMMIT fault lostACK=%v; no certificate response; persisted identities=%d renewals=%d", phase, lost, identities, renewals)
			})
		}
	}
}
