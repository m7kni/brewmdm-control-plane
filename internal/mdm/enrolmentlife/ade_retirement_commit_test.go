package enrolmentlife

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

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Same narrow physical PostgreSQL socket fault as the retained check-in proof.
// It observes this owner's flush and real COMMIT; no fake Tx/Commit or production
// hook. ACK loss consumes the server CommandComplete before pgx can see it.
type retirementCommitSocket struct {
	net.Conn
	readMu        sync.Mutex // Owns reader and pending, not the underlying connection.
	reader        *bufio.Reader
	pending       []byte
	flush, commit atomic.Bool
	lostACK       bool
	observed      *atomic.Bool
}

func (c *retirementCommitSocket) Write(b []byte) (int, error) {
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
func (c *retirementCommitSocket) Read(b []byte) (int, error) {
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
func TestADERetirementSuppressesFailedAndLostCommit(t *testing.T) {
	t.Parallel()
	for _, lost := range []bool{false, true} {
		name := "failed-before-send"
		if lost {
			name = "server-committed-ACK-lost"
		}
		t.Run(name, func(t *testing.T) {
			f := newADERetirementFixture(t)
			cfg := f.pool.Config()
			dial := cfg.ConnConfig.DialFunc
			var observed atomic.Bool
			cfg.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
				conn, err := dial(ctx, network, address)
				if err != nil {
					return nil, err
				}
				return &retirementCommitSocket{Conn: conn, reader: bufio.NewReader(conn), lostACK: lost, observed: &observed}, nil
			}
			pool, err := pgxpool.NewWithConfig(f.ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer pool.Close()
			config := f.service.config
			config.Pool = pool
			service, err := NewADE(config, retirementCore(f.ctx, t, pool))
			if err != nil {
				t.Fatal(err)
			}
			receipt, err := service.Retire(f.ctx, f.request)
			if !observed.Load() {
				t.Fatal("did not observe final physical COMMIT fault")
			}
			if err == nil || receipt.RetirementID != uuid.Nil || receipt.EnrolmentIDs != nil {
				t.Fatalf("unconfirmed commit released tentative receipt: %+v %v", receipt, err)
			}
			if !lost {
				assertADERetirementRolledBack(t, f)
				return
			}
			var receipts, retired, disabled, audits, outbox int
			err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT
    (SELECT count(*) FROM mdm_enrolment_retirement_receipts),
    (SELECT count(*) FROM mdm_ade_enrolment_bridges WHERE state='retired'),
    (SELECT count(*) FROM mdm_enrolments WHERE NOT enabled),
    (SELECT count(*) FROM audit_events WHERE event_type='mdm.enrolment.retired'),
    (SELECT count(*) FROM outbox_events WHERE payload->>'auditEventId' IN (SELECT id::text FROM audit_events WHERE event_type='mdm.enrolment.retired'))`).Scan(&receipts, &retired, &disabled, &audits, &outbox)
			if err != nil || receipts != 1 || retired != 1 || disabled != 2 || audits != 1 || outbox != 1 {
				t.Fatalf("lost ACK did not persist whole retirement: %d %d %d %d %d %v", receipts, retired, disabled, audits, outbox, err)
			}
			// A new native idempotent request may retrieve the already persisted public
			// receipt. The failed operation itself released nothing and is not cached.
			replay, err := f.service.Retire(f.ctx, f.request)
			if err != nil || !replay.Valid() {
				t.Fatalf("native receipt replay failed: %v", err)
			}
			t.Log("real server COMMIT CommandComplete suppressed; native+ADE+audit/outbox persisted; original result empty")
		})
	}
}
