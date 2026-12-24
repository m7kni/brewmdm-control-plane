package main

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
)

// Process-edge fault on the real PostgreSQL wire. Final constraint flush
// discriminates the owned outer transaction from all preparation commits.
// No Tx/Commit mock or production selector/callback is used.
type runtimeCommitSocket struct {
	net.Conn
	readMu        sync.Mutex // Owns reader and pending, not the underlying connection.
	reader        *bufio.Reader
	pending       []byte
	flush, commit atomic.Bool
	lostACK       bool
	observed      *atomic.Bool
}

func (c *runtimeCommitSocket) Write(b []byte) (int, error) {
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

func (c *runtimeCommitSocket) Read(b []byte) (int, error) {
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
