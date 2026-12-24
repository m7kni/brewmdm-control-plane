package store

import (
	"errors"
	"io"
	"net"

	"github.com/jackc/pgx/v5/pgconn"
)

// ConnectionInterrupted recognises loss of a PostgreSQL connection or a
// server temporarily unable to accept connections or writes (read-only
// transaction or full disk). A durable worker can poll again
// after this failure. It must not replay a transaction whose commit is unknown.
func ConnectionInterrupted(err error) bool {
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch pg.Code {
		case "08000", "08001", "08003", "08006", "08007", "25006", "53100", "53300", "57P01", "57P02", "57P03":
			return true
		case "55000":
			// PostgreSQL also reports this when a database disallows connections.
			var dial *pgconn.ConnectError
			return errors.As(err, &dial)
		}
		return false
	}
	// pgx can lose the socket while waiting for a reply, even when
	// replaying the statement would be unsafe.
	if errors.Is(err, pgconn.ErrConnClosed) {
		return true
	}
	var network *net.OpError
	var dns *net.DNSError
	return errors.As(err, &network) || errors.As(err, &dns) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}
