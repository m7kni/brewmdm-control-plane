package store

import (
	"errors"
	"fmt"
	"github.com/jackc/pgx/v5/pgconn"
	"io"
	"net"
	"testing"
)

func TestConnectionInterrupted(t *testing.T) {
	for _, tc := range []struct {
		cause error
		want  bool
	}{
		{&pgconn.PgError{Code: "57P01"}, true},
		{&pgconn.PgError{Code: "57P02"}, true},
		{&pgconn.PgError{Code: "57P03"}, true},
		{&pgconn.PgError{Code: "53300"}, true},
		{&pgconn.PgError{Code: "25006"}, true},
		{&pgconn.PgError{Code: "53100"}, true},
		{&pgconn.PgError{Code: "25001"}, false},
		{&pgconn.PgError{Code: "08006"}, true},
		{&pgconn.PgError{Code: "28P01"}, false},
		{&pgconn.PgError{Code: "42501"}, false},
		{&pgconn.PgError{Code: "55000"}, false},
		{&pgconn.PgError{Code: "P0001"}, false},
		{&net.OpError{Op: "read", Err: io.ErrUnexpectedEOF}, true},
		{io.EOF, true},
		{pgconn.ErrConnClosed, true},
		{errors.New("conn closed"), false},
		{errors.New("unexpected EOF 53300"), false},
	} {
		if got := ConnectionInterrupted(fmt.Errorf("claim: %w", tc.cause)); got != tc.want {
			t.Errorf("interrupted for %v = %t, want %t", tc.cause, got, tc.want)
		}
	}
}
