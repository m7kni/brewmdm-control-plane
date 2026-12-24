// Package store owns pgxpool transactions, PostgreSQL time and lock ordering.
package store

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/store/systemdb"
)

type Acquirer interface {
	Acquire(context.Context) (*pgxpool.Conn, error)
}

type expectedRollback struct{ error }

func (r expectedRollback) rollbackOutcome() error { return r.error }

// ExpectedRollback marks a non-failure outcome to return directly from a
// transaction callback. The transaction still rolls back and returns outcome;
// a rollback failure is still reported.
func ExpectedRollback(outcome error) error {
	if outcome == nil {
		return nil
	}
	return expectedRollback{outcome}
}

func WithTx(ctx context.Context, acquirer Acquirer, options pgx.TxOptions, operation func(pgx.Tx) error) error {
	return WithTxDomain(ctx, obs.TransactionDomainApplication, acquirer, options, operation)
}

// WithTxDomain runs one transaction whose failures carry a caller-selected,
// closed operational domain without projecting the underlying error.
func WithTxDomain(ctx context.Context, domain obs.TransactionDomain, acquirer Acquirer, options pgx.TxOptions, operation func(pgx.Tx) error) error {
	if acquirer == nil || operation == nil || !obs.ValidTransactionDomain(domain) {
		return errors.New("transaction domain, acquirer, and operation are required")
	}
	connection, err := acquirer.Acquire(ctx)
	if err != nil {
		recordTransactionError(ctx, domain, obs.TransactionAcquire, err)
		return fmt.Errorf("acquire transaction connection: %w", err)
	}
	defer releaseConnection(connection)

	tx, err := connection.BeginTx(ctx, options)
	if err != nil {
		recordTransactionError(ctx, domain, obs.TransactionBegin, err)
		return fmt.Errorf("begin transaction: %w", err)
	}
	if err := operation(tx); err != nil {
		// Only a direct marker counts. A wrapped or joined error can contain a real failure.
		if expected, ok := err.(interface{ rollbackOutcome() error }); ok {
			err = expected.rollbackOutcome()
		} else {
			recordTransactionError(ctx, domain, obs.TransactionOperation, err)
		}
		closedBeforeRollback := tx.Conn() != nil && tx.Conn().IsClosed()
		if rollbackErr := tx.Rollback(ctx); rollbackErr != nil && !errors.Is(rollbackErr, pgx.ErrTxClosed) {
			recordRollback := !requestCancellation(ctx, rollbackErr)
			if requestCancellation(ctx, err) && closedBeforeRollback {
				recordRollback = false
			}
			if recordRollback {
				recordTransactionError(ctx, domain, obs.TransactionRollback, rollbackErr)
			}
			return errors.Join(err, fmt.Errorf("rollback transaction: %w", rollbackErr))
		}
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		recordTransactionError(ctx, domain, obs.TransactionCommit, err)
		return fmt.Errorf("commit transaction: %w", err)
	}
	return nil
}

// A request cancellation is not a store failure. Keep recording independent
// database errors even if the request context was cancelled at the same time.
func recordTransactionError(ctx context.Context, domain obs.TransactionDomain, phase obs.TransactionPhase, err error) {
	if requestCancellation(ctx, err) {
		return
	}
	obs.RecordTransactionFailure(obs.WithTransactionCaller(ctx, transactionCaller()), domain, phase)
}

// transactionHelper matches the name of a function that only opens a
// transaction on its caller's behalf: "with" or "within" then a capital
// (withTx, withOwner, withFleetRead, WithinTransaction) or ending the name
// (storepkgWithTx), a bare runInTx, doInTransaction or inTx, or tx and
// transaction on their own. "withdraw..." is a word, not a helper, and a name
// like saveTx or publishSubjectInTx is the caller's own work, so neither
// matches.
var transactionHelper = regexp.MustCompile(`^[Ww]ith(?:in)?(?:[A-Z]|$)|(?:^|[a-z0-9_])[Ww]ith(?:in)?(?:[A-Z][A-Za-z0-9]*)?(?:Tx|Transaction)|^(?:(?:run|do)?[Ii]n(?:Tx|Transaction)|tx|transaction)$`)

// transactionCaller names the first function outside this package, and outside
// any transaction helper, on the stack: the code that opened a transaction its
// call site did not name. It is a build-time Go symbol, so it carries no SQL,
// values or request data. It runs only on a failure, so it reads the whole
// stack rather than a fixed number of frames.
func transactionCaller() string {
	var pcs []uintptr
	for size := 64; ; size *= 2 {
		pcs = make([]uintptr, size)
		if n := runtime.Callers(2, pcs); n < size || size >= 8192 {
			pcs = pcs[:n]
			break
		}
	}
	frames := runtime.CallersFrames(pcs)
	var own string
	for {
		frame, more := frames.Next()
		if own == "" {
			// The first frame is in this package: its package path is
			// everything before the first dot after the last slash.
			slash := strings.LastIndex(frame.Function, "/")
			dot := strings.Index(frame.Function[slash+1:], ".")
			if dot < 0 {
				return ""
			}
			own = frame.Function[:slash+1+dot+1]
		}
		if frame.Function != "" && !strings.HasPrefix(frame.Function, own) && !transactionHelper.MatchString(frame.Function[strings.LastIndex(frame.Function, ".")+1:]) {
			return frame.Function
		}
		if !more {
			return ""
		}
	}
}

// QueryFailure maps a database error to a domain sentinel without losing a
// cancelled query. Only a pure interruption survives the mapping. A joined
// database fault must still reach the transaction failure recorder.
func QueryFailure(err, unavailable error) error {
	if cancellationOnly(err, context.Canceled) {
		return interruptedQuery{unavailable, context.Canceled}
	}
	if cancellationOnly(err, context.DeadlineExceeded) {
		return interruptedQuery{unavailable, context.DeadlineExceeded}
	}
	return unavailable
}

// Keep the public sentinel and its text. Unwrap only the interruption, so
// requestCancellation can distinguish it from an independent joined error.
type interruptedQuery struct {
	error
	cause error
}

func (q interruptedQuery) Is(target error) bool { return errors.Is(q.error, target) }
func (q interruptedQuery) Unwrap() error        { return q.cause }

func requestCancellation(ctx context.Context, err error) bool {
	return ctx.Err() != nil && cancellationOnly(err, ctx.Err())
}

func cancellationOnly(err, canceled error) bool {
	if err == nil {
		return false
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		causes := joined.Unwrap()
		if len(causes) == 0 {
			return false
		}
		for _, cause := range causes {
			if !cancellationOnly(cause, canceled) {
				return false
			}
		}
		return true
	}
	if wrapped, ok := err.(interface{ Unwrap() error }); ok {
		return cancellationOnly(wrapped.Unwrap(), canceled)
	}
	return errors.Is(err, canceled)
}

func releaseConnection(connection *pgxpool.Conn) {
	if connection.Conn().IsClosed() || connection.Conn().PgConn().TxStatus() != 'I' {
		_ = connection.Hijack().Close(context.Background())
		return
	}
	connection.Release()
}

func DatabaseNow(ctx context.Context, tx pgx.Tx) (time.Time, error) {
	if tx == nil {
		return time.Time{}, errors.New("transaction is required")
	}
	now, err := systemdb.New(tx).DatabaseNow(ctx)
	if err != nil {
		return time.Time{}, fmt.Errorf("read PostgreSQL time: %w", err)
	}
	if !now.Valid {
		return time.Time{}, errors.New("read PostgreSQL time: database returned null")
	}
	return now.Time.UTC(), nil
}
