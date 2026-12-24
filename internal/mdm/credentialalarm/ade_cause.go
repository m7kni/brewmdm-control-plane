package credentialalarm

import (
	"context"
	"errors"
	"net"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
)

// FailureCause is the closed vocabulary for why an ADE token expiry alarm tick
// failed. The underlying error is never logged: custody, driver and server
// messages can carry SQL, row values, the account hint or token coordinates.
type FailureCause string

const (
	// FailureCauseCustodyUnavailable, FailureCauseConversionRequired and
	// FailureCauseStaleImport are skipped by ReportADETokenExpiry before they
	// are returned; they are classified so the vocabulary covers every ADE
	// sentinel the source can return.
	FailureCauseCustodyUnavailable FailureCause = "custody-unavailable"
	FailureCauseConversionRequired FailureCause = "conversion-required"
	FailureCauseStaleImport        FailureCause = "stale-import"
	FailureCauseServerChanged      FailureCause = "server-changed"
	FailureCauseAccountHintChanged FailureCause = "account-hint-changed"
	// FailureCauseInvalid: the alarm inputs or the custody projection's window
	// were not acceptable (ErrInvalid).
	FailureCauseInvalid FailureCause = "invalid"
	// FailureCauseDeadline: a time budget ran out, including the custody read
	// bound and a PostgreSQL statement timeout.
	FailureCauseDeadline      FailureCause = "deadline"
	FailureCauseLockTimeout   FailureCause = "lock-timeout"
	FailureCauseSerialization FailureCause = "serialization"
	FailureCauseConnection    FailureCause = "connection"
	// FailureCauseDatabase: a PostgreSQL error not named above.
	FailureCauseDatabase FailureCause = "database"
	// FailureCauseTLSUnverified and FailureCauseNetwork classify only TLS
	// chain observation failures (ClassifyTLSFailure).
	FailureCauseTLSUnverified FailureCause = "tls-unverified"
	FailureCauseNetwork       FailureCause = "network"
	FailureCauseOther         FailureCause = "other"
)

// ClassifyADEFailure maps an error from ReportADETokenExpiry onto the closed
// FailureCause vocabulary by matching known sentinels and database error
// classes only. It never reads error text.
func ClassifyADEFailure(err error) FailureCause {
	var databaseError *pgconn.PgError
	haveDatabaseError := errors.As(err, &databaseError)
	switch {
	case errors.Is(err, ade.ErrCustodyUnavailable):
		return FailureCauseCustodyUnavailable
	case errors.Is(err, ade.ErrConversionRequired):
		return FailureCauseConversionRequired
	case errors.Is(err, ade.ErrStaleImport):
		return FailureCauseStaleImport
	case errors.Is(err, ade.ErrServerChanged):
		return FailureCauseServerChanged
	case errors.Is(err, ade.ErrAccountHintChanged):
		return FailureCauseAccountHintChanged
	case errors.Is(err, ErrInvalid):
		return FailureCauseInvalid
	case haveDatabaseError && databaseError.Code == "55P03":
		return FailureCauseLockTimeout
	case haveDatabaseError && databaseError.Code == "57014":
		return FailureCauseDeadline
	case errors.Is(err, context.DeadlineExceeded) || pgconn.Timeout(err) || isNetworkTimeout(err):
		return FailureCauseDeadline
	case haveDatabaseError && (databaseError.Code == "40001" || databaseError.Code == "40P01"):
		return FailureCauseSerialization
	case haveDatabaseError && len(databaseError.Code) == 5 && (databaseError.Code[:2] == "08" || databaseError.Code[:2] == "57" || databaseError.Code[:2] == "53"):
		return FailureCauseConnection
	case haveDatabaseError:
		return FailureCauseDatabase
	case isConnectionFailure(err):
		return FailureCauseConnection
	}
	return FailureCauseOther
}

func isConnectionFailure(err error) bool {
	var connectError *pgconn.ConnectError
	return errors.As(err, &connectError) || pgconn.SafeToRetry(err)
}

func isNetworkTimeout(err error) bool {
	var networkError net.Error
	return errors.As(err, &networkError) && networkError.Timeout()
}
