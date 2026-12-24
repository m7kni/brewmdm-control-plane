package obs

import (
	"context"
	"errors"
	"log/slog"
)

// ReadSurface, ReadStage and ReadUnavailableCause are the closed vocabulary for
// a bounded read that answered "unavailable". The underlying error is never
// logged: driver and server messages can carry SQL, row values or identifiers.
type ReadSurface string
type ReadStage string
type ReadUnavailableCause string

const (
	EventReadUnavailable EventKind = "read.unavailable"

	ReadSurfaceAuditTimeline     ReadSurface = "audit-timeline"
	ReadSurfaceAuditWindowExport ReadSurface = "audit-window-export"

	// ReadStageAdmission is the per-process concurrency bound in front of the pool.
	ReadStageAdmission ReadStage = "admission"
	ReadStageBegin     ReadStage = "begin"
	ReadStageConfigure ReadStage = "configure"
	ReadStageAnchor    ReadStage = "anchor"
	ReadStageWindow    ReadStage = "window"
	ReadStagePage      ReadStage = "page"

	// ReadCauseBusy: the admission bound stayed full for its whole wait.
	ReadCauseBusy ReadUnavailableCause = "busy"
	// ReadCauseCancelled: the caller went away. The access log records 499.
	ReadCauseCancelled ReadUnavailableCause = "cancelled"
	// ReadCauseDeadline: the read's own time budget ran out (including pool acquire).
	ReadCauseDeadline         ReadUnavailableCause = "deadline"
	ReadCauseStatementTimeout ReadUnavailableCause = "statement-timeout"
	ReadCauseSerialization    ReadUnavailableCause = "serialization"
	ReadCauseConnection       ReadUnavailableCause = "connection"
	ReadCauseDatabase         ReadUnavailableCause = "database"
	ReadCauseOther            ReadUnavailableCause = "other"
	readUnavailableNoSQLState                      = "none"
)

// RecordReadUnavailable emits one closed-vocabulary record for a read that will
// be answered as unavailable. sqlstate must be a five-character SQLSTATE or
// "none". A caller cancellation is logged at debug: the access log already
// shows it as 499 and a superseded console read is routine. Every other cause
// is a server-side refusal and is logged at warn.
func RecordReadUnavailable(ctx context.Context, surface ReadSurface, stage ReadStage, cause ReadUnavailableCause, sqlstate string) bool {
	if !validReadSurface(surface) || !validReadStage(stage) || !validReadUnavailableCause(cause) || !validSQLState(sqlstate) {
		return false
	}
	logger := loggerFromContext(ctx)
	if logger == nil {
		return false
	}
	ctx, end := beginRefusal(ctx, Refusal{Surface: Surface(surface), Step: Step(stage), Cause: Cause(cause)})
	defer end()
	attributes := requestAttributes(ctx, []any{
		"event.kind", string(EventReadUnavailable),
		"read.surface", string(surface),
		"error.stage", string(stage),
		"error.type", string(cause),
		"db.sqlstate", sqlstate,
	})
	if cause == ReadCauseCancelled {
		logger.DebugContext(ctx, "brewmdm.read.unavailable", attributes...)
		return true
	}
	logger.WarnContext(ctx, "brewmdm.read.unavailable", attributes...)
	return true
}

func validReadSurface(surface ReadSurface) bool {
	return surface == ReadSurfaceAuditTimeline || surface == ReadSurfaceAuditWindowExport
}

func validReadStage(stage ReadStage) bool {
	switch stage {
	case ReadStageAdmission, ReadStageBegin, ReadStageConfigure, ReadStageAnchor, ReadStageWindow, ReadStagePage:
		return true
	}
	return false
}

func validReadUnavailableCause(cause ReadUnavailableCause) bool {
	switch cause {
	case ReadCauseBusy, ReadCauseCancelled, ReadCauseDeadline, ReadCauseStatementTimeout, ReadCauseSerialization, ReadCauseConnection, ReadCauseDatabase, ReadCauseOther:
		return true
	}
	return false
}

func validSQLState(state string) bool {
	if state == readUnavailableNoSQLState {
		return true
	}
	if len(state) != 5 {
		return false
	}
	for _, character := range state {
		if (character < '0' || character > '9') && (character < 'A' || character > 'Z') {
			return false
		}
	}
	return true
}

// FailureAttribute keeps driver messages and wrapped error text out of logs.
func FailureAttribute(err error) slog.Attr {
	var databaseError interface{ SQLState() string }
	if errors.As(err, &databaseError) {
		if state := databaseError.SQLState(); state != readUnavailableNoSQLState && validSQLState(state) {
			return slog.String("db.sqlstate", state)
		}
		return slog.String("error.type", string(ReadCauseDatabase))
	}
	switch {
	case errors.Is(err, context.Canceled):
		return slog.String("error.type", string(ReadCauseCancelled))
	case errors.Is(err, context.DeadlineExceeded):
		return slog.String("error.type", string(ReadCauseDeadline))
	default:
		return slog.String("error.type", string(ReadCauseOther))
	}
}
