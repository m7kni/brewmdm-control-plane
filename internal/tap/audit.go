package tap

import (
	"context"
	"errors"
	"reflect"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
)

// PostgresAuditRecorder maps tap state into the existing sealed operation
// audit vocabulary. The supplied transaction remains owned by Store.
type PostgresAuditRecorder struct {
	appender audit.Appender
}

func NewPostgresAuditRecorder(appender audit.Appender) (*PostgresAuditRecorder, error) {
	if nilAppender(appender) {
		return nil, errors.New("tap audit appender is required")
	}
	return &PostgresAuditRecorder{appender: appender}, nil
}

func (recorder *PostgresAuditRecorder) RecordCreated(ctx context.Context, tx pgx.Tx, ownerUserID, operationID string, occurredAt time.Time) error {
	if recorder == nil || nilAppender(recorder.appender) || tx == nil {
		return ErrUnavailable
	}
	entry, err := audit.NewOperationCreated(ownerUserID, operationID, occurredAt)
	if err != nil {
		return err
	}
	return recorder.appender.Append(ctx, tx, entry)
}

func (recorder *PostgresAuditRecorder) RecordTargetTerminal(ctx context.Context, tx pgx.Tx, operationID, endpointID, state string, occurredAt time.Time) error {
	if recorder == nil || nilAppender(recorder.appender) || tx == nil {
		return ErrUnavailable
	}
	var targetState audit.OperationTargetState
	var disposition audit.OperationTerminalDisposition
	switch state {
	case "succeeded":
		targetState, disposition = audit.OperationTargetSucceeded, audit.OperationTerminalSucceeded
	case "failed":
		targetState, disposition = audit.OperationTargetFailed, audit.OperationTerminalFailed
	default:
		return ErrInvalid
	}
	entry, err := audit.NewOperationTargetTerminal(audit.Server(), operationID, endpointID, targetState, disposition, occurredAt)
	if err != nil {
		return err
	}
	return recorder.appender.Append(ctx, tx, entry)
}

func nilAppender(appender audit.Appender) bool {
	if appender == nil {
		return true
	}
	value := reflect.ValueOf(appender)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return value.IsNil()
	default:
		return false
	}
}
