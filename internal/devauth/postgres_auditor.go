package devauth

import (
	"context"
	"errors"
	"reflect"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// PostgresAuditor binds dev-auth audit to one configured Owner identity.
type PostgresAuditor struct {
	pool        *pgxpool.Pool
	appender    audit.Appender
	ownerUserID string
}

func NewPostgresAuditor(pool *pgxpool.Pool, appender audit.Appender, ownerUserID string) (*PostgresAuditor, error) {
	if pool == nil || nilAuditAppender(appender) || !canonicalid.Valid(ownerUserID) {
		return nil, errors.New("development authentication auditor configuration is invalid")
	}
	return &PostgresAuditor{pool: pool, appender: appender, ownerUserID: ownerUserID}, nil
}

func nilAuditAppender(appender audit.Appender) bool {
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

func (auditor *PostgresAuditor) DevAuthUsed(ctx context.Context, event UseEvent) error {
	if auditor == nil || auditor.pool == nil || nilAuditAppender(auditor.appender) {
		return ErrUnavailable
	}
	var outcome audit.DevelopmentAuthenticationOutcome
	switch event.Outcome {
	case OutcomeAccepted:
		outcome = audit.DevelopmentAuthenticationAccepted
	case OutcomeRefused:
		outcome = audit.DevelopmentAuthenticationRefused
	default:
		return ErrUnavailable
	}
	entry, err := audit.NewDevelopmentAuthenticationUsed(auditor.ownerUserID, outcome)
	if err != nil {
		return err
	}
	return storepkg.WithTx(ctx, auditor.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		return auditor.appender.Append(ctx, tx, entry)
	})
}
