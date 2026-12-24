package main

import (
	"context"
	"errors"
	"log/slog"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
	"github.com/m7kni/brewmdm-control-plane/internal/schema"
)

type closedStartupError struct {
	step    obs.Step
	rule    obs.Cause
	message string
	inner   error
}

func (failure *closedStartupError) Error() string { return failure.message }
func (failure *closedStartupError) Unwrap() error { return failure.inner }
func closedStartupFailure(step obs.Step, rule obs.Cause, message string, inner error) error {
	return &closedStartupError{step: step, rule: rule, message: message, inner: inner}
}

// schemaStartupFailure classifies only typed outcomes from the existing schema
// apply boundary. PostgreSQL lock-unavailable and query-cancelled do not imply
// that a particular timeout fired; only deadline identity claims a deadline.
func schemaStartupFailure(err error) error {
	rule := obs.CauseSchemaApply
	var postgres *pgconn.PgError
	if errors.Is(err, context.DeadlineExceeded) {
		rule = obs.CauseSchemaDeadline
	} else if errors.Is(err, schema.ErrSchemaAdvanced) {
		rule = obs.CauseSchemaAdvanced
	} else if errors.Is(err, schema.ErrSchemaMismatch) {
		rule = obs.CauseSchemaIncompatible
	} else if errors.As(err, &postgres) && postgres != nil {
		switch postgres.Code {
		case "53100":
			rule = obs.CauseSchemaDiskFull
		case "55P03":
			rule = obs.CauseSchemaLockUnavailable
		case "57014":
			rule = obs.CauseSchemaQueryCancelled
		}
	}
	return closedStartupFailure(obs.StepSchema, rule, "schema application unavailable", err)
}

// unlistedAuditEventTypes returns the event names that stopped migration 293,
// for the local startup log only. The migration lists them in the error detail.
// A value that is not a well-formed event name is not repeated.
func unlistedAuditEventTypes(err error) []string {
	var postgres *pgconn.PgError
	if !errors.As(err, &postgres) || postgres == nil || postgres.Code != "23503" ||
		postgres.ConstraintName != "audit_events_event_type_fkey" {
		return nil
	}
	var names []string
	for name := range strings.SplitSeq(postgres.Detail, ", ") {
		if len(name) > 128 || !auditEventTypeName.MatchString(name) {
			name = "(malformed name)"
		}
		names = append(names, name)
	}
	return names
}

// auditEventTypeName is the form that the audit_event_types table admits.
var auditEventTypeName = regexp.MustCompile(`\A[a-z][a-z0-9-]*([.][a-z0-9-]+)*\z`)

// schemaUpgradeInstruction is the operator step for a command that refuses a
// schema older than this release needs.
const schemaUpgradeInstruction = "back up the database, then use an intermediate release that applies migration 164 and still serves the existing sign-in; check its readiness before running oidc-config preflight again"

// No error or arbitrary SQLSTATE reaches the CLI formatter. These fixed tokens
// retain its existing budget-outcome proof without disclosing PostgreSQL detail.
func schemaCLIOutcome(rule obs.Cause, err error) string {
	switch rule {
	case obs.CauseSchemaApply:
		var postgres *pgconn.PgError
		if errors.As(err, &postgres) && postgres != nil && postgres.Code == "55000" && postgres.ConstraintName == "retired_signed_prepare_empty" {
			return "Retired enrolment records prevent the upgrade. On every node, run a server version that has applied migration 316 and reads repair pins from successor authorisations. " +
				"Check that the latest ID in public.brewmdm_schema_migrations is 316. " +
				"Stay on that release, back up the database and review the retained records with your database administrator. Do not empty the tables to force an upgrade."
		}
		return ""
	case obs.CauseSchemaAdvanced, obs.CauseSchemaIncompatible, obs.CauseSchemaDiskFull:
		return obs.SchemaAction(rule)
	case obs.CauseSchemaLockUnavailable:
		return "55P03"
	case obs.CauseSchemaQueryCancelled:
		return "57014"
	case obs.CauseSchemaDeadline:
		return "context deadline exceeded"
	case obs.CauseSchemaUpgradeRequired:
		return schemaUpgradeInstruction
	default:
		return ""
	}
}

// Prefer a real inner closed classification over the enclosing service's
// boundary cause. Unknown error text is never inspected or emitted.
func startupClosedCause(err error) (obs.Step, obs.Cause) {
	if _, rule, ok := config.FailureDetails(err); ok {
		return obs.StepConfiguration, rule
	}
	if errors.Is(err, oidc.ErrStartupBindingMismatch) {
		return obs.StepOIDCBinding, obs.CauseOIDCBindingMismatch
	}
	var failure *closedStartupError
	if errors.As(err, &failure) {
		if step, rule := startupClosedCause(failure.inner); rule != "" {
			return step, rule
		}
		return failure.step, failure.rule
	}
	return "", ""
}

func recordStartupFailure(ctx context.Context, err error) {
	if key, rule, ok := config.FailureDetails(err); ok {
		obs.RecordConfigurationRefusal(ctx, key, rule)
		return
	}
	if step, rule := startupClosedCause(err); rule != "" {
		obs.RecordRefusal(ctx, obs.Refusal{Surface: obs.SurfaceStartup, Step: step, Cause: rule})
		return
	}
	// Keep legacy closed subsystem/reason diagnostics for unrelated boundaries.
	attributes := []any{"error.type", "unavailable", "error.subsystem", string(startupFailureSubsystem(err))}
	if reason := receiptMaintenanceFailureReason(err); reason != "" {
		attributes = append(attributes, "error.reason", reason)
	}
	obs.Logger(ctx).ErrorContext(ctx, "brewmdmd runtime failed", attributes...)
}

// This exceptional lifecycle runs only after Load refuses configuration. It
// cannot continue startup. Exporter construction/export failure is explicitly
// undeliverable; the original config error and exit status remain authoritative.
func reportInvalidStartupConfiguration(ctx context.Context, err error, logger *slog.Logger) {
	telemetry, telemetryErr := obs.NewBootstrapDiagnosticTelemetry(logger)
	if telemetryErr != nil {
		return
	}
	ctx = obs.WithLogger(ctx, logger)
	recordStartupFailure(ctx, err)
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = telemetry.Shutdown(shutdown)
}
