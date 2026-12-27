package obs

import (
	"context"
	"log/slog"
	"slices"
	"strings"

	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
)

// EventKind is the closed vocabulary for structured operational log records.
type EventKind string
type Decision string
type TransactionDomain string
type TransactionPhase string
type WorkerDomain string
type WorkerOutcome string

// TransactionOperationName identifies a transaction at its trusted call site.
// It is not a query name, route parameter or value from the database.
type TransactionOperationName string

const (
	EventRequestStarted             EventKind = "request.started"
	EventAuthorization              EventKind = "authorization.decided"
	EventTransactionFailed          EventKind = "store.transaction.failed"
	EventEndpointUpdateResolveRetry EventKind = "endpoint_update.resolve.retry"
	EventWorkerTick                 EventKind = "worker.tick"

	DecisionAllowed Decision = "allowed"
	DecisionDenied  Decision = "denied"

	TransactionDomainApplication TransactionDomain = "application"
	TransactionDomainOutbox      TransactionDomain = "outbox"

	TransactionAcquire   TransactionPhase = "acquire"
	TransactionBegin     TransactionPhase = "begin"
	TransactionOperation TransactionPhase = "operation"
	TransactionRollback  TransactionPhase = "rollback"
	TransactionCommit    TransactionPhase = "commit"

	TransactionConformanceList                      TransactionOperationName = "conformance.list"
	TransactionEnrollmentClaimInitiate              TransactionOperationName = "endpoint.enrollment.claim.initiate"
	TransactionEnrollmentClaimInitiatePreauthorized TransactionOperationName = "endpoint.enrollment.claim.initiate-preauthorized"
	TransactionEnrollmentClaimConsumptionChallenge  TransactionOperationName = "endpoint.enrollment.claim.consumption-challenge"
	TransactionEnrollmentClaimComplete              TransactionOperationName = "endpoint.enrollment.claim.complete"
	TransactionEnrollmentClaimList                  TransactionOperationName = "endpoint.enrollment.claim.list"
	TransactionEnrollmentClaimVerifyPreapproval     TransactionOperationName = "endpoint.enrollment.claim.verify-preapproval"
	TransactionEnrollmentPreauthorizationMint       TransactionOperationName = "endpoint.enrollment.preauthorization.mint"
	TransactionEnrollmentPreauthorizationList       TransactionOperationName = "endpoint.enrollment.preauthorization.list"
	TransactionEnrollmentPreauthorizationRevoke     TransactionOperationName = "endpoint.enrollment.preauthorization.revoke"
	TransactionEnrollmentPreauthorizationRefusal    TransactionOperationName = "endpoint.enrollment.preauthorization.record-refusal"
	TransactionMaintenanceHealthRead                TransactionOperationName = "maintenance.health.read"
	TransactionMaintenanceSchedulerClaim            TransactionOperationName = "maintenance.scheduler.claim"
	TransactionMaintenanceSchedulerRenewLease       TransactionOperationName = "maintenance.scheduler.renew-lease"
	TransactionMaintenanceSchedulerReleaseFailed    TransactionOperationName = "maintenance.scheduler.release-failed"
	TransactionMaintenanceSchedulerUpdateClaim      TransactionOperationName = "maintenance.scheduler.update-claim"
	TransactionMaintenanceTransientBindBatch        TransactionOperationName = "maintenance.transient.bind-batch"
	TransactionMaintenanceInvitationPrune           TransactionOperationName = "maintenance.invitation.prune"
	TransactionNotificationLivenessEvaluate         TransactionOperationName = "notification.liveness.evaluate"
	TransactionOutboxClaim                          TransactionOperationName = "outbox.claim"
	TransactionOutboxMarkDelivered                  TransactionOperationName = "outbox.mark-delivered"
	TransactionOutboxMarkDeadLetter                 TransactionOperationName = "outbox.mark-dead-letter"
	TransactionOutboxScheduleRetry                  TransactionOperationName = "outbox.schedule-retry"

	WorkerOutbox           WorkerDomain = "outbox"
	WorkerMagicLink        WorkerDomain = "magic-link"
	WorkerRecovery         WorkerDomain = "recovery"
	WorkerReport           WorkerDomain = "report"
	WorkerMaintenance      WorkerDomain = "maintenance"
	WorkerMDMLayerComposer WorkerDomain = "mdm-layer-composer"

	WorkerStarted   WorkerOutcome = "started"
	WorkerIdle      WorkerOutcome = "idle"
	WorkerCompleted WorkerOutcome = "completed"
	WorkerFailed    WorkerOutcome = "failed"

	EndpointUpdateResolveRetrySerialization EndpointUpdateResolveRetryCause = "serialization"
	EndpointUpdateResolveRetryDeadlock      EndpointUpdateResolveRetryCause = "deadlock"

	DeliveryDeferredBusy        DeliveryDeferralReason = "busy"
	DeliveryDeferredTimeout     DeliveryDeferralReason = "timeout"
	DeliveryDeferredUnavailable DeliveryDeferralReason = "unavailable"
)

type EndpointUpdateResolveRetryCause string

// DeliveryDeferralReason is the closed vocabulary for brewmdm.delivery.deferred.
type DeliveryDeferralReason string

type contextLoggerKey struct{}
type contextRequestIDKey struct{}
type contextTransactionOperationKey struct{}
type contextTransactionCallerKey struct{}

// WithTransactionCaller records the Go function that opened a transaction no
// call site has named. The store derives it from the call stack, so it comes
// from the build, never from a request, a query or the database. A value that
// is not a plain Go function name is ignored.
func WithTransactionCaller(ctx context.Context, function string) context.Context {
	return context.WithValue(ctx, contextTransactionCallerKey{}, function)
}

func transactionCaller(ctx context.Context) string {
	function, _ := ctx.Value(contextTransactionCallerKey{}).(string)
	if function == "" || len(function) > 256 {
		return ""
	}
	for _, r := range function {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case strings.ContainsRune("_./()*[]-", r):
		default:
			return ""
		}
	}
	return function
}

// WithTransactionOperation labels the context passed to one store transaction.
// Callers must select a constant at the call site and keep the original context
// for unrelated work.
func WithTransactionOperation(ctx context.Context, operation TransactionOperationName) context.Context {
	return context.WithValue(ctx, contextTransactionOperationKey{}, operation)
}

func transactionOperation(ctx context.Context, domain TransactionDomain) TransactionOperationName {
	operation, _ := ctx.Value(contextTransactionOperationKey{}).(TransactionOperationName)
	switch operation {
	case TransactionConformanceList, TransactionEnrollmentClaimInitiate, TransactionEnrollmentClaimInitiatePreauthorized,
		TransactionEnrollmentClaimConsumptionChallenge, TransactionEnrollmentClaimComplete, TransactionEnrollmentClaimList,
		TransactionEnrollmentClaimVerifyPreapproval,
		TransactionEnrollmentPreauthorizationMint, TransactionEnrollmentPreauthorizationList, TransactionEnrollmentPreauthorizationRevoke,
		TransactionEnrollmentPreauthorizationRefusal,
		TransactionMaintenanceHealthRead, TransactionMaintenanceSchedulerClaim, TransactionMaintenanceSchedulerRenewLease,
		TransactionMaintenanceSchedulerReleaseFailed, TransactionMaintenanceSchedulerUpdateClaim,
		TransactionMaintenanceTransientBindBatch, TransactionMaintenanceInvitationPrune,
		TransactionNotificationLivenessEvaluate:
		if domain == TransactionDomainApplication {
			return operation
		}
	case TransactionOutboxClaim, TransactionOutboxMarkDelivered, TransactionOutboxMarkDeadLetter, TransactionOutboxScheduleRetry:
		if domain == TransactionDomainOutbox {
			return operation
		}
	}
	return ""
}

// WithRequestID binds a server-minted correlation ID to operational events.
// Callers must never supply a client-provided request header here.
func WithRequestID(ctx context.Context, id string) context.Context {
	if ctx == nil || id == "" {
		return ctx
	}
	return context.WithValue(ctx, contextRequestIDKey{}, id)
}

// WithLogger carries the configured process logger through an operation. It is
// intentionally immutable and nil remains a quiet, safe no-op context.
func WithLogger(ctx context.Context, logger *slog.Logger) context.Context {
	if ctx == nil || logger == nil {
		return ctx
	}
	return context.WithValue(ctx, contextLoggerKey{}, logger)
}

func loggerFromContext(ctx context.Context) *slog.Logger {
	if ctx == nil {
		return nil
	}
	logger, _ := ctx.Value(contextLoggerKey{}).(*slog.Logger)
	return logger
}

// requestAttributes adds only the correlation ID bound by the HTTP boundary.
// Background operations have no request ID and retain their existing shape.
func requestAttributes(ctx context.Context, attributes []any) []any {
	if ctx != nil {
		if requestID, _ := ctx.Value(contextRequestIDKey{}).(string); requestID != "" {
			return append(attributes, "http.request.id", requestID)
		}
	}
	return attributes
}

// LoggerWithRequestID decorates an independently configured logger with only the
// server-minted HTTP correlation ID. Background operations retain their logger.
func LoggerWithRequestID(ctx context.Context, logger *slog.Logger) *slog.Logger {
	if logger == nil {
		return nil
	}
	return logger.With(requestAttributes(ctx, nil)...)
}

// RecordDeclarationEnrollmentValidationRefusal records the fixed missing-axis
// outcome without any declaration payload or underlying database error.
func RecordDeclarationEnrollmentValidationRefusal(ctx context.Context) {
	logger := loggerFromContext(ctx)
	if logger == nil {
		logger = slog.Default()
	}
	logger.WarnContext(ctx, "declarative declaration validation refused", requestAttributes(ctx, []any{"declarative.validation.axis", "enrollment"})...)
}

func RecordRequestStarted(ctx context.Context, method Method) bool {
	if !validMethod(method) {
		return false
	}
	logger := loggerFromContext(ctx)
	if logger == nil {
		return false
	}
	logger.DebugContext(ctx, "brewmdm.request.started", "event.kind", string(EventRequestStarted), "http.request.method", string(method))
	return true
}

func RecordAuthorizationDecision(ctx context.Context, capability authz.Capability, decision Decision) bool {
	if !authz.ValidCapability(capability) || (decision != DecisionAllowed && decision != DecisionDenied) {
		return false
	}
	logger := loggerFromContext(ctx)
	if logger == nil {
		return false
	}
	attributes := []any{"event.kind", string(EventAuthorization), "authorization.capability", string(capability), "authorization.decision", string(decision)}
	// The two decisions are deliberately pitched at different levels. An
	// allowed decision fires on every authorized request, so at info it would
	// roughly double gateway log volume while adding nothing the request record
	// does not already carry - it stays at debug on purpose. A refusal is rare,
	// is the thing an operator is actually looking for, and was invisible at the
	// default BREWMDM_LOG_LEVEL of info, so it is emitted at warn alongside
	// RecordAuthenticationFailure.
	if decision == DecisionDenied {
		logger.WarnContext(ctx, "brewmdm.authorization.decided", requestAttributes(ctx, attributes)...)
		return true
	}
	logger.DebugContext(ctx, "brewmdm.authorization.decided", attributes...)
	return true
}

func RecordTransactionFailure(ctx context.Context, domain TransactionDomain, phase TransactionPhase) bool {
	if ctx == nil || !ValidTransactionDomain(domain) || !validTransactionPhase(phase) {
		return false
	}
	const errorType = "unavailable"
	operation := transactionOperation(ctx, domain)
	caller := ""
	if operation == "" {
		caller = transactionCaller(ctx)
	}
	span := trace.SpanFromContext(ctx)
	var tick *WorkerTick
	if domain == TransactionDomainOutbox && operation != "" {
		tick, _ = ctx.Value(outboxTransactionTickKey{}).(*WorkerTick)
	}
	// Keep the store failure on a separate span: the worker may have been
	// interrupted while an independent store error occurred. Other named
	// failures reuse the active trace or get a failure-only root.
	if tick != nil || (operation != "" && !span.SpanContext().IsValid()) {
		if tick != nil {
			ctx = tick.transactionFailureParent(ctx)
		}
		ctx, span = otel.Tracer("brewmdm-control-plane/obs").Start(ctx, "brewmdm.store.transaction.failed", trace.WithSpanKind(trace.SpanKindInternal))
		defer span.End()
	}
	// A logger is optional; active transaction failure attribution is not.
	// Never record the underlying error or an error-derived description.
	span.SetStatus(codes.Error, errorType)
	span.SetAttributes(
		attribute.String("error.type", errorType),
		attribute.String("error.stage", "transaction"),
		attribute.String("store.transaction.domain", string(domain)),
		attribute.String("store.transaction.phase", string(phase)),
	)
	if operation != "" {
		// Request completion owns the server span's generic error.type.
		// Keep the transaction classification separate on the same span.
		span.SetAttributes(
			attribute.String("store.transaction.operation", string(operation)),
			attribute.String("store.transaction.error.type", errorType),
		)
	}
	if caller != "" {
		// On a request, the calling function names the server span, first
		// failure wins; a later failure still carries its own caller in its log.
		// A context that outlives its request has an ended server span that
		// takes no attributes: leave it unclaimed and name the active span.
		if server, _ := ctx.Value(serverSpanKey{}).(*serverSpan); server != nil && server.span.IsRecording() {
			if server.caller.CompareAndSwap(false, true) {
				server.span.SetAttributes(attribute.String("code.function.name", caller))
			}
		} else {
			span.SetAttributes(attribute.String("code.function.name", caller))
		}
	}
	logger := loggerFromContext(ctx)
	if logger == nil {
		return false
	}
	// The log bridge takes trace and span IDs from ctx. Keep the attributes
	// limited to the closed failure vocabulary and server-minted request ID.
	attributes := []any{
		"event.kind", string(EventTransactionFailed),
		"error.type", errorType,
		"error.stage", "transaction",
		"store.transaction.domain", string(domain),
		"store.transaction.phase", string(phase),
	}
	if operation != "" {
		attributes = append(attributes, "store.transaction.operation", string(operation), "store.transaction.error.type", errorType)
	}
	if caller != "" {
		attributes = append(attributes, "code.function.name", caller)
	}
	if tick == nil {
		attributes = requestAttributes(ctx, attributes)
	}
	logger.ErrorContext(ctx, "brewmdm.store.transaction.failed", attributes...)
	return true
}

// ValidTransactionDomain reports whether domain belongs to the bounded
// transaction-attribution vocabulary.
func ValidTransactionDomain(domain TransactionDomain) bool {
	switch domain {
	case TransactionDomainApplication, TransactionDomainOutbox:
		return true
	}
	return false
}

// RecordEndpointUpdateResolveRetry emits the bounded resolver retry outcome
// without including endpoint authority or database error detail.
func RecordEndpointUpdateResolveRetry(ctx context.Context, cause EndpointUpdateResolveRetryCause, exhausted bool) bool {
	if !validEndpointUpdateResolveRetryCause(cause) {
		return false
	}
	logger := loggerFromContext(ctx)
	if logger == nil {
		return false
	}
	attributes := []any{
		"event.kind", string(EventEndpointUpdateResolveRetry),
		"error.type", string(cause),
		"error.stage", "transaction",
		"db.sqlstate", endpointUpdateResolveRetrySQLState(cause),
		"endpoint_update.resolve.retry.exhausted", exhausted,
	}
	if exhausted {
		logger.ErrorContext(ctx, "brewmdm.endpoint_update.resolve.retry", attributes...)
		return true
	}
	logger.WarnContext(ctx, "brewmdm.endpoint_update.resolve.retry", requestAttributes(ctx, attributes)...)
	return true
}

func validTransactionPhase(phase TransactionPhase) bool {
	switch phase {
	case TransactionAcquire, TransactionBegin, TransactionOperation, TransactionRollback, TransactionCommit:
		return true
	}
	return false
}

func validEndpointUpdateResolveRetryCause(cause EndpointUpdateResolveRetryCause) bool {
	return cause == EndpointUpdateResolveRetrySerialization || cause == EndpointUpdateResolveRetryDeadlock
}

func endpointUpdateResolveRetrySQLState(cause EndpointUpdateResolveRetryCause) string {
	if cause == EndpointUpdateResolveRetryDeadlock {
		return "40P01"
	}
	return "40001"
}

var deliveryDeferralReasons = [...]DeliveryDeferralReason{
	DeliveryDeferredBusy, DeliveryDeferredTimeout, DeliveryDeferredUnavailable,
}

func validDeliveryDeferralReason(reason DeliveryDeferralReason) bool {
	return slices.Contains(deliveryDeferralReasons[:], reason)
}

func deliveryDeferralCounter() (metric.Int64Counter, error) {
	return otel.Meter("brewmdm-control-plane/obs").Int64Counter("brewmdm.delivery.deferred")
}

func deliveryDeferralAttributes(reason DeliveryDeferralReason) metric.AddOption {
	return metric.WithAttributes(attribute.String("reason", string(reason)))
}

// RegisterServingDeliveryDeferrals makes idle delivery counters observable. The
// daemon calls it once when its listener is ready to accept device requests.
func RegisterServingDeliveryDeferrals() error {
	counter, err := deliveryDeferralCounter()
	if err != nil {
		return err
	}
	// A cumulative reader needs a measurement to create each series. Adding
	// zero makes it observable without recording a deferral.
	for _, reason := range deliveryDeferralReasons {
		counter.Add(context.Background(), 0, deliveryDeferralAttributes(reason))
	}
	return nil
}

// RecordDeliveryDeferred increments brewmdm.delivery.deferred once when a
// delivery handoff check exhausts its bounded retry budget and leaves work
// pending for the next check-in. No request or device labels are emitted.
func RecordDeliveryDeferred(ctx context.Context, reason DeliveryDeferralReason) bool {
	if !validDeliveryDeferralReason(reason) {
		return false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	counter, err := deliveryDeferralCounter()
	if err != nil {
		return false
	}
	counter.Add(ctx, 1, deliveryDeferralAttributes(reason))
	return true
}
