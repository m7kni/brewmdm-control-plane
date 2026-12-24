package obs

import (
	"context"
	"errors"
	"log/slog"
	"sync"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
)

// Surface, Step and Cause are closed operational vocabularies, not text fields.
// Converting arbitrary input to these types does not admit it: every recorder
// validates before starting a span, counting or logging. Extend the validators
// together with real producers; never add speculative causes.
//
// Authentication and read causes retain their existing identifiers. Use
// Cause(existingAuthenticationCause) or Cause(existingReadCause); there is no
// second registry of their names to drift from the producer vocabulary.
type Surface string
type Step string
type Cause string

// StatusCode is an optional HTTP status (100..599); zero means absent.
type StatusCode int

// RefusalCode admits only RFC 6749 token-error codes; empty means absent.
// SQLSTATE stays in the legacy read log, not in this new cross-signal API.
type RefusalCode string

const (
	SurfaceOIDC              Surface = Surface(AuthenticationSubsystemOIDC)
	SurfaceDevAuth           Surface = Surface(AuthenticationSubsystemDevAuth)
	SurfaceSession           Surface = Surface(AuthenticationSubsystemSession)
	SurfaceAuditTimeline     Surface = Surface(ReadSurfaceAuditTimeline)
	SurfaceAuditWindowExport Surface = Surface(ReadSurfaceAuditWindowExport)

	StepAuthentication Step = "authentication"
	// StepFreshness is the session surface's recent-proof predicate. It runs
	// after the gate has authenticated the session, so its refusals are kept
	// apart from the gate's authentication step.
	StepFreshness     Step = "freshness"
	StepReadAdmission Step = Step(ReadStageAdmission)
	StepReadBegin     Step = Step(ReadStageBegin)
	StepReadConfigure Step = Step(ReadStageConfigure)
	StepReadAnchor    Step = Step(ReadStageAnchor)
	StepReadWindow    Step = Step(ReadStageWindow)
	StepReadPage      Step = Step(ReadStagePage)
)

// Refusal is the complete new recorder input. No error, arbitrary attribute,
// identifier, provider text or request/response payload can be attached.
// Optional status/code are span/log fields only, never metric dimensions.
type Refusal struct {
	Surface Surface
	Step    Step
	Cause   Cause
	Status  StatusCode
	Code    RefusalCode
}

type stepScopeKey struct{}
type stepScope struct {
	// Completion and refusal span mutations share this lock. IsRecording is
	// not a lifetime flag: sampled-out and noop spans may be active too.
	mu      sync.Mutex
	ended   bool
	surface Surface
	step    Step
	span    trace.Span
}

func (scope *stepScope) end() {
	scope.mu.Lock()
	defer scope.mu.Unlock()
	if scope.ended {
		return
	}
	scope.ended = true
	scope.span.End()
}

// StartStep starts an internal child of the current request or operation span.
// Always defer the returned end function. Invalid vocabulary is a quiet no-op.
// The span itself is not exposed as an arbitrary-attribute escape hatch.
func StartStep(ctx context.Context, surface Surface, step Step) (context.Context, func()) {
	if ctx == nil || !validSurfaceStep(surface, step) {
		return ctx, func() {}
	}
	ctx, span := otel.Tracer("brewmdm-control-plane/obs").Start(ctx,
		"brewmdm.step."+string(surface)+"."+string(step),
		trace.WithSpanKind(trace.SpanKindInternal),
		trace.WithAttributes(attribute.String("brewmdm.surface", string(surface)), attribute.String("brewmdm.step", string(step))))
	scope := &stepScope{surface: surface, step: step, span: span}
	ctx = context.WithValue(ctx, stepScopeKey{}, scope)
	return ctx, scope.end
}

// RecordRefusal records one refusal on the matching active step, or starts and
// ends a child step when no matching one exists. It emits one log via the
// operation logger and reports whether it emitted. Caller cancellations
// are not refusals: the legacy read adapter records those at debug instead.
func RecordRefusal(ctx context.Context, refusal Refusal) bool {
	return recordRefusal(ctx, refusal, "", "", nil)
}

// recordRefusal also writes detail, extra closed attributes, to the refusal's
// span inside the same locked update as the refusal itself.
func recordRefusal(ctx context.Context, refusal Refusal, operation SCEPOperation, messageType SCEPMessageType, detail []attribute.KeyValue) bool {
	if ctx == nil || !validRefusal(refusal) || readCancellation(refusal) {
		return false
	}
	logger := loggerFromContext(ctx)
	if logger == nil {
		return false
	}
	ctx, end := beginRefusal(ctx, refusal, detail...)
	defer end()
	attributes := []any{"event.kind", "refusal", "brewmdm.surface", string(refusal.Surface), "brewmdm.step", string(refusal.Step), "error.type", string(refusal.Cause)}
	level := slog.LevelWarn
	if refusal.Cause == CauseCheckinSignatureMissing || refusal.Cause == CauseConnectSignatureMissing {
		// Outside probes send unsigned requests all day; a signature that fails stays a warning.
		level = slog.LevelInfo
	}
	if refusal.Surface == SurfaceStartup && refusal.Step == StepSchema {
		if action := SchemaAction(refusal.Cause); action != "" {
			attributes = append(attributes, "error.action", action)
		}
	}
	if refusal.Surface == SurfaceStartup && refusal.Step == StepOIDCBinding {
		// Preserve the severity of the runtime failure this refusal replaces.
		level = slog.LevelError
		attributes = append(attributes, "error.subsystem", string(StepOIDCBinding))
	}
	if operation != "" {
		RecordSCEPDetails(ctx, operation, messageType)
		attributes = append(attributes, "brewmdm.scep.operation", string(operation), "brewmdm.scep.message_type", string(messageType))
	}
	if refusal.Status != 0 {
		attributes = append(attributes, "http.response.status_code", int(refusal.Status))
	}
	if refusal.Code != "" {
		attributes = append(attributes, "brewmdm.oauth.error_code", string(refusal.Code))
	}
	logger.Log(ctx, level, "brewmdm.refusal", requestAttributes(ctx, attributes)...)
	return true
}

// beginRefusal is the shared signal core used by the new recorder and the two
// legacy log-shape adapters. Its input is equally closed; adapters validate and
// normalize their pre-existing optional fields before invoking it.
//
// detail is written to the span in the same locked update as the refusal.
func beginRefusal(ctx context.Context, refusal Refusal, detail ...attribute.KeyValue) (context.Context, func()) {
	if ctx == nil || !validRefusal(refusal) {
		return ctx, func() {}
	}
	end := func() {}
	scope, _ := ctx.Value(stepScopeKey{}).(*stepScope)
	if scope != nil && scope.surface == refusal.Surface && scope.step == refusal.Step && scope.span.SpanContext().Equal(trace.SpanContextFromContext(ctx)) {
		scope.mu.Lock()
		if scope.ended {
			scope.mu.Unlock()
			scope = nil
		}
	} else {
		scope = nil
	}
	if scope == nil {
		ctx, end = StartStep(ctx, refusal.Surface, refusal.Step)
		scope = ctx.Value(stepScopeKey{}).(*stepScope)
		scope.mu.Lock()
	}
	// Hold through the complete span update. A racing End either exports this
	// refusal on the active step or wins first and forces a fresh child; it
	// cannot land between the lifetime check and the SDK's status/attributes.
	defer scope.mu.Unlock()
	span := scope.span
	span.SetAttributes(attribute.String("error.type", string(refusal.Cause)))
	if len(detail) > 0 {
		span.SetAttributes(detail...)
	}
	if refusal.Status != 0 {
		span.SetAttributes(attribute.Int("http.response.status_code", int(refusal.Status)))
	}
	if refusal.Code != "" {
		span.SetAttributes(attribute.String("brewmdm.oauth.error_code", string(refusal.Code)))
	}
	// A superseded console read is routine, not an operator refusal. Preserve its
	// debug log, do not mark the step Error or inflate the refusal counter.
	if readCancellation(refusal) {
		return ctx, end
	}
	span.SetStatus(codes.Error, "")
	counter, err := otel.Meter("brewmdm-control-plane/obs").Int64Counter("brewmdm.refusals")
	if err == nil {
		counter.Add(ctx, 1, metric.WithAttributes(attribute.String("surface", string(refusal.Surface)), attribute.String("step", string(refusal.Step)), attribute.String("cause", string(refusal.Cause))))
	}
	return ctx, end
}

func validSurfaceStep(surface Surface, step Step) bool {
	if surface == SurfaceStartup {
		return step == StepConfiguration || step == StepPool || step == StepSupervision || step == StepSchema || step == StepOIDCBinding || step == StepPackageStorage
	}
	switch surface {
	case SurfaceSCEP, SurfaceMDMServiceConfig, SurfaceMDMAsset:
		return step == StepDeviceRequest
	}
	if validDeviceSurfaceStep(surface, step) {
		return true
	}
	if surface == SurfaceADE {
		return validADEStep(step)
	}
	if surface == SurfaceADEEnrol {
		return validADEEnrolStep(step)
	}
	if surface == SurfaceSession && step == StepFreshness {
		return true
	}
	if validAuthenticationSubsystem(AuthenticationSubsystem(surface)) {
		return step == StepAuthentication
	}
	return validReadSurface(ReadSurface(surface)) && validReadStage(ReadStage(step))
}

func validRefusal(refusal Refusal) bool {
	if !validSurfaceStep(refusal.Surface, refusal.Step) || (refusal.Status != 0 && (refusal.Status < 100 || refusal.Status > 599)) || (refusal.Code != "" && !ValidOAuthErrorCode(OAuthErrorCode(refusal.Code))) {
		return false
	}
	if refusal.Surface == SurfaceStartup {
		return refusal.Status == 0 && refusal.Code == "" && startupCause(refusal.Step, refusal.Cause)
	}
	switch refusal.Surface {
	case SurfaceSCEP, SurfaceMDMServiceConfig, SurfaceMDMAsset:
		return refusal.Code == "" && validDeviceCause(refusal.Surface, refusal.Cause)
	}
	if validDeviceSurfaceStep(refusal.Surface, refusal.Step) {
		return validDeviceRefusal(refusal)
	}
	if refusal.Surface == SurfaceADE {
		return refusal.Code == "" && validADECause(refusal.Cause)
	}
	if refusal.Surface == SurfaceADEEnrol {
		return refusal.Code == "" && validADEEnrolCause(refusal.Cause)
	}
	if refusal.Step == StepFreshness {
		return refusal.Code == "" && ValidSessionFreshnessCause(AuthenticationCause(refusal.Cause))
	}
	if validAuthenticationSubsystem(AuthenticationSubsystem(refusal.Surface)) {
		return ValidAuthenticationCause(AuthenticationCause(refusal.Cause)) && !ValidSessionFreshnessCause(AuthenticationCause(refusal.Cause))
	}
	return validReadUnavailableCause(ReadUnavailableCause(refusal.Cause))
}

// ValidRefusal reports whether a refusal names a closed (surface, step, cause)
// triple with admissible optional fields. Packages that attribute a refusal to
// a request without recording it again use this to stay inside the vocabulary.
func ValidRefusal(refusal Refusal) bool {
	return validRefusal(refusal)
}

// ClosedRefusalCarrier is implemented by a domain error that names the closed
// refusal it represents. The method returns vocabulary only: never an
// identifier, a wrapped message or request data.
type ClosedRefusalCarrier interface {
	ClosedRefusal() Refusal
}

// RefusalOf returns the closed refusal a domain error chain carries, when one
// does and it is admitted by the vocabulary. It never inspects error text.
func RefusalOf(err error) (Refusal, bool) {
	var carrier ClosedRefusalCarrier
	if err == nil || !errors.As(err, &carrier) {
		return Refusal{}, false
	}
	refusal := carrier.ClosedRefusal()
	if !validRefusal(refusal) {
		return Refusal{}, false
	}
	return refusal, true
}

func readCancellation(refusal Refusal) bool {
	return validReadSurface(ReadSurface(refusal.Surface)) && refusal.Cause == Cause(ReadCauseCancelled)
}
