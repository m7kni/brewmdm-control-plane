package obs

import (
	"context"
	"log/slog"
	"runtime"
	"strings"
)

// RequestFailureClass is the public failure class an HTTP boundary resolved a
// failed request to. It mirrors the boundary's frozen precedence and is a
// closed, low-cardinality vocabulary safe for the request span and access log.
type RequestFailureClass string

// RequestFailureSlot names which failure slot produced an uncaused dependency
// outcome: an error the boundary was told is a dependency failure, or an error
// nobody classified at all.
type RequestFailureSlot string

const (
	// EventRequestFailureUncaused marks a failed request that resolved to the
	// dependency class with no closed cause from any domain. It is the one
	// place the boundary's unknown-to-unavailable collapse becomes visible.
	EventRequestFailureUncaused EventKind = "request.failure.uncaused"

	RequestFailureSchema         RequestFailureClass = "schema"
	RequestFailureAuthentication RequestFailureClass = "authentication"
	RequestFailureAuthorization  RequestFailureClass = "authorization"
	RequestFailureResource       RequestFailureClass = "resource"
	RequestFailureState          RequestFailureClass = "state"
	RequestFailureBudget         RequestFailureClass = "budget"
	RequestFailureDependency     RequestFailureClass = "dependency"

	RequestFailureSlotDependency RequestFailureSlot = "dependency"
	RequestFailureSlotUnknown    RequestFailureSlot = "unknown"
)

// ValidRequestFailureClass reports whether a class belongs to the closed
// vocabulary.
func ValidRequestFailureClass(class RequestFailureClass) bool {
	switch class {
	case RequestFailureSchema, RequestFailureAuthentication, RequestFailureAuthorization,
		RequestFailureResource, RequestFailureState, RequestFailureBudget, RequestFailureDependency:
		return true
	}
	return false
}

// DependencyCause describes the reason for a dependency response where the
// domain supplied no refusal triple. Never use the driver's message.
type DependencyCause string

const (
	DependencyReaderBusy     DependencyCause = "reader-pair-busy"
	DependencyPolicy         DependencyCause = "policy-unavailable"
	DependencySetupProgress  DependencyCause = "setup-progress-unavailable"
	DependencyCommand        DependencyCause = "command-unavailable"
	DependencyDeadline       DependencyCause = "deadline"
	DependencyCancelled      DependencyCause = "cancelled"
	DependencyQueryCancelled DependencyCause = "query-cancelled"
	DependencySerialization  DependencyCause = "serialization"
	DependencyDatabase       DependencyCause = "database"
	DependencyUnclassified   DependencyCause = "unclassified"
)

// RecordUncausedRequestFailure names the caller even for an opaque dependency
// error. A cancelled request already has an access record with status 499.
func RecordUncausedRequestFailure(ctx context.Context, slot RequestFailureSlot, cause DependencyCause) bool {
	if slot != RequestFailureSlotDependency && slot != RequestFailureSlotUnknown {
		return false
	}
	level := slog.LevelWarn
	switch cause {
	case DependencyReaderBusy, DependencyPolicy, DependencySetupProgress, DependencyCommand, DependencyDeadline, DependencyQueryCancelled, DependencySerialization, DependencyDatabase, DependencyUnclassified:
	case DependencyCancelled:
		level = slog.LevelDebug
	default:
		return false
	}
	logger := loggerFromContext(ctx)
	if logger == nil {
		return false
	}
	attributes := []any{
		"event.kind", string(EventRequestFailureUncaused),
		"brewmdm.failure.class", string(RequestFailureDependency),
		"brewmdm.failure.slot", string(slot),
		"error.type", string(cause),
	}
	// Skip the attribution helper and the generic response writer. Only a
	// compiled Go symbol is eligible, never the raw URL or path parameters.
	var pcs [4]uintptr
	frames := runtime.CallersFrames(pcs[:runtime.Callers(2, pcs[:])])
	for {
		frame, more := frames.Next()
		if !strings.HasSuffix(frame.Function, "/httpapi.attributeResolvedFailure") && !strings.HasSuffix(frame.Function, "/httpapi.writeFailure") {
			attributes = append(attributes, "code.function.name", frame.Function)
			break
		}
		if !more {
			break
		}
	}
	logger.Log(ctx, level, "brewmdm.http.failure.uncaused", requestAttributes(ctx, attributes)...)
	return true
}
