package obs

import "context"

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

// RecordUncausedRequestFailure emits one warn record for a request the HTTP
// boundary answered as dependency-unavailable without any closed cause. It
// carries the class, the slot and the request correlation only: never the
// error, its text or any request data. It reports whether it emitted.
func RecordUncausedRequestFailure(ctx context.Context, slot RequestFailureSlot) bool {
	if slot != RequestFailureSlotDependency && slot != RequestFailureSlotUnknown {
		return false
	}
	logger := loggerFromContext(ctx)
	if logger == nil {
		return false
	}
	logger.WarnContext(ctx, "brewmdm.http.failure.uncaused", requestAttributes(ctx, []any{
		"event.kind", string(EventRequestFailureUncaused),
		"brewmdm.failure.class", string(RequestFailureDependency),
		"brewmdm.failure.slot", string(slot),
	})...)
	return true
}
