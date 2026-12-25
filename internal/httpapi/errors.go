package httpapi

import (
	"context"
	"errors"
	"net/http"

	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/device"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/activationlock"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrolissuer"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/setupprogress"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/packagebucket"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/targetplatform"
)

// errAgentDeliveryReplayConflict keeps the generic application route's response unchanged.
var errAgentDeliveryReplayConflict = errors.New("agent delivery replay has different details")

// errScriptBodyMark refuses a library or attribute script that starts with a
// byte order mark. An editor hides the mark, so the answer names it.
var errScriptBodyMark = errors.New("script starts with a byte order mark")

// FailureClass is the frozen public error precedence. Domain packages retain
// private causes; HTTP responses expose only these fixed classifications.
type FailureClass uint8

const (
	FailureNone FailureClass = iota
	FailureSchema
	FailureAuthentication
	FailureAuthorization
	FailureResource
	FailureState
	FailureBudget
	FailureDependency
)

// FailureSet represents failures discovered at the fixed request phases.
type FailureSet struct {
	Schema         error
	Authentication error
	Authorization  error
	Resource       error
	State          error
	Budget         error
	Dependency     error
	Unknown        error
	// Parameter is the name of a safe, caller-controlled input that made the
	// request invalid. It is deliberately a name, never the rejected value.
	Parameter string
}

// PublicFailure is safe to serialize. Cause and Retryable are closed public
// classifications; private domain errors never cross the HTTP boundary.
type PublicFailure struct {
	Class      FailureClass
	Status     int
	PublicCode string
	Cause      string
	Retryable  bool
	Parameter  string
}

// ResolveFailure applies schema, authentication, authorization, exact-resource,
// state/replay, budget and dependency precedence in that order. Unknown errors
// collapse to dependency unavailable.
func ResolveFailure(set FailureSet) PublicFailure {
	var activationLockUnavailable *activationlock.ServerUnavailableError
	var tapTerm *policy.TapTrustTermRefusal
	var issuerInput *enrolissuer.InvalidError
	var packageConflict *pkgcatalogue.ConflictError
	var outOfScopeTargets *outOfScopeTargetsError
	switch {
	case errors.Is(set.Schema, errScriptBodyMark):
		return PublicFailure{Class: FailureSchema, Status: http.StatusBadRequest, PublicCode: "invalid-request", Cause: "The script starts with a byte order mark (U+FEFF). Remove it, then save the script again.", Parameter: safeFailureParameter(set.Parameter)}
	case errors.As(set.Schema, &tapTerm):
		return PublicFailure{Class: FailureSchema, Status: http.StatusBadRequest, PublicCode: "invalid-request", Cause: tapTerm.Cause, Parameter: safeFailureParameter(tapTerm.Parameter)}
	case errors.As(set.Schema, &issuerInput) && issuerInput.UnsupportedKeyAt > 0:
		return PublicFailure{Class: FailureSchema, Status: http.StatusBadRequest, PublicCode: "invalid-request", Cause: issuerInput.Error(), Parameter: safeFailureParameter(issuerInput.Parameter)}
	case set.Schema != nil:
		return PublicFailure{Class: FailureSchema, Status: http.StatusBadRequest, PublicCode: "invalid-request", Cause: "The request could not be validated.", Parameter: safeFailureParameter(set.Parameter)}
	case set.Authentication != nil:
		return PublicFailure{Class: FailureAuthentication, Status: http.StatusUnauthorized, PublicCode: "unauthorized", Cause: "Authentication is required."}
	case errors.As(set.Authorization, &outOfScopeTargets):
		return PublicFailure{Class: FailureAuthorization, Status: http.StatusForbidden, PublicCode: "forbidden", Cause: outOfScopeTargets.cause}
	case set.Authorization != nil:
		return PublicFailure{Class: FailureAuthorization, Status: http.StatusForbidden, PublicCode: "forbidden", Cause: "This session is not permitted to perform this action."}
	case set.Resource != nil:
		return PublicFailure{Class: FailureResource, Status: http.StatusNotFound, PublicCode: "not-found", Cause: "The requested resource was not found."}
	case errors.As(set.State, &activationLockUnavailable):
		return PublicFailure{Class: FailureState, Status: http.StatusConflict, PublicCode: "invalid-state", Cause: string(activationLockUnavailable.Reason)}
	case errors.Is(set.State, declarative.ErrAgentPackageNotEnabled):
		return PublicFailure{Class: FailureState, Status: http.StatusConflict, PublicCode: "invalid-state", Cause: "Declarative management is not enabled for this enrolment. Enable it before sending the agent package."}
	case errors.Is(set.State, errAgentDeliveryReplayConflict):
		return PublicFailure{Class: FailureState, Status: http.StatusConflict, PublicCode: "invalid-state", Cause: "This key was already used with different delivery details."}
	case errors.Is(set.State, appinstall.ErrAgentRetryUnconfirmed):
		return PublicFailure{Class: FailureState, Status: http.StatusConflict, PublicCode: "invalid-state", Cause: "The current version has no confirmed failed installation to retry."}
	case errors.Is(set.State, appinstall.ErrAgentConflict):
		return PublicFailure{Class: FailureState, Status: http.StatusConflict, PublicCode: "invalid-state", Cause: "A replacement needs both a different version and different package bytes. A retry needs the original package details."}
	case errors.Is(set.State, mdm.ErrAgentPackagePredecessor):
		return PublicFailure{Class: FailureState, Status: http.StatusConflict, PublicCode: "invalid-state", Cause: "The previous delivery does not have a consistent declaration pair to replace."}
	case errors.Is(set.State, profiles.ErrProfileUUIDReused):
		return PublicFailure{Class: FailureState, Status: http.StatusConflict, PublicCode: "invalid-state", Cause: profiles.ProfileUUIDReusedCause}
	case errors.Is(set.State, layercompose.ErrGroupPriorityUnset):
		return PublicFailure{Class: FailureState, Status: http.StatusConflict, PublicCode: "invalid-state", Cause: "group-priority-unset"}
	case errors.Is(set.State, layercompose.ErrGroupPriorityAlreadySet):
		return PublicFailure{Class: FailureState, Status: http.StatusConflict, PublicCode: "invalid-state", Cause: "group-priority-already-set"}
	case errors.Is(set.State, fleetconfig.ErrMaskedProfileBackup):
		return PublicFailure{Class: FailureState, Status: http.StatusConflict, PublicCode: "invalid-state", Cause: mdmProfileBackupMaskedCause}
	case errors.Is(set.State, device.ErrDeviceErasureRecoveryOpen):
		return PublicFailure{Class: FailureState, Status: http.StatusConflict, PublicCode: "invalid-state", Cause: "Pre-authorised enrolment recovery is still open for this device. Wait for maintenance to close recovery before erasing its data."}
	case errors.Is(set.State, targetplatform.ErrLinux):
		return PublicFailure{Class: FailureState, Status: http.StatusConflict, PublicCode: "invalid-state", Cause: linuxTargetCause}
	case errors.As(set.State, &packageConflict):
		return PublicFailure{Class: FailureState, Status: http.StatusConflict, PublicCode: "invalid-state", Cause: packageConflict.Reason}
	case set.State != nil:
		return PublicFailure{Class: FailureState, Status: http.StatusConflict, PublicCode: "invalid-state", Cause: "The request conflicts with current state."}
	case set.Budget != nil:
		return PublicFailure{Class: FailureBudget, Status: http.StatusTooManyRequests, PublicCode: "rate-limited", Cause: "The server is rate limiting requests.", Retryable: true}
	case errors.Is(set.Dependency, packagebucket.ErrNoRoom):
		return PublicFailure{Class: FailureDependency, Status: http.StatusServiceUnavailable, PublicCode: "package-store-full", Cause: packagebucket.NoRoomMessage, Retryable: true}
	case errors.Is(set.Dependency, packagebucket.ErrNotWritable):
		return PublicFailure{Class: FailureDependency, Status: http.StatusServiceUnavailable, PublicCode: "package-store-unwritable", Cause: packagebucket.NotWritableMessage, Retryable: true}
	case set.Dependency != nil || set.Unknown != nil:
		return PublicFailure{Class: FailureDependency, Status: http.StatusServiceUnavailable, PublicCode: "unavailable", Cause: "A required service is unavailable.", Retryable: true}
	default:
		return PublicFailure{}
	}
}

const linuxTargetCause = "A selected device runs Linux, which does not take this action. Remove Linux devices and try again."

func safeFailureParameter(parameter string) string {
	if parameter == "" || len(parameter) > 64 {
		return ""
	}
	for index, character := range parameter {
		if (character < 'a' || character > 'z') && (character < 'A' || character > 'Z') &&
			(character < '0' || character > '9') && character != '.' && character != '_' && character != '-' {
			return ""
		}
		if index == 0 && (character < 'a' || character > 'z') && (character < 'A' || character > 'Z') {
			return ""
		}
	}
	return parameter
}

// addFailureMetadata upgrades legacy error maps at the HTTP serialization
// boundary. A few protocol-specific routes retain their own public error code
// (for example, an endpoint-update conflict), but they still use the same
// cause, retry and correlation contract as classified failures.
func addFailureMetadata(status int, requestID string, value any) any {
	if status < http.StatusBadRequest {
		return value
	}
	var code string
	var payload map[string]any
	switch typed := value.(type) {
	case map[string]string:
		code = typed["error"]
		if code == "" {
			return value
		}
		payload = make(map[string]any, len(typed)+3)
		for key, item := range typed {
			payload[key] = item
		}
	case map[string]any:
		code, _ = typed["error"].(string)
		if code == "" {
			return value
		}
		payload = make(map[string]any, len(typed)+3)
		for key, item := range typed {
			payload[key] = item
		}
	default:
		return value
	}
	cause, retryable := inferFailureMetadata(status, code)
	if _, present := payload["cause"]; !present {
		payload["cause"] = cause
	}
	if _, present := payload["retryable"]; !present {
		payload["retryable"] = retryable
	}
	if _, present := payload["requestId"]; !present {
		payload["requestId"] = requestID
	}
	return payload
}

func inferFailureMetadata(status int, code string) (string, bool) {
	switch code {
	case "invalid-request":
		return "The request could not be validated.", false
	case "unauthorized":
		return "Authentication is required.", false
	case "forbidden":
		return "This session is not permitted to perform this action.", false
	case "not-found":
		return "The requested resource was not found.", false
	case "rate-limited":
		return "The server is rate limiting requests.", true
	case "request-too-large":
		return "The request body exceeds the allowed size.", false
	case "method-not-allowed":
		return "The request method is not supported for this endpoint.", false
	}
	switch {
	case status == http.StatusBadRequest:
		return "The request could not be validated.", false
	case status == http.StatusUnauthorized:
		return "Authentication is required.", false
	case status == http.StatusForbidden:
		return "This session is not permitted to perform this action.", false
	case status == http.StatusNotFound:
		return "The requested resource was not found.", false
	case status == http.StatusTooManyRequests:
		return "The server is rate limiting requests.", true
	case status >= http.StatusInternalServerError:
		return "A required service is unavailable.", true
	default:
		return "The request conflicts with current state.", false
	}
}

// telemetryClass names a public failure class in the closed telemetry
// vocabulary. FailureNone has no name.
func (class FailureClass) telemetryClass() obs.RequestFailureClass {
	switch class {
	case FailureSchema:
		return obs.RequestFailureSchema
	case FailureAuthentication:
		return obs.RequestFailureAuthentication
	case FailureAuthorization:
		return obs.RequestFailureAuthorization
	case FailureResource:
		return obs.RequestFailureResource
	case FailureState:
		return obs.RequestFailureState
	case FailureBudget:
		return obs.RequestFailureBudget
	case FailureDependency:
		return obs.RequestFailureDependency
	}
	return ""
}

// answered returns the error in the slot ResolveFailure answered with.
func (set FailureSet) answered(class FailureClass) error {
	switch class {
	case FailureSchema:
		return set.Schema
	case FailureAuthentication:
		return set.Authentication
	case FailureAuthorization:
		return set.Authorization
	case FailureResource:
		return set.Resource
	case FailureState:
		return set.State
	case FailureBudget:
		return set.Budget
	case FailureDependency:
		if set.Dependency != nil {
			return set.Dependency
		}
		return set.Unknown
	}
	return nil
}

// attributeResolvedFailure puts the resolved class on the request span and
// access log, plus the closed cause when the answered error carries one. A
// dependency answer with no cause from any domain - the boundary's
// unknown-to-unavailable collapse - is logged at warn. It never reads an
// error's text and never changes the response.
func attributeResolvedFailure(writer http.ResponseWriter, failures FailureSet, failure PublicFailure) {
	attribution := attributionOf(writer)
	if attribution == nil || failure.Class == FailureNone {
		return
	}
	attribution.setFailureClass(failure.Class.telemetryClass())
	if refusal, ok := obs.RefusalOf(failures.answered(failure.Class)); ok {
		attribution.setFailure(string(refusal.Surface), string(refusal.Step), string(refusal.Cause))
		return
	}
	if failure.Class != FailureDependency || attribution.hasFailureCause() {
		return
	}
	slot := obs.RequestFailureSlotDependency
	if failures.Dependency == nil {
		slot = obs.RequestFailureSlotUnknown
	}
	ctx := attribution.context()
	obs.RecordUncausedRequestFailure(ctx, slot, dependencyCause(ctx, failures.answered(failure.Class)))
}

// A PostgreSQL query cancellation can also come from an administrator or a
// statement timeout. Only the request context can confirm the caller went away.
func dependencyCause(ctx context.Context, err error) obs.DependencyCause {
	var database interface{ SQLState() string }
	switch {
	case errors.As(err, &database):
		switch database.SQLState() {
		case "40001":
			return obs.DependencySerialization
		case "57014":
			return obs.DependencyQueryCancelled
		}
		return obs.DependencyDatabase
	case errors.Is(err, context.DeadlineExceeded):
		return obs.DependencyDeadline
	case errors.Is(ctx.Err(), context.Canceled) && errors.Is(err, context.Canceled):
		return obs.DependencyCancelled
	case errors.Is(err, device.ErrReaderPairBusy), errors.Is(err, policy.ErrReaderPairBusy):
		return obs.DependencyReaderBusy
	case errors.Is(err, policy.ErrPolicyUnavailable):
		return obs.DependencyPolicy
	case errors.Is(err, setupprogress.ErrUnavailable):
		return obs.DependencySetupProgress
	case errors.Is(err, command.ErrUnavailable):
		return obs.DependencyCommand
	default:
		return obs.DependencyUnclassified
	}
}
