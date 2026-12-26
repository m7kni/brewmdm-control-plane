package httpapi

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"slices"
	"strings"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// DeviceGroupScopeResolver reads a browser session's device-group scope
// (#2927) for an explicit access operation; auth.Store implements it. Passing
// no targets checks only whether the qualifying role assignments for op are
// restricted; passing one or more targets requires every target to be covered
// by a complete qualifying assignment for Admitted to be true.
type DeviceGroupScopeResolver interface {
	DeviceGroupScope(context.Context, []byte, auth.Operation, ...devicescope.Target) (devicescope.Verdict, error)
}

var (
	errOutsideDeviceGroupScope = errors.New("device is outside the device group scope")
	errFleetWideUnderScope     = errors.New("fleet-wide objects need an unscoped role")
	errOutOfScopeTarget        = errors.New("every target must be inside the device group scope")
)

const maximumReportedOutOfScopeTargets = 16

type outOfScopeTargetsError struct {
	cause string
}

func (e *outOfScopeTargetsError) Error() string { return e.cause }

func newOutOfScopeTargetsError(failed []devicescope.Target) error {
	if len(failed) == 0 {
		return errOutOfScopeTarget
	}
	ids := make([]string, 0, len(failed))
	for _, target := range failed {
		ids = append(ids, target.ID.String())
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)
	if len(ids) > maximumReportedOutOfScopeTargets {
		extra := len(ids) - maximumReportedOutOfScopeTargets
		return &outOfScopeTargetsError{
			cause: fmt.Sprintf("Targets outside the permitted device scope: %s (+%d more).", strings.Join(ids[:maximumReportedOutOfScopeTargets], ", "), extra),
		}
	}
	return &outOfScopeTargetsError{
		cause: fmt.Sprintf("Targets outside the permitted device scope: %s.", strings.Join(ids, ", ")),
	}
}

func deviceGroupScopeBodyLimit() uint64 {
	limit := max(
		browserauth.BrowserAuthOuterIngressBytes,
		protocol.OperationCommandIngressBytes,
		protocol.CustomAttributesV1OuterIngressBytes,
	)
	if limits, err := adminapi.LimitsV1(); err == nil && limits.ResponseBytes > limit {
		limit = limits.ResponseBytes
	}
	return limit
}

// deviceGroupScopeBoundary narrows a browser session whose role assignment is
// scoped to device groups (#2927). It runs after routeAuthorityBoundary, whose
// compiled entry and match it reads, and before any handler: a single-device
// route for a device outside the scope answers as not found, a device list is
// served marked as narrowed so its query filters to the scope, group-scoped
// and bulk device actions pass only when every named target is proved inside
// the scope (refusing fail-closed with forbidden otherwise), any other
// governed route answers forbidden, and an unscoped session is never touched.
// Bearer-only requests have no session cookies. A handler may still authorise
// a cookie session when an Authorization header is present, so the same
// session credentials must determine whether scope applies here.
func deviceGroupScopeBoundary(resolver DeviceGroupScopeResolver) func(http.Handler) http.Handler {
	bodyLimit := deviceGroupScopeBodyLimit()
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			entry, ok := routeAuthorityFromContext(request.Context())
			if !ok {
				next.ServeHTTP(writer, request)
				return
			}
			rawQuery := ""
			if request.URL != nil {
				rawQuery = request.URL.RawQuery
			}
			route := devicescope.Route{Key: entry.key, Governed: entry.kind == routeCapability || entry.kind == routeStructural, RawQuery: rawQuery}
			if match, ok := routeMatchFromContext(request.Context()); ok {
				route.Param = match.URLParam
			}
			plan := devicescope.PlanRoute(route)
			if plan.Outcome == devicescope.Pass {
				next.ServeHTTP(writer, request)
				return
			}
			// Carry the path target alongside the compiled operation so
			// services (including bearer token paths) evaluate Decide against
			// the exact target rather than treating a targeted route as global.
			if plan.Target.Kind != devicescope.TargetNone && entry.operation.Key != "" {
				request = request.WithContext(auth.WithOperation(request.Context(), entry.operation, plan.Target))
			}
			// Leave requests without a session pair to the route's authoriser.
			sessionToken, _, ok := ownerEnrollmentCredentials(request)
			if !ok {
				next.ServeHTTP(writer, request)
				return
			}
			if plan.Outcome == devicescope.CheckBody {
				verdict, err := resolver.DeviceGroupScope(request.Context(), sessionToken, entry.operation)
				if err != nil {
					writeFailure(writer, FailureSet{Dependency: err})
					return
				}
				if verdict.Forbidden {
					writeFailure(writer, FailureSet{Authorization: errOutOfScopeTarget})
					return
				}
				if !verdict.Restricted {
					next.ServeHTTP(writer, request)
					return
				}
				if request.Body == nil || headerPresent(request, "Content-Encoding") || bodyLimit >= uint64(math.MaxInt64)-1 {
					writeFailure(writer, FailureSet{Authorization: errOutOfScopeTarget})
					return
				}
				originalBody := request.Body
				raw, err := io.ReadAll(io.LimitReader(originalBody, int64(bodyLimit)+1)) // #nosec G115 -- checked below MaxInt64-1 above.
				_ = originalBody.Close()
				if err != nil || uint64(len(raw)) > bodyLimit {
					writeFailure(writer, FailureSet{Authorization: errOutOfScopeTarget})
					return
				}
				request.Body = io.NopCloser(bytes.NewReader(raw))
				request.ContentLength = int64(len(raw))
				targets, ok := devicescope.ExtractBodyTargets(route.Key, raw)
				if !ok {
					writeFailure(writer, FailureSet{Authorization: errOutOfScopeTarget})
					return
				}
				targetVerdict, err := resolver.DeviceGroupScope(request.Context(), sessionToken, entry.operation, targets...)
				if err != nil {
					writeFailure(writer, FailureSet{Dependency: err})
					return
				}
				if devicescope.DecideTargets(targets, targetVerdict) == devicescope.Pass {
					if entry.operation.Key != "" {
						request = request.WithContext(auth.WithOperation(request.Context(), entry.operation, targets...))
					}
					next.ServeHTTP(writer, request)
					return
				}
				if targetVerdict.Forbidden && len(targetVerdict.FailedTargets) > 0 {
					writeFailure(writer, FailureSet{Authorization: newOutOfScopeTargetsError(targetVerdict.FailedTargets)})
					return
				}
				writeFailure(writer, FailureSet{Authorization: errOutOfScopeTarget})
				return
			}
			var verdict devicescope.Verdict
			var err error
			if plan.Target.Kind == devicescope.TargetNone {
				verdict, err = resolver.DeviceGroupScope(request.Context(), sessionToken, entry.operation)
			} else {
				verdict, err = resolver.DeviceGroupScope(request.Context(), sessionToken, entry.operation, plan.Target)
			}
			if err != nil {
				writeFailure(writer, FailureSet{Dependency: err})
				return
			}
			switch devicescope.Decide(plan, verdict) {
			case devicescope.Pass:
				next.ServeHTTP(writer, request)
			case devicescope.Narrow:
				next.ServeHTTP(writer, request.WithContext(devicescope.WithNarrowed(request.Context())))
			case devicescope.Hide:
				writeFailure(writer, FailureSet{Resource: errOutsideDeviceGroupScope})
			default:
				if plan.Outcome == devicescope.CheckGroup {
					writeFailure(writer, FailureSet{Authorization: errOutOfScopeTarget})
					return
				}
				writeFailure(writer, FailureSet{Authorization: errFleetWideUnderScope})
			}
		})
	}
}
