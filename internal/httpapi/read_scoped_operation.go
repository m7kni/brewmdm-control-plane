package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/advisory"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/ownerread"
	"github.com/m7kni/brewmdm-control-plane/internal/packagerollup"
)

type readAuthorityKey struct{}

// readScopeAuthority is the token service seam for read-scoped admission. A
// router only offers it to routes when the service has read scopes enabled.
type readScopeAuthority interface {
	AdmitRead(context.Context, string, apitoken.Scope, string) (apitoken.Actor, error)
}

// scopedReadHandler serves the masked projection of one route to a read-scoped
// token. It receives the admitted read identity and never a browser session.
type scopedReadHandler func(http.ResponseWriter, *http.Request, auth.Session)

// readScopedOperation opts one registered GET into read-scoped bearer
// admission beside its existing agent-credential and browser behaviour. Without
// a bearer it is the browser handler; with a token carrying exactly its read
// scope it serves the scoped projection; any other token follows the agent
// admission, which refuses a read-scoped token with the generic 403.
type readScopedOperation struct {
	agentOperation
	scope  apitoken.Scope
	scoped scopedReadHandler
}

func readScoped(scope apitoken.Scope, browser http.HandlerFunc, scoped scopedReadHandler) readScopedOperation {
	capability, _ := apitoken.CapabilityForScope(scope)
	return readScopedOperation{agentOperation: agentOperation{capability: capability, handler: browser}, scope: scope, scoped: scoped}
}

func (op readScopedOperation) readScope() apitoken.Scope { return op.scope }

// registeredReadScopeOperation lets the router enumerate the mounted routes
// that accept a read scope, for the published contract and its guards.
type registeredReadScopeOperation interface{ readScope() apitoken.Scope }

func (op readScopedOperation) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	authority, enabled := r.Context().Value(readAuthorityKey{}).(readScopeAuthority)
	if !enabled || !headerPresent(r, "Authorization") {
		op.agentOperation.ServeHTTP(w, r)
		return
	}
	if entry, ok := routeAuthorityFromContext(r.Context()); ok && !entry.allowsReadScope(op.scope, op.capability) {
		writeFailure(w, FailureSet{Authorization: apitoken.ErrForbidden})
		return
	}
	r, ok := bearerWithoutBrowserState(r)
	if !ok {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	secret, ok := bearerPresentation(r)
	if !ok {
		writeFailure(w, FailureSet{Authentication: apitoken.ErrUnauthorized})
		return
	}
	pattern := chi.RouteContext(r.Context()).RoutePattern()
	actor, err := authority.AdmitRead(withTrustedBearerSource(r.Context(), r.RemoteAddr), secret, op.scope, r.Method+" "+pattern)
	if err != nil {
		writeAgentAdmissionFailure(w, err)
		return
	}
	if actor.Scope == apitoken.AgentOperations {
		if entry, ok := routeAuthorityFromContext(r.Context()); ok && !entry.allowsAgent(op.capability, "") {
			writeFailure(w, FailureSet{Authorization: apitoken.ErrForbidden})
			return
		}
		serveAgentUse(w, r, actor, op.capability, op.handler)
		return
	}
	admitted := r.Clone(r.Context())
	admitted.Header.Del("Authorization")
	op.serveScopedActor(w, admitted, actor)
}

// serveScopedActor reaches only the masked handler with the route's exact
// admitted read grant. It must never fall back to the browser or agent handler.
func (op readScopedOperation) serveScopedActor(w http.ResponseWriter, r *http.Request, actor apitoken.Actor) {
	token, err := canonicalid.Read(actor.TokenID)
	if err != nil || actor.UseID == uuid.Nil || !canonicalUUID(actor.MintedByUserID) || actor.Scope != op.scope {
		writeFailure(w, FailureSet{Dependency: apitoken.ErrUnavailable})
		return
	}
	session := auth.Session{UserID: actor.MintedByUserID, ReadGrant: &auth.ReadGrant{TokenID: token, UseID: actor.UseID, Scope: string(actor.Scope), Capability: op.capability}}
	op.scoped(w, r, session)
}

// scopedFraming refuses a body, an encoding or an idempotency key on a scoped
// read. Browser framing was already refused before admission.
func scopedFraming(r *http.Request) bool {
	return !headerPresent(r, "Content-Type") && !headerPresent(r, "Content-Encoding") && !headerPresent(r, "Idempotency-Key") && emptyBody(r)
}

// scopedQuery parses the raw query into a closed key set. Unknown keys,
// repeated keys, empty values and invalid encodings are refused as a group; the
// caller answers a generic 400 that echoes nothing.
func scopedQuery(r *http.Request, allowed ...string) (map[string]string, bool) {
	values, ok := closedQuery(r, nil, allowed...)
	if !ok {
		return nil, false
	}
	result := make(map[string]string, len(values))
	for key := range values {
		result[key] = values.Get(key)
	}
	return result, true
}

// closedQuery is scopedQuery for a query whose lists keys may repeat; a single
// key still may not.
func closedQuery(r *http.Request, lists []string, single ...string) (url.Values, bool) {
	if r.URL.ForceQuery {
		return nil, false
	}
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, false
	}
	for key, entries := range values {
		if list := slices.Contains(lists, key); !list && (!slices.Contains(single, key) || len(entries) != 1) {
			return nil, false
		}
		for _, entry := range entries {
			if entry == "" || !utf8.ValidString(entry) || strings.ContainsRune(entry, '\x00') {
				return nil, false
			}
		}
	}
	return values, true
}

func writeScopedJSON(w http.ResponseWriter, value any, limit uint64) bool {
	var encoded bytes.Buffer
	encoder := json.NewEncoder(&encoded)
	encoder.SetEscapeHTML(false)
	if encoder.Encode(value) != nil || uint64(encoded.Len()) > limit { // #nosec G115 -- bytes.Buffer length is non-negative.
		writeFailure(w, FailureSet{Dependency: apitoken.ErrUnavailable})
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(encoded.Bytes())
	return true
}

func scopedInvalid(w http.ResponseWriter) { writeFailure(w, FailureSet{Schema: errInvalidRequest}) }

// scopedCursorPrefix preserves the scoped route's cursor framing. The domain
// binds the cursor to the authorised fleet view independently of this prefix.
const scopedCursorPrefix = "scoped1."

// Fleet projections. Each is a typed copy of exactly the fields the contract
// names; a field added to the browser projection is absent here until the
// contract names it.

type scopedMDMEnrolment struct {
	Status     string `json:"status"`
	Supervised *bool  `json:"supervised"`
}

type scopedDeviceFacts struct {
	CollectedAt     time.Time `json:"collectedAt"`
	AcceptedAt      time.Time `json:"acceptedAt"`
	Status          string    `json:"status"`
	OSVersion       string    `json:"osVersion"`
	OSBuild         string    `json:"osBuild"`
	ModelIdentifier *string   `json:"modelIdentifier"`
	MarketingName   *string   `json:"marketingName"`
	Architecture    string    `json:"architecture"`
}

type scopedLivenessEvaluation struct {
	PolicyRevision uint64    `json:"policyRevision"`
	EvaluatedAt    time.Time `json:"evaluatedAt"`
	StaleCutoff    time.Time `json:"staleCutoff"`
}

type scopedRuntimeSurface struct {
	State      string    `json:"state"`
	ReportedAt time.Time `json:"reportedAt"`
	UpdatedAt  time.Time `json:"updatedAt"`
}

type scopedDeviceListItem struct {
	ID              string              `json:"id"`
	Platform        string              `json:"platform"`
	AuthorityStatus string              `json:"authorityStatus"`
	Liveness        *string             `json:"liveness"`
	LastSeenAt      time.Time           `json:"lastSeenAt"`
	CreatedAt       time.Time           `json:"createdAt"`
	RevokedAt       *time.Time          `json:"revokedAt"`
	RetiredAt       *time.Time          `json:"retiredAt"`
	MDMEnrolment    *scopedMDMEnrolment `json:"mdmEnrolment"`
}

type scopedDevicePage struct {
	Items              []scopedDeviceListItem   `json:"items"`
	NextCursor         *string                  `json:"nextCursor"`
	LivenessEvaluation scopedLivenessEvaluation `json:"livenessEvaluation"`
}

type scopedScriptReadiness struct {
	State       string     `json:"state"`
	ReportedAt  *time.Time `json:"reportedAt"`
	SigningHold *string    `json:"signingHold"`
}

type scopedDeviceDetail struct {
	scopedDeviceListItem
	ScriptReadiness      *scopedScriptReadiness    `json:"scriptReadiness"`
	LivenessEvaluation   *scopedLivenessEvaluation `json:"livenessEvaluation"`
	RuntimeSurfaceStatus *scopedRuntimeSurface     `json:"runtimeSurfaceStatus"`
	Facts                *scopedDeviceFacts        `json:"facts"`
}

func scopedDeviceItem(device ownerread.Device) scopedDeviceListItem {
	item := scopedDeviceListItem{
		ID: device.ID, Platform: device.Platform, AuthorityStatus: device.AuthorityStatus, Liveness: device.Liveness,
		LastSeenAt: device.LastSeenAt, CreatedAt: device.CreatedAt, RevokedAt: device.RevokedAt, RetiredAt: device.RetiredAt,
	}
	if device.MDMEnrolment != nil {
		item.MDMEnrolment = &scopedMDMEnrolment{Status: device.MDMEnrolment.Status, Supervised: device.MDMEnrolment.Supervised}
	}
	return item
}

func (routes ownerWaveTwoRoutes) devicesScoped(w http.ResponseWriter, r *http.Request, session auth.Session) {
	values, ok := scopedQuery(r, "cursor", "status", "liveness", "retired", "sort", "direction")
	if !ok || !scopedFraming(r) {
		scopedInvalid(w)
		return
	}
	query := ownerread.ListQuery{Filters: map[string]string{}}
	for key, value := range values {
		if uint64(len(value)) > routes.config.CursorUTF8Bytes {
			scopedInvalid(w)
			return
		}
		switch key {
		case "cursor":
			if !strings.HasPrefix(value, scopedCursorPrefix) || len(value) == len(scopedCursorPrefix) {
				scopedInvalid(w)
				return
			}
			query.Cursor = strings.TrimPrefix(value, scopedCursorPrefix)
		case "sort":
			query.Sort = value
		case "direction":
			query.Direction = value
		default:
			query.Filters[key] = value
		}
	}
	switch {
	case query.Sort != "" && query.Sort != "createdAt", query.Direction != "" && query.Sort == "", query.Sort != "" && query.Direction != "asc" && query.Direction != "desc":
		scopedInvalid(w)
		return
	}
	if v := query.Filters["status"]; v != "" && v != "active" && v != "revoked" {
		scopedInvalid(w)
		return
	}
	if v := query.Filters["liveness"]; v != "" && v != "current" && v != "stale" && v != "never-seen" {
		scopedInvalid(w)
		return
	}
	if v := query.Filters["retired"]; v != "" && v != "true" {
		scopedInvalid(w)
		return
	}
	if wantsMatchingCSV(r) {
		writeMatchingCSV(w, r, "devices", query.Cursor, routes.config.ResponseBytes, scopedDeviceCSVColumns, func(cursor string) (matchingPage[scopedDeviceListItem], error) {
			query.Cursor = cursor
			page, err := routes.config.Reads.ListDevicesQuery(r.Context(), session, query)
			items := make([]scopedDeviceListItem, 0, len(page.Items))
			for _, device := range page.Items {
				items = append(items, scopedDeviceItem(device))
			}
			return matchingPage[scopedDeviceListItem]{items: items, next: page.NextCursor}, err
		}, routes.writeReadFailure)
		return
	}
	page, err := routes.config.Reads.ListDevicesQuery(r.Context(), session, query)
	if err != nil {
		routes.writeReadFailure(w, err)
		return
	}
	out := scopedDevicePage{
		Items:              make([]scopedDeviceListItem, 0, len(page.Items)),
		LivenessEvaluation: scopedLivenessEvaluation(page.LivenessEvaluation),
	}
	for _, device := range page.Items {
		out.Items = append(out.Items, scopedDeviceItem(device))
	}
	if page.NextCursor != nil {
		cursor := scopedCursorPrefix + *page.NextCursor
		out.NextCursor = &cursor
	}
	writeScopedJSON(w, out, routes.config.ResponseBytes)
}

func (routes ownerWaveTwoRoutes) deviceScoped(w http.ResponseWriter, r *http.Request, session auth.Session) {
	deviceID := chi.URLParam(r, "deviceId")
	if r.URL.RawQuery != "" || r.URL.ForceQuery || !scopedFraming(r) || !canonicalUUID(deviceID) {
		scopedInvalid(w)
		return
	}
	device, err := routes.config.Reads.Device(r.Context(), session, deviceID)
	if err != nil {
		routes.writeReadFailure(w, err)
		return
	}
	out := scopedDeviceDetail{scopedDeviceListItem: scopedDeviceItem(device)}
	if device.ScriptReadiness != nil && *device.ScriptReadiness != nil {
		readiness := *device.ScriptReadiness
		out.ScriptReadiness = &scopedScriptReadiness{State: readiness.State, ReportedAt: readiness.ReportedAt, SigningHold: readiness.SigningHold}
	}
	if device.LivenessEvaluation != nil {
		evaluation := scopedLivenessEvaluation(*device.LivenessEvaluation)
		out.LivenessEvaluation = &evaluation
	}
	if device.RuntimeSurfaceStatus != nil {
		status := scopedRuntimeSurface(*device.RuntimeSurfaceStatus)
		out.RuntimeSurfaceStatus = &status
	}
	if facts := device.Facts; facts != nil {
		out.Facts = &scopedDeviceFacts{
			CollectedAt: facts.CollectedAt, AcceptedAt: facts.AcceptedAt, Status: facts.Status, OSVersion: facts.OSVersion, OSBuild: facts.OSBuild,
			ModelIdentifier: facts.ModelIdentifier, MarketingName: facts.MarketingName, Architecture: facts.Architecture,
		}
	}
	writeScopedJSON(w, out, routes.config.ResponseBytes)
}

type scopedPackage struct {
	Kind             string                     `json:"kind"`
	Identity         string                     `json:"identity"`
	DevicesInstalled uint64                     `json:"devicesInstalled"`
	OutdatedDevices  uint64                     `json:"outdatedDevices"`
	Installation     packagerollup.Installation `json:"installation"`
	AsOf             time.Time                  `json:"asOf"`
	DependencyCount  uint64                     `json:"dependencyCount"`
	DependentCount   uint64                     `json:"dependentCount"`
}

type scopedPackagePage struct {
	Items     []scopedPackage `json:"items"`
	Truncated bool            `json:"truncated"`
}

func (routes packageRollupRoutes) listScoped(w http.ResponseWriter, r *http.Request, session auth.Session) {
	values, ok := scopedQuery(r, "kind", "search", "outdated", "hideDependencies")
	if !ok || !scopedFraming(r) || !validPackageKind(values["kind"]) {
		scopedInvalid(w)
		return
	}
	if search, present := values["search"]; present && !validRouteText(search, routes.config.QueryUTF8Bytes) {
		scopedInvalid(w)
		return
	}
	for _, key := range []string{"outdated", "hideDependencies"} {
		if value, present := values[key]; present && value != "true" {
			scopedInvalid(w)
			return
		}
	}
	if wantsMatchingCSV(r) {
		writeMatchingCSV(w, r, "packages", "", routes.config.ResponseBytes, packageCSVColumns, func(string) (matchingPage[scopedPackage], error) {
			page, err := routes.config.Reads.List(r.Context(), session, values["kind"], values["search"], "", false, values["outdated"] == "true", values["hideDependencies"] == "true")
			return matchingPage[scopedPackage]{items: scopedPackageItems(page), capped: page.Truncated}, err
		}, routes.failure)
		return
	}
	page, err := routes.config.Reads.List(r.Context(), session, values["kind"], values["search"], "", false, values["outdated"] == "true", values["hideDependencies"] == "true")
	if err != nil {
		routes.failure(w, err)
		return
	}
	routes.writeScoped(w, scopedPackagePage{Items: scopedPackageItems(page), Truncated: page.Truncated})
}

func scopedPackageItems(page packagerollup.Page) []scopedPackage {
	items := make([]scopedPackage, 0, len(page.Items))
	for _, item := range page.Items {
		items = append(items, scopedPackage{
			Kind: item.Kind, Identity: item.Identity, DevicesInstalled: item.DevicesInstalled, OutdatedDevices: item.OutdatedDevices,
			Installation: item.Installation, AsOf: item.AsOf, DependencyCount: item.DependencyCount, DependentCount: item.DependentCount,
		})
	}
	return items
}

func (routes packageRollupRoutes) writeScoped(w http.ResponseWriter, value any) {
	writeScopedJSON(w, value, routes.config.ResponseBytes)
}

type scopedFinding struct {
	Kind                   string                     `json:"kind"`
	Identity               string                     `json:"identity"`
	AdvisoryID             string                     `json:"advisoryId"`
	Severity               string                     `json:"severity"`
	SeverityVaries         bool                       `json:"severityVaries"`
	FixedVersion           *string                    `json:"fixedVersion"`
	Source                 string                     `json:"source"`
	AffectedDevices        uint64                     `json:"affectedDevices"`
	PackageAdvisories      uint64                     `json:"packageAdvisories"`
	PackageAffectedDevices uint64                     `json:"packageAffectedDevices"`
	AssessmentIncomplete   bool                       `json:"assessmentIncomplete"`
	MappingConfidence      advisory.MappingConfidence `json:"mappingConfidence"`
	EPSSScore              *float64                   `json:"epssScore"`
	EPSSPercentile         *float64                   `json:"epssPercentile"`
	KnownExploited         *bool                      `json:"knownExploited"`
	ExploitationAsOf       *time.Time                 `json:"exploitationAsOf"`
}

type scopedFindingPage struct {
	Items     []scopedFinding `json:"items"`
	Truncated bool            `json:"truncated"`
}

func (routes advisoryRoutes) packagesScoped(w http.ResponseWriter, r *http.Request, session auth.Session) {
	if r.URL.RawQuery != "" || r.URL.ForceQuery || !scopedFraming(r) {
		scopedInvalid(w)
		return
	}
	page, err := routes.config.Reads.PackageFindings(r.Context(), session)
	if err != nil {
		if errors.Is(err, advisory.ErrForbidden) {
			writeFailure(w, FailureSet{Authorization: err})
		} else {
			writeFailure(w, FailureSet{Dependency: err})
		}
		return
	}
	out := scopedFindingPage{Items: make([]scopedFinding, 0, len(page.Items)), Truncated: page.Truncated}
	for _, item := range page.Items {
		out.Items = append(out.Items, scopedFinding{
			Kind: item.Kind, Identity: item.Identity, AdvisoryID: item.AdvisoryID, Severity: item.Severity, SeverityVaries: item.SeverityVaries,
			FixedVersion: item.FixedVersion, Source: item.Source, AffectedDevices: item.AffectedDevices, PackageAdvisories: item.PackageAdvisories,
			PackageAffectedDevices: item.PackageAffectedDevices, AssessmentIncomplete: item.AssessmentIncomplete, MappingConfidence: item.MappingConfidence, EPSSScore: item.EPSSScore,
			EPSSPercentile: item.EPSSPercentile, KnownExploited: item.KnownExploited, ExploitationAsOf: item.ExploitationAsOf,
		})
	}
	writeScopedJSON(w, out, routes.config.ResponseBytes)
}

type scopedFindingTrendPoint struct {
	OccurredAt   time.Time `json:"occurredAt"`
	OpenFindings uint64    `json:"openFindings"`
	Completeness string    `json:"completeness"`
}

type scopedFindingTrend struct {
	Items []scopedFindingTrendPoint `json:"items"`
}

func (routes advisoryRoutes) trendScoped(w http.ResponseWriter, r *http.Request, session auth.Session) {
	if r.URL.RawQuery != "" || r.URL.ForceQuery || !scopedFraming(r) {
		scopedInvalid(w)
		return
	}
	trend, err := routes.config.Reads.OpenFindingTrend(r.Context(), session)
	if err != nil {
		if errors.Is(err, advisory.ErrForbidden) {
			writeFailure(w, FailureSet{Authorization: err})
		} else {
			writeFailure(w, FailureSet{Dependency: err})
		}
		return
	}
	out := scopedFindingTrend{Items: make([]scopedFindingTrendPoint, 0, len(trend.Items))}
	for _, point := range trend.Items {
		out.Items = append(out.Items, scopedFindingTrendPoint{OccurredAt: point.OccurredAt, OpenFindings: point.OpenFindings, Completeness: point.Completeness})
	}
	writeScopedJSON(w, out, routes.config.ResponseBytes)
}

type scopedPolicySource struct {
	PolicyRevision uint64 `json:"policyRevision"`
	Selector       string `json:"selector"`
}

type scopedPolicyEntry struct {
	Path   string             `json:"path"`
	Value  json.RawMessage    `json:"value"`
	Source scopedPolicySource `json:"source"`
}

type scopedPolicyExplanation struct {
	DeviceID           string              `json:"deviceId"`
	BaselineRevision   uint64              `json:"baselineRevision"`
	EffectiveRevision  *uint64             `json:"effectiveRevision"`
	LastAcknowledgedAt *time.Time          `json:"lastAcknowledgedAt"`
	Source             scopedPolicySource  `json:"source"`
	Entries            []scopedPolicyEntry `json:"entries"`
}

// scopedPolicyLeaf selects, by path key, the typed admission leaves and the
// indexed package identities of the formulae and casks sections.
var scopedPolicyLeaf = regexp.MustCompile(`^(formulae|casks)\.(admission|allowed\[[0-9]+\]|required\[[0-9]+\]|prohibited\[[0-9]+\])$`)

func (routes effectivePolicyExplainerRoutes) explainScoped(w http.ResponseWriter, r *http.Request, session auth.Session) {
	deviceID := chi.URLParam(r, "deviceId")
	if r.URL.RawQuery != "" || r.URL.ForceQuery || !scopedFraming(r) || !canonicalUUID(deviceID) {
		scopedInvalid(w)
		return
	}
	result, err := routes.config.Explainer.ExplainForOwner(r.Context(), session, deviceID)
	if err != nil {
		writePolicyExplainFailure(w, err)
		return
	}
	out := scopedPolicyExplanation{
		DeviceID: result.DeviceID, BaselineRevision: result.BaselineRevision, EffectiveRevision: result.EffectiveRevision,
		LastAcknowledgedAt: result.LastAcknowledgedAt, Source: scopedPolicySource{PolicyRevision: result.Source.PolicyRevision, Selector: result.Source.Selector},
		Entries: []scopedPolicyEntry{},
	}
	for _, entry := range result.Entries {
		if scopedPolicyLeaf.MatchString(entry.Path) {
			out.Entries = append(out.Entries, scopedPolicyEntry{Path: entry.Path, Value: entry.Value, Source: scopedPolicySource{PolicyRevision: entry.Source.PolicyRevision, Selector: entry.Source.Selector}})
		}
	}
	writeScopedJSON(w, out, routes.config.ResponseBytes)
}
