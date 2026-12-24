package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strconv"

	"github.com/go-chi/chi/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/baseline"
)

// OwnerBaselineService is the owner-facing surface of the portable macOS
// baseline: deterministic export and diff of immutable published revisions,
// the revision list, value-free tenant binding revision summaries, and the
// write-only save of a new binding revision. No method returns a bound tenant
// value.
type OwnerBaselineService interface {
	Export(context.Context, auth.Session, string, baseline.Template) (baseline.File, error)
	Diff(context.Context, auth.Session, string, string) (baseline.File, error)
	Revisions(context.Context, auth.Session) ([]byte, error)
	ListBindings(context.Context, auth.Session, int64, int) (baseline.BindingPage, error)
	SaveBinding(context.Context, auth.Session, baseline.Binding) (baseline.BindingSummary, error)
}

// OwnerBaselineRoutesConfig is the seam production router composition fills.
type OwnerBaselineRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        OwnerBaselineService
	ExpectedOrigin string
	// Limits is the Owner API limits source (api/admin-api-limits.v1.json); the
	// binding page size comes from its pageItems, as for every other owner read,
	// and the binding save body cap from its mdmBaselineBindingRequestBytes.
	Limits adminapi.Limits
}

type ownerBaselineRoutes struct {
	browser      ownerEnrollmentRoutes
	service      OwnerBaselineService
	pageItems    int
	requestBytes int64
}

// MountOwnerBaselineRoutes mounts the baseline routes. Every GET is an owner
// read: it needs the session cookie, the paired CSRF cookie and header, a
// same-origin fetch, no body and no unlisted query. The one PUT is the
// write-only binding save, under the owner update header contract.
func MountOwnerBaselineRoutes(router chi.Router, config OwnerBaselineRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) || config.Limits.PageItems == 0 || config.Limits.PageItems >= math.MaxInt32 ||
		config.Limits.MDMBaselineBindingRequestBytes == 0 || config.Limits.MDMBaselineBindingRequestBytes >= math.MaxInt32 {
		return errors.New("owner baseline route dependencies are required")
	}
	routes := ownerBaselineRoutes{
		browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}, service: config.Service,
		pageItems: int(config.Limits.PageItems), requestBytes: int64(config.Limits.MDMBaselineBindingRequestBytes), // #nosec G115 -- both checked below MaxInt32 above.
	}
	router.Method(http.MethodGet, "/api/v1/mdm/baseline/revisions", agentOperation{authz.FleetConfigExport, routes.revisions})
	router.Method(http.MethodGet, "/api/v1/mdm/baseline/revisions/{revision}/templates/{template}/export", agentOperation{authz.FleetConfigExport, routes.export})
	router.Method(http.MethodGet, "/api/v1/mdm/baseline/revisions/{from}/diff/{to}", agentOperation{authz.FleetConfigExport, routes.diff})
	router.Method(http.MethodGet, "/api/v1/mdm/baseline/bindings", agentOperation{authz.EndpointSecretsManage, routes.bindings})
	router.Method(http.MethodPut, "/api/v1/mdm/baseline/bindings", agentOperation{authz.EndpointSecretsManage, routes.saveBinding})
	return nil
}

var (
	baselineRevisionPattern = regexp.MustCompile(`^[0-9]{4}\.[0-9]{2}\.[0-9]{1,4}$`)
	// baselineFilenamePattern is every download name the service can issue. The
	// route re-checks it so a header can never carry anything else.
	baselineFilenamePattern = regexp.MustCompile(`^brewmdm-macos-baseline-(?:diff-[0-9]{4}\.[0-9]{2}\.[0-9]{1,4}-to-[0-9]{4}\.[0-9]{2}\.[0-9]{1,4}|[0-9]{4}\.[0-9]{2}\.[0-9]{1,4}-(?:laptop|server))\.json$`)
)

// readRequest enforces the shared owner GET shape. allowed names the query
// keys the route accepts, each at most once.
func (x ownerBaselineRoutes) readRequest(request *http.Request, allowed ...string) bool {
	query, err := url.ParseQuery(request.URL.RawQuery)
	if err != nil || request.URL.ForceQuery {
		return false
	}
	for key, values := range query {
		if len(values) != 1 || !baselineQueryKeyAllowed(allowed, key) {
			return false
		}
	}
	stripped := request.Clone(request.Context())
	stripped.URL = new(url.URL)
	*stripped.URL = *request.URL
	stripped.URL.RawQuery = ""
	return (mdmLayerRoutes{}).readRequest(stripped)
}

func baselineQueryKeyAllowed(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func (x ownerBaselineRoutes) revisions(w http.ResponseWriter, r *http.Request) {
	if !x.readRequest(r) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := x.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	body, err := x.service.Revisions(r.Context(), session)
	if err != nil {
		x.failure(w, err)
		return
	}
	writeBaselineDocument(w, "", body)
}

func (x ownerBaselineRoutes) export(w http.ResponseWriter, r *http.Request) {
	revision, template := chi.URLParam(r, "revision"), baseline.Template(chi.URLParam(r, "template"))
	if !x.readRequest(r) || !baselineRevisionPattern.MatchString(revision) || (template != baseline.TemplateLaptop && template != baseline.TemplateServer) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := x.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	file, err := x.service.Export(r.Context(), session, revision, template)
	if err != nil {
		x.failure(w, err)
		return
	}
	x.writeFile(w, file)
}

func (x ownerBaselineRoutes) diff(w http.ResponseWriter, r *http.Request) {
	from, to := chi.URLParam(r, "from"), chi.URLParam(r, "to")
	if !x.readRequest(r) || !baselineRevisionPattern.MatchString(from) || !baselineRevisionPattern.MatchString(to) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := x.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	file, err := x.service.Diff(r.Context(), session, from, to)
	if err != nil {
		x.failure(w, err)
		return
	}
	x.writeFile(w, file)
}

func (x ownerBaselineRoutes) bindings(w http.ResponseWriter, r *http.Request) {
	if !x.readRequest(r, "cursor", "limit") {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	query := r.URL.Query()
	cursor, limit := int64(0), x.pageItems
	if raw := query.Get("cursor"); query.Has("cursor") {
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || parsed < 1 || strconv.FormatInt(parsed, 10) != raw {
			writeFailure(w, FailureSet{Schema: errInvalidRequest, Parameter: "cursor"})
			return
		}
		cursor = parsed
	}
	if raw := query.Get("limit"); query.Has("limit") {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > x.pageItems || strconv.Itoa(parsed) != raw {
			writeFailure(w, FailureSet{Schema: errInvalidRequest, Parameter: "limit"})
			return
		}
		limit = parsed
	}
	session, ok := x.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	page, err := x.service.ListBindings(r.Context(), session, cursor, limit)
	if err != nil {
		x.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, page)
}

// validMutation is the owner update header contract: a JSON body from the
// expected origin through a same-origin CORS fetch, no query, no content
// encoding, no Authorization header and no Idempotency-Key (each save is a new
// immutable revision; a retried save is a second revision, never a replay).
// The CSRF header and cookie are checked by authorizeRequest.
func (x ownerBaselineRoutes) validMutation(request *http.Request) bool {
	return request != nil && request.URL.RawQuery == "" && !request.URL.ForceQuery && x.browser.validSchemaRequest(request) &&
		!headerPresent(request, "Content-Encoding") && !headerPresent(request, "Authorization") && !headerPresent(request, "Idempotency-Key")
}

// saveBinding is the write-only tenant binding save. The body is read under
// the limits-file cap, decoded with exact keys at every level, and handed to
// the service, which validates, seals and stores it as the next immutable
// revision under fresh native Owner authority. The response is the value-free
// revision summary; no response, error or log line carries a bound value.
func (x ownerBaselineRoutes) saveBinding(w http.ResponseWriter, r *http.Request) {
	if !x.validMutation(r) || r.Body == nil {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, x.requestBytes))
	defer clear(raw)
	if err != nil {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	binding, ok := decodeBaselineBinding(raw)
	if !ok {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := x.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	summary, err := x.service.SaveBinding(r.Context(), session, binding)
	if err != nil {
		x.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, summary)
}

var (
	baselineBindingKeys  = []string{"values", "pppc"}
	baselineValueKeys    = []string{"row", "placeholder", "value"}
	baselineGrantKeys    = []string{"row", "service", "authorization", "identity"}
	baselineIdentityKeys = []string{"identifier", "identifierType", "codeRequirement"}
)

// decodeBaselineBinding reads one binding body. Every object must carry
// exactly its listed keys, spelled exactly (the standard decoder alone would
// match keys case-insensitively and default missing ones); a grant may also
// carry a receiver identity. Both collections must be arrays.
func decodeBaselineBinding(raw []byte) (baseline.Binding, bool) {
	var body struct {
		Values []json.RawMessage `json:"values"`
		PPPC   []json.RawMessage `json:"pppc"`
	}
	if !baselineJSONHasNoNull(raw) || !strictBaselineObject(raw, baselineBindingKeys, nil) || !baselineJSONArray(raw, "values") || !baselineJSONArray(raw, "pppc") || json.Unmarshal(raw, &body) != nil {
		return baseline.Binding{}, false
	}
	binding := baseline.Binding{Values: make([]baseline.BoundValue, 0, len(body.Values)), PPPC: make([]baseline.PPPCGrant, 0, len(body.PPPC))}
	for _, item := range body.Values {
		var value baseline.BoundValue
		if !strictBaselineObject(item, baselineValueKeys, nil) || !decodeBaselineStrings(item, &value) {
			return baseline.Binding{}, false
		}
		binding.Values = append(binding.Values, value)
	}
	for _, item := range body.PPPC {
		var grant baseline.PPPCGrant
		var nested map[string]json.RawMessage
		if !strictBaselineObject(item, baselineGrantKeys, []string{"receiver"}) || json.Unmarshal(item, &nested) != nil ||
			!strictBaselineObject(nested["identity"], baselineIdentityKeys, nil) {
			return baseline.Binding{}, false
		}
		if receiver, present := nested["receiver"]; present && !strictBaselineObject(receiver, baselineIdentityKeys, nil) {
			return baseline.Binding{}, false
		}
		if !decodeBaselineStrings(item, &grant) {
			return baseline.Binding{}, false
		}
		binding.PPPC = append(binding.PPPC, grant)
	}
	return binding, true
}

// strictBaselineObject requires a JSON object holding every required key and
// otherwise only optional keys, each exactly once and exactly spelled.
func strictBaselineObject(raw []byte, required, optional []string) bool {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return false
	}
	seen := map[string]bool{}
	for decoder.More() {
		token, err := decoder.Token()
		key, isKey := token.(string)
		if err != nil || !isKey || seen[key] || (!baselineQueryKeyAllowed(required, key) && !baselineQueryKeyAllowed(optional, key)) {
			return false
		}
		seen[key] = true
		var skip json.RawMessage
		if decoder.Decode(&skip) != nil {
			return false
		}
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return false
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return false
	}
	for _, key := range required {
		if !seen[key] {
			return false
		}
	}
	return true
}

func baselineJSONArray(raw []byte, field string) bool {
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil {
		return false
	}
	value := bytes.TrimSpace(object[field])
	return len(value) > 0 && value[0] == '['
}

// baselineJSONHasNoNull refuses a body with null anywhere in its value tree:
// the standard decoder would silently turn a null string leaf into "".
func baselineJSONHasNoNull(raw []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			return true
		}
		if err != nil || token == nil {
			return false
		}
	}
}

// decodeBaselineStrings decodes a key-checked object; a non-string leaf is a
// type error and so a refusal.
func decodeBaselineStrings(raw []byte, destination any) bool {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	return decoder.Decode(destination) == nil
}

// writeFile releases a deterministic download. The body is the service's bytes
// untouched; the name is re-checked against the closed filename grammar.
func (x ownerBaselineRoutes) writeFile(w http.ResponseWriter, file baseline.File) {
	if !baselineFilenamePattern.MatchString(file.Name) || len(file.Body) == 0 {
		x.failure(w, baseline.ErrUnavailable)
		return
	}
	writeBaselineDocument(w, file.Name, file.Body)
}

func writeBaselineDocument(w http.ResponseWriter, filename string, body []byte) {
	header := w.Header()
	header.Set("Cache-Control", "no-store")
	header.Set("Content-Type", "application/json; charset=utf-8")
	header.Set("X-Content-Type-Options", "nosniff")
	if filename != "" {
		header.Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	}
	header.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	// #nosec G705 -- body is the server-built JSON document, served as application/json with nosniff and an attachment disposition.
	_, _ = w.Write(body)
}

// failure maps a service error to the public failure vocabulary. Nothing of
// the error text, the request path or any revision label is echoed. A
// document over the response cap is a server fault (503), not a client error.
func (x ownerBaselineRoutes) failure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, baseline.ErrForbidden):
		writeFailure(w, FailureSet{Authorization: err})
	case errors.Is(err, baseline.ErrRevisionNotFound), errors.Is(err, baseline.ErrBindingNotFound):
		writeFailure(w, FailureSet{Resource: err})
	case errors.Is(err, baseline.ErrInvalidRequest), errors.Is(err, baseline.ErrBindingInvalid):
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
	default:
		writeFailure(w, FailureSet{Dependency: baseline.ErrUnavailable})
	}
}
