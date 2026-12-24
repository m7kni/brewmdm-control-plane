package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher"
)

// ThirdPartyPatcherService reads, previews, saves and publishes the
// Third-Party-Patcher profile (internal/mdm/thirdpartypatcher.Service).
type ThirdPartyPatcherService interface {
	Assignments(context.Context, auth.Session) (thirdpartypatcher.AssignmentSnapshot, error)
	DeviceStatus(ctx context.Context, session auth.Session, enrolment string) (thirdpartypatcher.DeviceStatus, error)
	ChangeAssignment(context.Context, auth.Session, thirdpartypatcher.AssignmentChange) (string, error)
	View(context.Context, auth.Session) (thirdpartypatcher.View, error)
	Revision(ctx context.Context, session auth.Session, revision int64) (thirdpartypatcher.Revision, error)
	Preview(ctx context.Context, session auth.Session, release string, settings thirdpartypatcher.Settings) (thirdpartypatcher.Preview, error)
	PreviewAppAutoPatch(context.Context, auth.Session, thirdpartypatcher.AppAutoPatchPreviewInput) (thirdpartypatcher.AppAutoPatchPreview, error)
	Save(ctx context.Context, session auth.Session, release string, settings thirdpartypatcher.Settings, expectedRevision int64) (thirdpartypatcher.Revision, error)
	Publish(ctx context.Context, session auth.Session, revision, expectedPublication int64, previewed thirdpartypatcher.ProfileDigests) (thirdpartypatcher.Publication, error)
}

// ThirdPartyPatcherRoutesConfig mounts Settings > Third-Party-Patcher.
type ThirdPartyPatcherRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        ThirdPartyPatcherService
	Limits         thirdpartypatcher.Limits
	ExpectedOrigin string
}

// MountThirdPartyPatcherRoutes mounts one Mac's App Auto-Patch status
// (fleet.read), the other reads and the preview (operations.read), the save (operations.create) and the publication
// (governance.mutate). Each writer records either its browser session or the
// issuing Owner's exact agent credential use.
func MountThirdPartyPatcherRoutes(router chi.Router, config ThirdPartyPatcherRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || config.Limits.SettingsBytes <= 0 || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("third-party patcher route dependencies are invalid")
	}
	routes := thirdPartyPatcherRoutes{config: config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodGet, "/api/v1/settings/third-party-patcher", agentOperation{authz.OperationsRead, routes.view})
	router.Method(http.MethodGet, "/api/v1/settings/third-party-patcher/app-auto-patch/assignments", agentOperation{authz.OperationsRead, routes.assignments})
	router.Method(http.MethodPost, "/api/v1/settings/third-party-patcher/app-auto-patch/assignments", agentOperation{thirdpartypatcher.PublishCapability, routes.changeAssignment})
	router.Method(http.MethodGet, "/api/v1/mdm/enrolments/{enrolmentId}/app-auto-patch", agentOperation{authz.FleetRead, routes.deviceStatus})
	router.Method(http.MethodGet, "/api/v1/settings/third-party-patcher/revisions/{revision}", agentOperation{authz.OperationsRead, routes.revision})
	router.Method(http.MethodPost, "/api/v1/settings/third-party-patcher/preview", agentOperation{authz.OperationsRead, routes.preview})
	router.Method(http.MethodPost, "/api/v1/settings/third-party-patcher/app-auto-patch/preview", agentOperation{authz.OperationsRead, routes.previewAppAutoPatch})
	router.Method(http.MethodPost, "/api/v1/settings/third-party-patcher/revisions", agentOperation{authz.OperationsCreate, routes.save})
	router.Method(http.MethodPost, "/api/v1/settings/third-party-patcher/publications", agentOperation{thirdpartypatcher.PublishCapability, routes.publish})
	return nil
}

type thirdPartyPatcherRoutes struct {
	config  ThirdPartyPatcherRoutesConfig
	browser ownerEnrollmentRoutes
}

func (routes thirdPartyPatcherRoutes) validRead(request *http.Request) bool {
	return len(request.URL.Query()) == 0 && emptyBody(request) && !headerPresent(request, "Content-Type") && !headerPresent(request, "Content-Encoding") && !headerPresent(request, "Idempotency-Key") &&
		ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") && ownerTransportHeader(request, "Sec-Fetch-Mode", "cors")
}

// admit refuses a malformed request before the session is read.
func (routes thirdPartyPatcherRoutes) admit(writer http.ResponseWriter, request *http.Request, read bool) (auth.Session, bool) {
	var valid bool
	if read {
		valid = routes.validRead(request)
	} else {
		valid = routes.browser.validSchemaRequest(request) && len(request.URL.Query()) == 0 && !headerPresent(request, "Content-Encoding") && !headerPresent(request, "Idempotency-Key")
	}
	if !valid {
		thirdPartyPatcherError(writer, http.StatusBadRequest, "invalid-request", nil)
		return auth.Session{}, false
	}
	return routes.browser.authorizeRequest(writer, request)
}

func (routes thirdPartyPatcherRoutes) view(writer http.ResponseWriter, request *http.Request) {
	session, ok := routes.admit(writer, request, true)
	if !ok {
		return
	}
	view, err := routes.config.Service.View(request.Context(), session)
	if err != nil {
		thirdPartyPatcherServiceError(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, view)
}

func (routes thirdPartyPatcherRoutes) revision(writer http.ResponseWriter, request *http.Request) {
	session, ok := routes.admit(writer, request, true)
	if !ok {
		return
	}
	text := chi.URLParam(request, "revision")
	number, err := strconv.ParseInt(text, 10, 64)
	if err != nil || number < 1 || strconv.FormatInt(number, 10) != text {
		thirdPartyPatcherError(writer, http.StatusNotFound, "not-found", nil)
		return
	}
	revision, err := routes.config.Service.Revision(request.Context(), session, number)
	if err != nil {
		thirdPartyPatcherServiceError(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, revision)
}

// decode reads one strict JSON object into target, bounded by the settings
// document limit and its envelope.
func (routes thirdPartyPatcherRoutes) decode(writer http.ResponseWriter, request *http.Request, target any) bool {
	raw, err := io.ReadAll(http.MaxBytesReader(writer, request.Body, int64(routes.config.Limits.SettingsBytes)+1024))
	if err == nil {
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if decoder.Decode(target) == nil && decoder.Decode(&struct{}{}) == io.EOF {
			return true
		}
	}
	thirdPartyPatcherError(writer, http.StatusBadRequest, "invalid-request", nil)
	return false
}

func (routes thirdPartyPatcherRoutes) settings(writer http.ResponseWriter, raw json.RawMessage) (thirdpartypatcher.Settings, bool) {
	settings, err := thirdpartypatcher.DecodeSettings(raw, routes.config.Limits)
	if err != nil {
		thirdPartyPatcherError(writer, http.StatusBadRequest, "invalid-request", nil)
		return thirdpartypatcher.Settings{}, false
	}
	return settings, true
}

func (routes thirdPartyPatcherRoutes) preview(writer http.ResponseWriter, request *http.Request) {
	session, ok := routes.admit(writer, request, false)
	if !ok {
		return
	}
	var body struct {
		Release  string          `json:"release"`
		Settings json.RawMessage `json:"settings"`
	}
	if !routes.decode(writer, request, &body) {
		return
	}
	settings, ok := routes.settings(writer, body.Settings)
	if !ok {
		return
	}
	preview, err := routes.config.Service.Preview(request.Context(), session, body.Release, settings)
	if err != nil {
		thirdPartyPatcherServiceError(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, preview)
}

func (routes thirdPartyPatcherRoutes) previewAppAutoPatch(writer http.ResponseWriter, request *http.Request) {
	session, ok := routes.admit(writer, request, false)
	if !ok {
		return
	}
	var input thirdpartypatcher.AppAutoPatchPreviewInput
	if !routes.decode(writer, request, &input) {
		return
	}
	preview, err := routes.config.Service.PreviewAppAutoPatch(request.Context(), session, input)
	if err != nil {
		thirdPartyPatcherServiceError(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, preview)
}

func (routes thirdPartyPatcherRoutes) assignments(writer http.ResponseWriter, request *http.Request) {
	session, ok := routes.admit(writer, request, true)
	if !ok {
		return
	}
	snapshot, err := routes.config.Service.Assignments(request.Context(), session)
	if err != nil {
		thirdPartyPatcherServiceError(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, snapshot)
}

func (routes thirdPartyPatcherRoutes) deviceStatus(writer http.ResponseWriter, request *http.Request) {
	session, ok := routes.admit(writer, request, true)
	if !ok {
		return
	}
	status, err := routes.config.Service.DeviceStatus(request.Context(), session, chi.URLParam(request, "enrolmentId"))
	if err != nil {
		thirdPartyPatcherServiceError(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, status)
}

func (routes thirdPartyPatcherRoutes) changeAssignment(writer http.ResponseWriter, request *http.Request) {
	session, ok := routes.admit(writer, request, false)
	var change thirdpartypatcher.AssignmentChange
	if !ok || !routes.decode(writer, request, &change) {
		return
	}
	id, err := routes.config.Service.ChangeAssignment(request.Context(), session, change)
	if err != nil {
		thirdPartyPatcherServiceError(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, map[string]string{"id": id})
}

func (routes thirdPartyPatcherRoutes) save(writer http.ResponseWriter, request *http.Request) {
	session, ok := routes.admit(writer, request, false)
	if !ok {
		return
	}
	var body struct {
		Release          string          `json:"release"`
		Settings         json.RawMessage `json:"settings"`
		ExpectedRevision *int64          `json:"expectedRevision"`
	}
	if !routes.decode(writer, request, &body) {
		return
	}
	if body.ExpectedRevision == nil || *body.ExpectedRevision < 0 {
		thirdPartyPatcherError(writer, http.StatusBadRequest, "invalid-request", nil)
		return
	}
	settings, ok := routes.settings(writer, body.Settings)
	if !ok {
		return
	}
	revision, err := routes.config.Service.Save(request.Context(), session, body.Release, settings, *body.ExpectedRevision)
	if err != nil {
		thirdPartyPatcherServiceError(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusCreated, revision)
}

var thirdPartyPatcherDigest = regexp.MustCompile("^([0-9a-f]{64})?$")

// previewedDigest requires a digest of the preview the caller read; empty means
// that payload was not included.
func previewedDigest(value *string) bool {
	return value != nil && thirdPartyPatcherDigest.MatchString(*value)
}

func (routes thirdPartyPatcherRoutes) publish(writer http.ResponseWriter, request *http.Request) {
	session, ok := routes.admit(writer, request, false)
	if !ok {
		return
	}
	var body struct {
		Revision            int64   `json:"revision"`
		ExpectedPublication *int64  `json:"expectedPublication"`
		PreferencesSHA256   *string `json:"preferencesSha256"`
		NotificationsSHA256 *string `json:"notificationsSha256"`
		AccessSHA256        *string `json:"accessSha256"`
	}
	if !routes.decode(writer, request, &body) {
		return
	}
	if body.Revision < 1 || body.ExpectedPublication == nil || *body.ExpectedPublication < 0 ||
		!previewedDigest(body.PreferencesSHA256) || !previewedDigest(body.NotificationsSHA256) || !previewedDigest(body.AccessSHA256) {
		thirdPartyPatcherError(writer, http.StatusBadRequest, "invalid-request", nil)
		return
	}
	publication, err := routes.config.Service.Publish(request.Context(), session, body.Revision, *body.ExpectedPublication, thirdpartypatcher.ProfileDigests{
		Preferences: *body.PreferencesSHA256, Notifications: *body.NotificationsSHA256, Access: *body.AccessSHA256,
	})
	if err != nil {
		thirdPartyPatcherServiceError(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusCreated, publication)
}

func thirdPartyPatcherServiceError(writer http.ResponseWriter, err error) {
	var refused *thirdpartypatcher.IssuesError
	switch {
	case errors.As(err, &refused):
		thirdPartyPatcherError(writer, http.StatusUnprocessableEntity, "invalid-settings", refused.Issues)
	case errors.Is(err, thirdpartypatcher.ErrForbidden):
		thirdPartyPatcherError(writer, http.StatusForbidden, "forbidden", nil)
	case errors.Is(err, thirdpartypatcher.ErrNotFound):
		thirdPartyPatcherError(writer, http.StatusNotFound, "not-found", nil)
	case errors.Is(err, thirdpartypatcher.ErrPreviewChanged):
		thirdPartyPatcherError(writer, http.StatusConflict, "preview-changed", nil)
	case errors.Is(err, thirdpartypatcher.ErrConflict):
		thirdPartyPatcherError(writer, http.StatusConflict, "invalid-state", nil)
	case errors.Is(err, thirdpartypatcher.ErrInvalid):
		thirdPartyPatcherError(writer, http.StatusBadRequest, "invalid-request", nil)
	default:
		thirdPartyPatcherError(writer, http.StatusServiceUnavailable, "unavailable", nil)
	}
}

func thirdPartyPatcherError(writer http.ResponseWriter, status int, code string, issues []thirdpartypatcher.Issue) {
	body := map[string]any{"error": code}
	if issues != nil {
		body["issues"] = issues
	}
	writeNoStoreJSON(writer, status, body)
}
