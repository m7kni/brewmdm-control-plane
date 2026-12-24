package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

// RuntimeSettingsService is the Owner read and update of persisted runtime
// settings (internal/runtimesettings.Store).
type RuntimeSettingsService interface {
	OwnerView(context.Context, auth.Session) (runtimesettings.OwnerView, error)
	Update(ctx context.Context, session auth.Session, key string, value json.RawMessage, expectedRevision int64) (runtimesettings.SettingView, error)
	Reset(ctx context.Context, session auth.Session, key string, expectedRevision int64) (runtimesettings.SettingView, error)
	History(ctx context.Context, session auth.Session, key string) (runtimesettings.SettingHistory, error)
}

// RuntimeSettingsRoutesConfig mounts Settings > Features. Features reports the
// capabilities the process composed; it runs after the read is authorised.
type RuntimeSettingsRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        RuntimeSettingsService
	Features       func(context.Context) []runtimesettings.FeatureStatus
	OutboundMail   *runtimesettings.OutboundMail
	PackageStorage *runtimesettings.PackageStorage
	GitCredential  *runtimesettings.GitCredential
	ExpectedOrigin string
	Intune         IntuneSettingsService
}

const runtimeSettingsBodyBytes = 32 << 10

// MountRuntimeSettingsRoutes mounts the read (governance.read, delegable to an
// agent credential) and the revision-checked update (governance.mutate).
func MountRuntimeSettingsRoutes(router chi.Router, config RuntimeSettingsRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || config.Features == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("runtime settings route dependencies are invalid")
	}
	routes := runtimeSettingsRoutes{config: config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodGet, "/api/v1/settings/runtime", agentOperation{authz.GovernanceRead, routes.read})
	router.Method(http.MethodPut, "/api/v1/settings/runtime/{key}", agentOperation{authz.GovernanceMutate, routes.update})
	router.Method(http.MethodGet, "/api/v1/settings/runtime/{key}/history", agentOperation{authz.AuditRead, routes.history})
	if preferences, ok := config.Service.(deviceViewPreferencesService); ok {
		router.Method(http.MethodGet, deviceViewPreferencesPath, agentOperation{authz.FleetRead, func(w http.ResponseWriter, r *http.Request) {
			routes.readDeviceViewPreferences(preferences, w, r)
		}})
		router.Method(http.MethodPut, deviceViewPreferencesPath, agentOperation{authz.FleetRead, func(w http.ResponseWriter, r *http.Request) {
			routes.saveDeviceViewPreferences(preferences, w, r)
		}})
	}
	if config.OutboundMail != nil {
		router.Get(outboundMailPath, routes.readOutboundMail)
		router.Method(http.MethodPut, outboundMailPath, agentOperation{authz.GovernanceMutate, routes.saveOutboundMail})
		router.Method(http.MethodPost, outboundMailPath+"/test", agentOperation{authz.GovernanceMutate, routes.testOutboundMail})
	}
	if config.PackageStorage != nil {
		router.Method(http.MethodGet, packageStoragePath, agentOperation{authz.GovernanceRead, routes.readPackageStorage})
		router.Method(http.MethodPut, packageStoragePath, agentOperation{authz.GovernanceMutate, routes.savePackageStorage})
	}
	if config.GitCredential != nil {
		router.Method(http.MethodGet, gitCredentialPath, agentOperation{authz.GovernanceRead, routes.readGitCredential})
		router.Method(http.MethodGet, gitProposalTokenPath, agentOperation{authz.GovernanceRead, routes.readGitCredential})
		router.Method(http.MethodPut, gitCredentialPath, agentOperation{authz.GovernanceMutate, routes.saveGitCredential})
		router.Method(http.MethodPut, gitProposalTokenPath, agentOperation{authz.GovernanceMutate, routes.saveGitCredential})
		router.Method(http.MethodGet, gitWebhookPath, agentOperation{authz.GovernanceRead, routes.readGitWebhook})
		router.Method(http.MethodPut, gitWebhookPath, agentOperation{authz.GovernanceMutate, routes.saveGitWebhook})
	}
	if config.Intune != nil {
		router.Method(http.MethodGet, "/api/v1/settings/intune", agentOperation{authz.GovernanceRead, routes.readIntune})
		router.Put("/api/v1/settings/intune", routes.updateIntune)
	}
	return nil
}

type runtimeSettingsRoutes struct {
	config  RuntimeSettingsRoutesConfig
	browser ownerEnrollmentRoutes
}

type runtimeSettingsReadResponse struct {
	Settings       []runtimesettings.SettingView   `json:"settings"`
	Features       []runtimesettings.FeatureStatus `json:"features"`
	Notices        map[string]string               `json:"notices"`
	WriteAvailable bool                            `json:"writeAvailable"`
}

// validRead reports whether request is a well-formed bodiless owner read.
func (routes runtimeSettingsRoutes) validRead(request *http.Request) bool {
	if request.ContentLength > 0 || len(request.URL.Query()) != 0 || !ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") || headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
		return false
	}
	origins := request.Header.Values("Origin")
	return len(origins) <= 1 && (len(origins) == 0 || origins[0] == routes.config.ExpectedOrigin)
}

type runtimeSettingsHistoryResponse struct {
	Key     string                         `json:"key"`
	Entries []runtimesettings.HistoryEntry `json:"entries"`
	// Truncated says older changes exist that are not listed.
	Truncated bool `json:"truncated"`
}

// history reads one setting's audited changes under audit.read.
func (routes runtimeSettingsRoutes) history(writer http.ResponseWriter, request *http.Request) {
	if !routes.validRead(request) {
		runtimeSettingsError(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	key := chi.URLParam(request, "key")
	history, err := routes.config.Service.History(request.Context(), session, key)
	if err != nil {
		runtimeSettingsServiceError(writer, err)
		return
	}
	if history.Entries == nil {
		history.Entries = []runtimesettings.HistoryEntry{}
	}
	runtimeSettingsJSON(writer, http.StatusOK, runtimeSettingsHistoryResponse{Key: key, Entries: history.Entries, Truncated: history.Truncated})
}

func (routes runtimeSettingsRoutes) read(writer http.ResponseWriter, request *http.Request) {
	if !routes.validRead(request) {
		runtimeSettingsError(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	view, err := routes.config.Service.OwnerView(request.Context(), session)
	if err != nil {
		runtimeSettingsServiceError(writer, err)
		return
	}
	features := routes.config.Features(request.Context())
	if features == nil {
		features = []runtimesettings.FeatureStatus{}
	}
	notices := view.Notices
	if notices == nil {
		notices = map[string]string{}
	}
	runtimeSettingsJSON(writer, http.StatusOK, runtimeSettingsReadResponse{Settings: view.Settings, Features: features, Notices: notices, WriteAvailable: view.WriteAvailable})
}

type runtimeSettingsMutation struct {
	Value            json.RawMessage `json:"value"`
	ExpectedRevision *int64          `json:"expectedRevision"`
	// Reset returns the setting to following the shipped default; it takes
	// the place of Value.
	Reset bool `json:"reset"`
}

func (routes runtimeSettingsRoutes) update(writer http.ResponseWriter, request *http.Request) {
	if !routes.browser.validSchemaRequest(request) || len(request.URL.Query()) != 0 || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
		runtimeSettingsError(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	decoder := json.NewDecoder(io.LimitReader(request.Body, runtimeSettingsBodyBytes))
	decoder.DisallowUnknownFields()
	var mutation runtimeSettingsMutation
	if decoder.Decode(&mutation) != nil || decoder.Decode(&struct{}{}) != io.EOF || mutation.ExpectedRevision == nil || *mutation.ExpectedRevision < 0 {
		runtimeSettingsError(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	hasValue := len(mutation.Value) != 0 && !bytes.Equal(bytes.TrimSpace(mutation.Value), []byte("null"))
	if mutation.Reset == hasValue {
		// Exactly one of a value or a reset.
		runtimeSettingsError(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	var setting runtimesettings.SettingView
	var err error
	if mutation.Reset {
		setting, err = routes.config.Service.Reset(request.Context(), session, chi.URLParam(request, "key"), *mutation.ExpectedRevision)
	} else {
		setting, err = routes.config.Service.Update(request.Context(), session, chi.URLParam(request, "key"), mutation.Value, *mutation.ExpectedRevision)
	}
	if err != nil {
		runtimeSettingsServiceError(writer, err)
		return
	}
	runtimeSettingsJSON(writer, http.StatusOK, map[string]any{"setting": setting})
}

func runtimeSettingsServiceError(writer http.ResponseWriter, err error) {
	if codeownership.WriteConflict(writer, err) {
		return
	}
	switch {
	case errors.Is(err, runtimesettings.ErrForbidden):
		runtimeSettingsError(writer, http.StatusForbidden, "forbidden")
	case errors.Is(err, runtimesettings.ErrUnknownSetting):
		runtimeSettingsError(writer, http.StatusNotFound, "not-found")
	case errors.Is(err, runtimesettings.ErrOutOfOrder):
		runtimeSettingsError(writer, http.StatusBadRequest, "invalid-combination")
	case errors.Is(err, runtimesettings.ErrInvalidValue):
		runtimeSettingsError(writer, http.StatusBadRequest, "invalid-value")
	case errors.Is(err, runtimesettings.ErrConflict):
		runtimeSettingsError(writer, http.StatusConflict, "invalid-state")
	case errors.Is(err, runtimesettings.ErrBucketRefused):
		runtimeSettingsError(writer, http.StatusUnprocessableEntity, "bucket-test-failed")
	default:
		runtimeSettingsError(writer, http.StatusServiceUnavailable, "unavailable")
	}
}

func runtimeSettingsError(writer http.ResponseWriter, status int, code string) {
	runtimeSettingsJSON(writer, status, map[string]string{"error": code})
}

func runtimeSettingsJSON(writer http.ResponseWriter, status int, value any) {
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(value)
}
