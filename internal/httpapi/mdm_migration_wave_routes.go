package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/go-chi/chi/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/applebusiness"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/applebusiness/businesslimits"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/migrationwave"
)

const (
	migrationWavesPath             = "/api/v1/mdm/migration-waves"
	migrationWaveAppleDevicesPath  = migrationWavesPath + "/apple-business-devices"
	migrationWavePath              = migrationWavesPath + "/{waveId}"
	migrationWaveClosePath         = migrationWavePath + "/close"
	migrationWaveDevicesPath       = migrationWavePath + "/devices"
	migrationWaveDevicesRemovePath = migrationWaveDevicesPath + "/remove"
	migrationWaveActivitiesPath    = migrationWavePath + "/apple-business-activities"
)

// migrationWaveTextTypes are the content types of a text import.
var migrationWaveTextTypes = []string{"text/plain", "text/plain; charset=utf-8", "text/csv", "text/csv; charset=utf-8"}

// MigrationWaveService keeps migration waves. It owns the capability check
// for the session or agent credential it is given.
type MigrationWaveService interface {
	List(ctx context.Context, session auth.Session, closed bool, after string) (migrationwave.Page, error)
	Read(ctx context.Context, session auth.Session, wave string) (migrationwave.Detail, error)
	Devices(ctx context.Context, session auth.Session, wave string, filter migrationwave.DeviceFilter) (migrationwave.DevicePage, error)
	AppleDevices(ctx context.Context, session auth.Session, search, after string) (migrationwave.AppleDevicePage, error)
	Create(ctx context.Context, session auth.Session, details migrationwave.Details) (migrationwave.Wave, error)
	Update(ctx context.Context, session auth.Session, wave string, expectedRevision int64, details migrationwave.Details) (migrationwave.Wave, error)
	Close(ctx context.Context, session auth.Session, wave string) (migrationwave.Wave, error)
	AddDevices(ctx context.Context, session auth.Session, wave string, entries []migrationwave.Entry, skipInvalid bool) (migrationwave.AddResult, error)
	RemoveDevices(ctx context.Context, session auth.Session, wave string, serialNumbers []string) (migrationwave.RemoveResult, error)
	SubmitActivity(ctx context.Context, session auth.Session, wave string, request migrationwave.ActivityRequest) (migrationwave.ActivityResult, error)
}

// MigrationWaveRoutesConfig mounts migration waves under Devices > Add a device.
type MigrationWaveRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        MigrationWaveService
	ExpectedOrigin string
}

type migrationWaveRoutes struct {
	browser ownerEnrollmentRoutes
	service MigrationWaveService
	limits  adminapi.MigrationWaveLimits
}

// MountMigrationWaveRoutes mounts the reads and the writes of migration waves.
func MountMigrationWaveRoutes(router chi.Router, config *MigrationWaveRoutesConfig) error {
	if config == nil {
		return nil
	}
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("migration wave route dependencies are required")
	}
	limits, err := adminapi.MigrationWaveLimitsV1()
	if err != nil {
		return err
	}
	routes := migrationWaveRoutes{
		browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin},
		service: config.Service, limits: limits,
	}
	const read, write = migrationwave.ReadCapability, migrationwave.WriteCapability
	router.Method(http.MethodGet, migrationWavesPath, agentOperation{read, routes.list})
	router.Method(http.MethodPost, migrationWavesPath, agentOperation{write, routes.create})
	router.Method(http.MethodGet, migrationWaveAppleDevicesPath, agentOperation{read, routes.appleDevices})
	router.Method(http.MethodGet, migrationWavePath, agentOperation{read, routes.read})
	router.Method(http.MethodPut, migrationWavePath, agentOperation{write, routes.update})
	router.Method(http.MethodPost, migrationWaveClosePath, agentOperation{write, routes.close})
	router.Method(http.MethodGet, migrationWaveDevicesPath, agentOperation{read, routes.devices})
	router.Method(http.MethodPost, migrationWaveDevicesPath, agentOperation{write, routes.addDevices})
	router.Method(http.MethodPost, migrationWaveDevicesRemovePath, agentOperation{write, routes.removeDevices})
	router.Method(http.MethodPost, migrationWaveActivitiesPath, agentOperation{migrationwave.ActivityCapability, routes.submitActivity})
	return nil
}

var (
	migrationWaveDetailFields = map[string]strictRule{
		"name": {kind: strictString}, "note": {kind: strictNullableString}, "plannedDeadline": {kind: strictNullableString},
	}
	migrationWaveCreateSchema = strictObject{fields: migrationWaveDetailFields, required: required("name")}
	migrationWaveUpdateSchema = strictObject{fields: map[string]strictRule{
		"name": {kind: strictString}, "note": {kind: strictNullableString}, "plannedDeadline": {kind: strictNullableString}, "expectedRevision": {kind: strictNumber},
	}, required: required("name", "note", "plannedDeadline", "expectedRevision")}
	migrationWaveAddSchema = strictObject{fields: map[string]strictRule{
		"devices": {kind: strictObjectArray, object: strictObject{fields: map[string]strictRule{
			"serialNumber": {kind: strictString}, "note": {kind: strictNullableString},
		}, required: required("serialNumber")}},
		"skipInvalid": {kind: strictBoolean},
	}, required: required("devices")}
	migrationWaveRemoveSchema   = strictObject{fields: map[string]strictRule{"serialNumbers": {kind: strictStringArray}}, required: required("serialNumbers")}
	migrationWaveActivitySchema = strictObject{fields: map[string]strictRule{
		"type": {kind: strictString}, "deadline": {kind: strictNullableString}, "confirmedServerId": {kind: strictString}, "expectedRevision": {kind: strictNumber},
	}, required: required("type", "confirmedServerId", "expectedRevision")}
)

func (routes migrationWaveRoutes) list(writer http.ResponseWriter, request *http.Request) {
	session, query, ok := routes.readRequest(writer, request, "closed", "cursor")
	if !ok {
		return
	}
	closed := query.Get("closed")
	if closed != "" && closed != "true" && closed != "false" {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	page, err := routes.service.List(request.Context(), session, closed == "true", query.Get("cursor"))
	if err != nil {
		routes.refuseWave(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, page)
}

func (routes migrationWaveRoutes) read(writer http.ResponseWriter, request *http.Request) {
	session, _, ok := routes.readRequest(writer, request)
	if !ok {
		return
	}
	wave, err := routes.service.Read(request.Context(), session, chi.URLParam(request, "waveId"))
	if err != nil {
		routes.refuseWave(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, map[string]any{"wave": wave})
}

func (routes migrationWaveRoutes) devices(writer http.ResponseWriter, request *http.Request) {
	session, query, ok := routes.readRequest(writer, request, "state", "reason", "cursor")
	if !ok {
		return
	}
	page, err := routes.service.Devices(request.Context(), session, chi.URLParam(request, "waveId"), migrationwave.DeviceFilter{
		State: migrationwave.State(query.Get("state")), Reason: migrationwave.Reason(query.Get("reason")), After: query.Get("cursor"),
	})
	if err != nil {
		routes.refuseWave(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, page)
}

func (routes migrationWaveRoutes) appleDevices(writer http.ResponseWriter, request *http.Request) {
	session, query, ok := routes.readRequest(writer, request, "search", "cursor")
	if !ok {
		return
	}
	page, err := routes.service.AppleDevices(request.Context(), session, query.Get("search"), query.Get("cursor"))
	if err != nil {
		routes.refuseWave(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, page)
}

func (routes migrationWaveRoutes) create(writer http.ResponseWriter, request *http.Request) {
	session, body, ok := routes.jsonRequest(writer, request, migrationWaveCreateSchema, routes.detailsBytes())
	if !ok {
		return
	}
	details, _, ok := migrationWaveDetails(body)
	if !ok {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	wave, err := routes.service.Create(request.Context(), session, details)
	if err != nil {
		routes.refuseWave(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusCreated, map[string]any{"wave": wave})
}

func (routes migrationWaveRoutes) update(writer http.ResponseWriter, request *http.Request) {
	session, body, ok := routes.jsonRequest(writer, request, migrationWaveUpdateSchema, routes.detailsBytes())
	if !ok {
		return
	}
	details, revision, ok := migrationWaveDetails(body)
	if !ok || revision == 0 {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	wave, err := routes.service.Update(request.Context(), session, chi.URLParam(request, "waveId"), revision, details)
	if err != nil {
		routes.refuseWave(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, map[string]any{"wave": wave})
}

func (routes migrationWaveRoutes) close(writer http.ResponseWriter, request *http.Request) {
	session, _, ok := routes.jsonRequest(writer, request, emptyObject, routes.detailsBytes())
	if !ok {
		return
	}
	wave, err := routes.service.Close(request.Context(), session, chi.URLParam(request, "waveId"))
	if err != nil {
		routes.refuseWave(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, map[string]any{"wave": wave})
}

// addDevices takes a JSON list, or the text import: one serial number per
// line with an optional comma and note, sent as text/plain or text/csv.
func (routes migrationWaveRoutes) addDevices(writer http.ResponseWriter, request *http.Request) {
	var session auth.Session
	var entries []migrationwave.Entry
	var skipInvalid, ok bool
	if contentType, single := exactSingletonHeaderValue(request, "Content-Type"); single && slices.Contains(migrationWaveTextTypes, contentType) {
		session, entries, skipInvalid, ok = routes.textDevices(writer, request)
	} else {
		session, entries, skipInvalid, ok = routes.jsonDevices(writer, request)
	}
	if !ok {
		return
	}
	result, err := routes.service.AddDevices(request.Context(), session, chi.URLParam(request, "waveId"), entries, skipInvalid)
	if err != nil {
		routes.refuseWave(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, result)
}

func (routes migrationWaveRoutes) jsonDevices(writer http.ResponseWriter, request *http.Request) (auth.Session, []migrationwave.Entry, bool, bool) {
	session, body, ok := routes.jsonRequest(writer, request, migrationWaveAddSchema, routes.limits.ImportBytes)
	if !ok {
		return auth.Session{}, nil, false, false
	}
	var input struct {
		Devices []struct {
			SerialNumber string `json:"serialNumber"`
			Note         string `json:"note"`
		} `json:"devices"`
		SkipInvalid bool `json:"skipInvalid"`
	}
	if json.Unmarshal(body, &input) != nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return auth.Session{}, nil, false, false
	}
	entries := make([]migrationwave.Entry, len(input.Devices))
	for index, device := range input.Devices {
		entries[index] = migrationwave.Entry{Line: index + 1, SerialNumber: device.SerialNumber, Note: device.Note}
	}
	return session, entries, input.SkipInvalid, true
}

func (routes migrationWaveRoutes) textDevices(writer http.ResponseWriter, request *http.Request) (auth.Session, []migrationwave.Entry, bool, bool) {
	query, ok := singleValues(request, "skipInvalid")
	skip := query.Get("skipInvalid")
	if !ok || skip != "" && skip != "true" && skip != "false" || request.Body == nil || headerPresent(request, "Content-Encoding") ||
		!ownerTransportHeader(request, "Origin", routes.browser.expectedOrigin) ||
		!ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return auth.Session{}, nil, false, false
	}
	body, ok := readMigrationWaveBody(writer, request, routes.limits.ImportBytes)
	if !ok {
		return auth.Session{}, nil, false, false
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	return session, migrationwave.ParseText(string(body)), skip == "true", ok
}

func (routes migrationWaveRoutes) removeDevices(writer http.ResponseWriter, request *http.Request) {
	session, body, ok := routes.jsonRequest(writer, request, migrationWaveRemoveSchema, routes.limits.ImportBytes)
	if !ok {
		return
	}
	var input struct {
		SerialNumbers []string `json:"serialNumbers"`
	}
	if json.Unmarshal(body, &input) != nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	result, err := routes.service.RemoveDevices(request.Context(), session, chi.URLParam(request, "waveId"), input.SerialNumbers)
	if err != nil {
		routes.refuseWave(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, result)
}

// submitActivity answers 202 when Apple accepted the request, which is not its
// completion, and 200 when there was nothing to ask or Apple did not accept it.
func (routes migrationWaveRoutes) submitActivity(writer http.ResponseWriter, request *http.Request) {
	session, body, ok := routes.jsonRequest(writer, request, migrationWaveActivitySchema, routes.detailsBytes())
	if !ok {
		return
	}
	var input struct {
		Type             string          `json:"type"`
		Deadline         *string         `json:"deadline"`
		ConfirmedServer  string          `json:"confirmedServerId"`
		ExpectedRevision json.RawMessage `json:"expectedRevision"`
	}
	if json.Unmarshal(body, &input) != nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	activity := migrationwave.ActivityRequest{Type: migrationwave.ActivityType(input.Type), ConfirmedServer: input.ConfirmedServer}
	if activity.ExpectedRevision, ok = strictPositiveInt64(input.ExpectedRevision); !ok {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	if input.Deadline != nil {
		at, err := time.Parse(time.RFC3339, *input.Deadline)
		if err != nil {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		activity.Deadline = &at
	}
	result, err := routes.service.SubmitActivity(request.Context(), session, chi.URLParam(request, "waveId"), activity)
	if err != nil {
		routes.refuseWave(writer, err)
		return
	}
	status := http.StatusOK
	if result.Activity != nil && result.Activity.Outcome == applebusiness.ActivitySubmitted {
		status = http.StatusAccepted
	}
	writeNoStoreJSON(writer, status, result)
}

// detailsBytes bounds a request that carries a wave's own details, with every
// character of its texts escaped.
func (routes migrationWaveRoutes) detailsBytes() int {
	const escapedBytes = 6 // The longest JSON escape of one byte.
	return escapedBytes*(routes.limits.NameBytes+routes.limits.NoteBytes) + routes.limits.DetailsStructureBytes
}

// singleValues returns a request's query when it holds only the allowed
// parameters, each at most once and not empty.
func singleValues(request *http.Request, allowed ...string) (url.Values, bool) {
	query, err := url.ParseQuery(request.URL.RawQuery)
	if err != nil || request.URL.ForceQuery {
		return url.Values{}, false
	}
	for name, values := range query {
		if !slices.Contains(allowed, name) || len(values) != 1 || values[0] == "" {
			return url.Values{}, false
		}
	}
	return query, true
}

func (routes migrationWaveRoutes) readRequest(writer http.ResponseWriter, request *http.Request, allowed ...string) (auth.Session, url.Values, bool) {
	query, ok := singleValues(request, allowed...)
	transport, target := *request, *request.URL
	target.RawQuery = ""
	transport.URL = &target
	if !ok || !validOwnerOrAgentGET(&transport, routes.browser.expectedOrigin) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return auth.Session{}, nil, false
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	return session, query, ok
}

func (routes migrationWaveRoutes) jsonRequest(writer http.ResponseWriter, request *http.Request, schema strictObject, maximumBytes int) (auth.Session, []byte, bool) {
	if !routes.browser.validSchemaRequest(request) || request.URL.RawQuery != "" || request.URL.ForceQuery || request.Body == nil || headerPresent(request, "Content-Encoding") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return auth.Session{}, nil, false
	}
	body, ok := readMigrationWaveBody(writer, request, maximumBytes)
	if !ok {
		return auth.Session{}, nil, false
	}
	if _, err := decodeStrictObject(body, schema); err != nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return auth.Session{}, nil, false
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	return session, body, ok
}

func readMigrationWaveBody(writer http.ResponseWriter, request *http.Request, maximumBytes int) ([]byte, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(writer, request.Body, int64(maximumBytes)))
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		writeNoStoreJSON(writer, http.StatusRequestEntityTooLarge, map[string]any{"error": "request-too-large", "cause": "The request is larger than a migration wave accepts. Send fewer devices at a time.", "retryable": false})
		return nil, false
	}
	if err != nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return nil, false
	}
	return body, true
}

// migrationWaveDetails decodes a body already checked against its schema. The
// revision is 0 when the body has none.
func migrationWaveDetails(body []byte) (migrationwave.Details, int64, bool) {
	var input struct {
		Name             string          `json:"name"`
		Note             *string         `json:"note"`
		PlannedDeadline  *string         `json:"plannedDeadline"`
		ExpectedRevision json.RawMessage `json:"expectedRevision"`
	}
	if json.Unmarshal(body, &input) != nil {
		return migrationwave.Details{}, 0, false
	}
	details := migrationwave.Details{Name: input.Name, Note: input.Note}
	if input.PlannedDeadline != nil {
		at, err := time.Parse(time.RFC3339, *input.PlannedDeadline)
		if err != nil {
			return migrationwave.Details{}, 0, false
		}
		details.PlannedDeadline = &at
	}
	if input.ExpectedRevision == nil {
		return details, 0, true
	}
	revision, ok := strictPositiveInt64(input.ExpectedRevision)
	return details, revision, ok
}

func (routes migrationWaveRoutes) refuseWave(writer http.ResponseWriter, err error) {
	conflict := func(code, cause string) {
		writeNoStoreJSON(writer, http.StatusConflict, map[string]any{"error": code, "cause": cause, "retryable": false})
	}
	switch {
	case errors.Is(err, migrationwave.ErrForbidden):
		writeFailure(writer, FailureSet{Authorization: err})
	case errors.Is(err, migrationwave.ErrNotFound):
		writeFailure(writer, FailureSet{Resource: err})
	case errors.Is(err, migrationwave.ErrInvalid):
		writeFailure(writer, FailureSet{Schema: err})
	case errors.Is(err, migrationwave.ErrNameTaken):
		conflict("migration-wave-name-taken", "Another migration wave, open or closed, already has this name. Choose a different name.")
	case errors.Is(err, migrationwave.ErrChanged):
		conflict("migration-wave-changed", "The migration wave changed after it was read. Reload and try again.")
	case errors.Is(err, migrationwave.ErrClosed):
		conflict("migration-wave-closed", "This migration wave is closed. Make a new wave to go on moving its devices.")
	case errors.Is(err, migrationwave.ErrTooManyWaves):
		conflict("too-many-open-migration-waves", "The most migration waves that can be open at once already are. Close one first.")
	case errors.Is(err, migrationwave.ErrTooManyDevices):
		conflict("too-many-migration-wave-devices", "These devices would take the migration wave past its size limit. Put some of them in another wave.")
	case errors.Is(err, migrationwave.ErrNotConnected):
		conflict("apple-business-not-connected", "Apple Business is not connected. Check the connection in Settings.")
	case errors.Is(err, migrationwave.ErrDestinationChanged):
		conflict("apple-business-service-changed", "The Apple Business service is not the one you confirmed. Reload and try again.")
	case errors.Is(err, migrationwave.ErrDeadline):
		conflict("migration-deadline-out-of-bounds", fmt.Sprintf("The deadline is too soon or too far away. Choose one at least %d hours and at most %d days from now.", routes.limits.ScheduleMinimumLeadHours, businesslimits.Current().MigrationDeadlineMaxDays))
	case errors.Is(err, migrationwave.ErrNotReady):
		conflict("migration-wave-not-ready", "Something this wave needs is missing or expired, so its devices cannot be scheduled. Fix the blockers in its readiness first.")
	default:
		writeFailure(writer, FailureSet{Dependency: err})
	}
}
