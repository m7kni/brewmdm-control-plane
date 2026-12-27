package report

import (
	"bufio"
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/csvtext"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

// HTTPSessions is the integration-owned browser-session authority.
type HTTPSessions interface {
	AuthorizeReportRequest(*http.Request, authz.Capability) (auth.Session, error)
}

type HTTPConfig struct {
	// WrapReportRead lets the application authenticate a delegated read. Standalone mounts use the existing session authority.
	WrapReportRead func(http.HandlerFunc) http.Handler
	// WrapScheduleWrite does the same for the schedule writes.
	WrapScheduleWrite func(http.HandlerFunc) http.Handler
	Sessions          HTTPSessions
	Generator         OnDemandGenerator
	Limits            Limits
	GeneratedAt       func(*http.Request) (time.Time, error)
	Schedules         *ScheduleService
	// Recipients lists the verified contacts a schedule may select. Optional.
	Recipients     *RecipientDirectory
	ExpectedOrigin string
}

// MountHTTPRoutes mounts only report-local endpoints; composition owns where
// this router is attached and its OpenAPI/telemetry registration.
func MountHTTPRoutes(router chi.Router, config HTTPConfig) error {
	if router == nil || config.Sessions == nil || config.Generator == nil || config.GeneratedAt == nil || !validReportOrigin(config.ExpectedOrigin) {
		return ErrInvalidInput
	}
	if _, err := ReportMetadata(config.Limits); err != nil {
		return err
	}
	routes := httpRoutes{config: config}
	read := func(path string, handler http.HandlerFunc) {
		var endpoint http.Handler = handler
		if config.WrapReportRead != nil {
			endpoint = config.WrapReportRead(handler)
		}
		router.Method(http.MethodGet, path, endpoint)
	}
	read("/api/v1/reports", routes.metadata)
	read("/api/v1/reports/{type}", routes.generate)
	if config.Schedules != nil {
		read("/api/v1/report-schedules", routes.listSchedules)
		if config.Recipients != nil {
			read("/api/v1/report-recipients", routes.listRecipients)
		}
		read("/api/v1/report-schedules/next-run", routes.previewScheduleNextRun)
		write := func(method, path string, handler http.HandlerFunc) {
			var endpoint http.Handler = handler
			if config.WrapScheduleWrite != nil {
				endpoint = config.WrapScheduleWrite(handler)
			}
			router.Method(method, path, endpoint)
		}
		write(http.MethodPost, "/api/v1/report-schedules", routes.createSchedule)
		write(http.MethodPut, "/api/v1/report-schedules/{scheduleId}", routes.updateSchedule)
		write(http.MethodDelete, "/api/v1/report-schedules/{scheduleId}", routes.deleteSchedule)
	}
	return nil
}
func (routes httpRoutes) listSchedules(w http.ResponseWriter, r *http.Request) {
	s, sessionErr := routes.session(r, authz.ReportsRead)
	if sessionErr != nil {
		writeSessionError(w, sessionErr, 401)
		return
	}
	input, valid := scheduleListHTTPQuery(r)
	if !valid {
		writeReportHTTPError(w, 400)
		return
	}
	result, err := routes.config.Schedules.List(r.Context(), s.UserID, s.ID, input)
	if err != nil {
		scheduleHTTPError(w, err)
		return
	}
	writeReportJSON(w, 200, result)
}

func (routes httpRoutes) listRecipients(w http.ResponseWriter, r *http.Request) {
	if _, sessionErr := routes.session(r, authz.ReportsRead); sessionErr != nil {
		writeSessionError(w, sessionErr, 401)
		return
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || r.URL.RawQuery != "" && (len(query) != 1 || len(query["cursor"]) != 1 || query.Get("cursor") == "") {
		writeReportHTTPError(w, 400)
		return
	}
	list, err := routes.config.Recipients.List(r.Context(), query.Get("cursor"))
	if err != nil {
		scheduleHTTPError(w, err)
		return
	}
	writeReportJSON(w, 200, list)
}

func (routes httpRoutes) previewScheduleNextRun(w http.ResponseWriter, r *http.Request) {
	s, sessionErr := routes.session(r, authz.ReportsRead)
	if sessionErr != nil {
		writeSessionError(w, sessionErr, 401)
		return
	}
	timing, valid := scheduleTimingHTTPQuery(r)
	if !valid {
		writeReportHTTPError(w, 400)
		return
	}
	result, err := routes.config.Schedules.PreviewNextRun(r.Context(), s.UserID, s.ID, timing)
	if err != nil {
		scheduleHTTPError(w, err)
		return
	}
	writeReportJSON(w, 200, result)
}

// scheduleTimingHTTPQuery reads a local timing. Each parameter appears once.
func scheduleTimingHTTPQuery(request *http.Request) (ScheduleTiming, bool) {
	query := request.URL.Query()
	for key, values := range query {
		if len(values) != 1 || key != "scheduleKind" && key != "localTime" && key != "localWeekday" && key != "localMonthDay" && key != "timeZone" {
			return ScheduleTiming{}, false
		}
	}
	timing := ScheduleTiming{Kind: ScheduleKind(query.Get("scheduleKind")), LocalTime: query.Get("localTime"), TimeZone: query.Get("timeZone")}
	for _, day := range []struct {
		key    string
		target **int16
	}{{"localWeekday", &timing.LocalWeekday}, {"localMonthDay", &timing.LocalMonthDay}} {
		if !query.Has(day.key) {
			continue
		}
		raw := query.Get(day.key)
		value, err := strconv.ParseInt(raw, 10, 16)
		if err != nil || strconv.FormatInt(value, 10) != raw {
			return ScheduleTiming{}, false
		}
		parsed := int16(value) // #nosec G115 -- ParseInt bounds the value to 16 bits.
		*day.target = &parsed
	}
	if !timing.Kind.isLocal() {
		return ScheduleTiming{}, false
	}
	timing.CadenceSeconds = nominalCadenceSeconds(timing.Kind)
	return timing, true
}

func scheduleListHTTPQuery(request *http.Request) (ScheduleListInput, bool) {
	query := request.URL.Query()
	values := func(name string) (string, bool) {
		value, ok := query[name]
		returnValue := ""
		if ok {
			if len(value) != 1 {
				return "", false
			}
			returnValue = value[0]
		}
		return returnValue, true
	}
	for key := range query {
		if key != "search" && key != "type" && key != "sort" && key != "direction" && key != "cursor" {
			return ScheduleListInput{}, false
		}
	}
	search, searchOK := values("search")
	typeValue, typeOK := values("type")
	sort, sortOK := values("sort")
	direction, directionOK := values("direction")
	cursor, cursorOK := values("cursor")
	return ScheduleListInput{Search: search, Type: Type(typeValue), Sort: ScheduleSort(sort), Direction: ScheduleSortDirection(direction), Cursor: cursor}, searchOK && typeOK && sortOK && directionOK && cursorOK
}
func (routes httpRoutes) createSchedule(w http.ResponseWriter, r *http.Request) {
	routes.mutateSchedule(w, r, scheduleMutationCreate)
}
func (routes httpRoutes) updateSchedule(w http.ResponseWriter, r *http.Request) {
	routes.mutateSchedule(w, r, scheduleMutationUpdate)
}
func (routes httpRoutes) deleteSchedule(w http.ResponseWriter, r *http.Request) {
	routes.mutateSchedule(w, r, scheduleMutationDelete)
}
func (routes httpRoutes) mutateSchedule(w http.ResponseWriter, r *http.Request, action scheduleMutationAction) {
	if !reportTransportHeader(r, "Origin", routes.config.ExpectedOrigin) || !reportTransportHeader(r, "Sec-Fetch-Site", "same-origin") || !reportTransportHeader(r, "Sec-Fetch-Mode", "cors") || len(r.Header.Values("Content-Encoding")) != 0 {
		writeReportHTTPError(w, 400)
		return
	}
	key := r.Header.Get("Idempotency-Key")
	if key == "" || strings.Contains(key, ",") {
		writeReportHTTPError(w, 400)
		return
	}
	s, sessionErr := routes.session(r, authz.ReportsManage)
	if sessionErr != nil {
		writeSessionError(w, sessionErr, 403)
		return
	}
	in, valid := readScheduleMutationInput(r.Body, action)
	if !valid {
		writeReportHTTPError(w, 400)
		return
	}
	id := chi.URLParam(r, "scheduleId")
	var out ScheduleView
	var err error
	switch action {
	case scheduleMutationCreate:
		out, err = routes.config.Schedules.Create(r.Context(), s.UserID, s.ID, key, in)
	case scheduleMutationUpdate:
		out, err = routes.config.Schedules.Update(r.Context(), s.UserID, s.ID, key, id, in)
	case scheduleMutationDelete:
		err = routes.config.Schedules.Delete(r.Context(), s.UserID, s.ID, key, id)
	default:
		writeReportHTTPError(w, http.StatusBadRequest)
		return
	}
	if err != nil {
		scheduleHTTPError(w, err)
		return
	}
	if action == scheduleMutationDelete {
		writeReportNoContent(w)
		return
	}
	writeReportJSON(w, 200, out)
}

func readScheduleMutationInput(body io.Reader, action scheduleMutationAction) (ScheduleInput, bool) {
	if body == nil || browserauth.BrowserAuthOuterIngressBytes >= uint64(math.MaxInt64) {
		return ScheduleInput{}, false
	}
	maximum := int64(browserauth.BrowserAuthOuterIngressBytes)
	raw, err := io.ReadAll(io.LimitReader(body, maximum+1))
	if err != nil || int64(len(raw)) > maximum {
		return ScheduleInput{}, false
	}
	if action == scheduleMutationDelete {
		return ScheduleInput{}, len(raw) == 0
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var input ScheduleInput
	if decoder.Decode(&input) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		return ScheduleInput{}, false
	}
	return input, true
}

func validReportOrigin(value string) bool {
	parsed, err := url.Parse(value)
	return err == nil && parsed.Scheme == "https" && parsed.Host != "" && parsed.User == nil && parsed.Path == "" && parsed.RawQuery == "" && parsed.Fragment == ""
}

// reportTransportHeader is exactReportHeader for the browser; an admitted
// agent grant must send none of the browser transport headers.
func reportTransportHeader(request *http.Request, name, expected string) bool {
	if _, ok := auth.AdmittedAgent(request.Context()); ok {
		return len(request.Header.Values(name)) == 0
	}
	return exactReportHeader(request, name, expected)
}
func exactReportHeader(request *http.Request, name, expected string) bool {
	values := request.Header.Values(name)
	return len(values) == 1 && values[0] == expected && !strings.Contains(values[0], ",")
}
func scheduleHTTPError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrForbidden):
		writeReportHTTPError(w, 403)
	case errors.Is(err, ErrNotFound):
		writeReportHTTPError(w, 404)
	case errors.Is(err, ErrConflict):
		writeReportHTTPError(w, 409)
	case errors.Is(err, ErrEmailUnavailable):
		writeReportJSON(w, 503, map[string]string{"error": "email delivery is unavailable"})
	case errors.Is(err, ErrInvalidInput):
		writeReportHTTPError(w, 400)
	default:
		writeReportHTTPError(w, 503)
	}
}

type httpRoutes struct{ config HTTPConfig }

func (routes httpRoutes) session(request *http.Request, capability authz.Capability) (auth.Session, error) {
	if actor, ok := auth.AdmittedAgent(request.Context()); ok {
		if (capability == authz.ReportsRead || capability == authz.ReportsManage) && actor.AgentGrant.Capability == capability {
			return actor, nil
		}
		return actor, auth.ErrSessionUnavailable
	}
	session, err := routes.config.Sessions.AuthorizeReportRequest(request, capability)
	if err != nil {
		return auth.Session{}, err
	}
	if session.Scope != authz.GeneralSession || !authz.AllowsSession(session.Scope, capability) {
		return auth.Session{}, auth.ErrSessionUnavailable
	}
	// AuthorizeReportRequest has already checked the role and capability. The
	// scope check above also refuses a recovery session.
	return session, nil
}

// writeSessionError answers a failed session check: 503 when the server could
// not decide, otherwise the route's own refusal.
func writeSessionError(w http.ResponseWriter, err error, refused int) {
	if auth.SessionOutage(err) {
		refused = http.StatusServiceUnavailable
	}
	writeReportHTTPError(w, refused)
}
func (routes httpRoutes) metadata(writer http.ResponseWriter, request *http.Request) {
	if request.URL.Query().Encode() != "" {
		writeReportHTTPError(writer, http.StatusBadRequest)
		return
	}
	session, sessionErr := routes.session(request, authz.ReportsRead)
	if sessionErr != nil {
		writeSessionError(writer, sessionErr, http.StatusUnauthorized)
		return
	}
	value, _ := ReportMetadata(routes.config.Limits)
	if discoverer, ok := routes.config.Generator.(interface {
		AvailableTypes(context.Context, auth.Session) ([]Type, error)
	}); ok {
		available, err := discoverer.AvailableTypes(request.Context(), session)
		if err != nil {
			writeSessionError(writer, err, http.StatusForbidden)
			return
		}
		value.Types = available
	} else if session.AgentGrant == nil {
		narrowed := devicescope.Narrowed(request.Context())
		value.Types = slices.DeleteFunc(value.Types, func(kind Type) bool {
			access, ok := AccessFor(kind)
			if !ok {
				return true
			}
			if narrowed {
				if access.Scope == ScopeFleetWide {
					return true
				}
				_, err := routes.config.Sessions.AuthorizeReportRequest(request, access.SecondaryCapability)
				return err != nil
			}
			if kind == CustomAttributes {
				_, err := routes.config.Sessions.AuthorizeReportRequest(request, authz.CustomAttributesRead)
				return err != nil
			}
			return false
		})
	}
	writeReportJSON(writer, http.StatusOK, value)
}
func (routes httpRoutes) generate(writer http.ResponseWriter, request *http.Request) {
	session, sessionErr := routes.session(request, authz.ReportsRead)
	if sessionErr != nil {
		writeSessionError(writer, sessionErr, http.StatusUnauthorized)
		return
	}
	kind := Type(chi.URLParam(request, "type"))
	query, err := url.ParseQuery(request.URL.RawQuery)
	if err != nil {
		writeReportHTTPError(writer, http.StatusBadRequest)
		return
	}
	var titleID string
	if values, present := query["titleId"]; present {
		if kind != TitlePatch || len(values) != 1 || !canonicalid.Valid(values[0]) {
			writeReportHTTPError(writer, http.StatusBadRequest)
			return
		}
		titleID = values[0]
		query.Del("titleId")
	}
	var cursor string
	if values, present := query["cursor"]; present {
		if len(values) != 1 || values[0] == "" {
			writeReportHTTPError(writer, http.StatusBadRequest)
			return
		}
		cursor = values[0]
		query.Del("cursor")
	}
	start, end, format, ok := reportWindowQuery(query)
	if !ok || cursor != "" && format != "json" {
		writeReportHTTPError(writer, http.StatusBadRequest)
		return
	}
	generatedAt, err := routes.config.GeneratedAt(request)
	if err != nil {
		writeReportHTTPError(writer, http.StatusServiceUnavailable)
		return
	}
	maximumWindow, windowOK := checkedSecondsDuration(routes.config.Limits.MaximumWindowSeconds)
	if !windowOK || end.Sub(start) > maximumWindow {
		writeReportHTTPError(writer, http.StatusBadRequest)
		return
	}
	ctx := WithReportSession(request.Context(), session)
	if kind == CompliancePosture && format == "json" && cursor == "" {
		ctx = context.WithValue(ctx, devicePostureSessionKey{}, session)
	}
	if kind == CustomAttributes {
		ctx = context.WithValue(ctx, attributeReportSessionKey{}, session)
	}
	input := Inputs{Type: kind, TitleID: titleID, Window: Window{Start: start, End: end}, GeneratedAt: generatedAt.UTC()}
	if format == "csv" {
		export, err := routes.config.Generator.ExportCSV(ctx, input)
		if err != nil {
			writeReportHTTPError(writer, reportFailureStatus(err))
			return
		}
		writer.Header().Set("Cache-Control", "no-store")
		writer.Header().Set("Content-Type", "text/csv")
		writer.Header().Set("Content-Length", strconv.FormatInt(export.Size(), 10))
		writer.WriteHeader(http.StatusOK)
		_, _ = export.WriteTo(writer)
		return
	}
	raw, err := routes.config.Generator.Page(ctx, input, cursor, PageBounds{
		Rows:  int(min(routes.config.Limits.MaximumRowsPerReport, math.MaxInt32)), // #nosec G115 -- bounded here.
		Bytes: routes.config.Limits.MaximumExportBytes,
	})
	if err != nil {
		writeReportHTTPError(writer, reportFailureStatus(err))
		return
	}
	writeReportBytes(writer, http.StatusOK, "application/json", raw)
}

func reportFailureStatus(err error) int {
	switch {
	case errors.Is(err, auth.ErrSessionUnavailable):
		return http.StatusForbidden
	case errors.Is(err, errReportTitleNotFound):
		return http.StatusNotFound
	case errors.Is(err, ErrInvalidInput), errors.Is(err, ErrGap):
		return http.StatusBadRequest
	default:
		return http.StatusServiceUnavailable
	}
}

func reportWindowQuery(query url.Values) (time.Time, time.Time, string, bool) {
	if len(query) < 2 || len(query) > 3 || len(query["start"]) != 1 || len(query["end"]) != 1 || (len(query) == 3 && len(query["format"]) != 1) {
		return time.Time{}, time.Time{}, "", false
	}
	start, a := time.Parse(time.RFC3339Nano, query.Get("start"))
	end, b := time.Parse(time.RFC3339Nano, query.Get("end"))
	format := query.Get("format")
	if format == "" {
		format = "json"
	}
	return start.UTC(), end.UTC(), format, a == nil && b == nil && start.Before(end) && (format == "json" || format == "csv")
}
func documentCSV(document Document) ([]byte, error) {
	var buffer bytes.Buffer
	if err := writeCSV(&buffer, document.Type, sliceRows(document.Rows)); err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}

// API keys in the same order as the console's unfiltered table. The
// console tests compare this list to every report's visible columns.
//
//go:embed csv_columns.json
var csvColumnsJSON []byte

// Keep the header stable for empty and sparse reports. Older saved digests
// may carry extra keys, which follow the current columns in lexical order.
func reportCSVColumns(kind Type, keys map[string]bool) ([]string, error) {
	var schema map[Type][]string
	if err := json.Unmarshal(csvColumnsJSON, &schema); err != nil {
		return nil, err
	}
	columns := schema[kind]
	if kind == TitlePatch && !keys["patcherClaimState"] {
		columns = slices.DeleteFunc(columns, func(column string) bool { return strings.HasPrefix(column, "patcher") })
	}
	for _, key := range columns {
		delete(keys, key)
	}
	extras := make([]string, 0, len(keys))
	for key := range keys {
		extras = append(extras, key)
	}
	sort.Strings(extras)
	return append(columns, extras...), nil
}

// CSV dates have no zone. Use UTC and retain the precision of the API value.
func reportCSVValue(row Row, key string) any {
	value := row[key]
	switch v := value.(type) {
	case string:
		if key == "at" || strings.HasSuffix(key, "At") || key == "value" && row["valueType"] == "date-time" {
			if at, err := time.Parse(time.RFC3339Nano, v); err == nil {
				return at.UTC().Format("2006-01-02 15:04:05.999999999")
			}
		}
	case []string:
		return strings.Join(v, ", ")
	case []any: // A saved digest decodes the same list through JSON.
		parts := make([]string, len(v))
		for i, item := range v {
			text, ok := item.(string)
			if !ok {
				return value
			}
			parts[i] = text
		}
		return strings.Join(parts, ", ")
	}
	return value
}

func writeCSV(output io.Writer, kind Type, source rowSource) error {
	keys := map[string]bool{}
	if err := source(func(row Row) error {
		for key := range row {
			keys[key] = true
		}
		return nil
	}); err != nil {
		return err
	}
	columns, err := reportCSVColumns(kind, keys)
	if err != nil {
		return err
	}
	buffer := bufio.NewWriter(output)
	writeRecord := func(record []string) error {
		_, err := buffer.WriteString(csvtext.QuotedRecord(record))
		return err
	}
	if err := writeRecord(columns); err != nil {
		return err
	}
	if err := source(func(row Row) error {
		record := make([]string, 0, len(columns))
		for _, key := range columns {
			cell := ""
			if value := reportCSVValue(row, key); value != nil {
				switch typed := value.(type) {
				case string:
					cell = reportCSVText(typed)
				case bool:
					cell = strconv.FormatBool(typed)
				default:
					raw, err := json.Marshal(typed)
					if err != nil {
						return err
					}
					cell = string(raw)
				}
			}
			record = append(record, cell)
		}
		return writeRecord(record)
	}); err != nil {
		return err
	}
	return buffer.Flush()
}

func reportCSVText(value string) string {
	return csvtext.Guard(value)
}
func writeReportJSON(writer http.ResponseWriter, status int, value any) {
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(value)
}

func writeReportBytes(writer http.ResponseWriter, status int, contentType string, value []byte) {
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", contentType)
	writer.WriteHeader(status)
	_, _ = writer.Write(value) // #nosec G705 -- encoded JSON, sent as application/json.
}

func writeReportNoContent(writer http.ResponseWriter) {
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(http.StatusNoContent)
}
func writeReportHTTPError(writer http.ResponseWriter, status int) {
	writeReportJSON(writer, status, map[string]string{"error": http.StatusText(status)})
}
