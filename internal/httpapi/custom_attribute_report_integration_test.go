package httpapi

import (
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
	"github.com/m7kni/brewmdm-control-plane/internal/report"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestMountedCustomAttributeInventoryReport(t *testing.T) {
	t.Parallel()
	ctx, h := t.Context(), startAPITokenHarness(t)
	owner, ownerCreds := seedReadScopeSession(ctx, t, h, authz.Owner)
	reader, readerCreds := seedReadScopeSession(ctx, t, h, authz.Auditor)
	pool := h.ApplicationPool()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	role := uuid.New()
	exec(`INSERT INTO custom_roles(id,name,revision,created_by_user_id,created_at,updated_by_user_id,updated_at) VALUES($1,'Reports only',1,$2,now(),$2,now())`, role, owner.UserID)
	exec(`INSERT INTO custom_role_capabilities(role_id,capability) VALUES($1,'reports.read')`, role)
	if _, err := h.AdminPool().Exec(ctx, `UPDATE access_assignments SET role='custom',custom_role_id=$2 WHERE user_id=$1`, reader.UserID, role); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	at, attempt := now.Add(-time.Hour), now.Add(-time.Minute)
	device := seedReadScopeDevice(ctx, t, h, owner.UserID, "Observed Mac", at)
	unreported := seedReadScopeDevice(ctx, t, h, owner.UserID, "Unreported Mac", at)
	const bodyMarker = "fixture-script-body"
	const maskedMarker = "fixture-masked-value"
	const formulaMarker = "=1+1"
	const observedDate = "2026-11-20T12:00:00Z"
	defs := []customattribute.Definition{
		{DefinitionID: uuid.NewString(), Name: "Cycle count", ValueType: "integer"},
		{DefinitionID: uuid.NewString(), Name: "Tool running", ValueType: "boolean"},
		{DefinitionID: uuid.NewString(), Name: "Install date", ValueType: "date-time"},
		{DefinitionID: uuid.NewString(), Name: "API password", ValueType: "string"},
		{DefinitionID: uuid.NewString(), Name: "Config version", ValueType: "string"},
		{DefinitionID: uuid.NewString(), Name: "First failure", ValueType: "integer"},
	}
	for i := range defs {
		defs[i].Script = &customattribute.Script{RunAs: "root", Interpreter: "zsh", Body: bodyMarker}
	}
	attributes := customattribute.NewService(pool)
	if _, err := attributes.Create(ctx, owner, 0, defs); err != nil {
		t.Fatal(err)
	}
	record := func(i int, when time.Time, value any, failure string) {
		t.Helper()
		def := defs[i]
		if err := attributes.ApplyScriptResult(ctx, device, customattribute.ScriptResult{DefinitionID: def.DefinitionID, ScriptRevision: 1, ValueType: def.ValueType, StartedAt: when, Value: value, Failure: failure}); err != nil {
			t.Fatal(err)
		}
	}
	record(0, at, int64(0), "")
	record(0, attempt, nil, "timed-out")
	record(1, at, false, "")
	record(2, at, observedDate, "")
	record(3, at, maskedMarker, "")
	record(4, at, formulaMarker, "")
	record(5, attempt, nil, "timed-out")

	sessions, err := NewReportBrowserSessions(auth.NewStore(pool), pool)
	if err != nil {
		t.Fatal(err)
	}
	const bound = 50
	generator, err := report.NewPostgreSQLGenerator(pool, bound)
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := report.MountHTTPRoutes(router, report.HTTPConfig{
		Sessions: sessions, Generator: generator, ExpectedOrigin: readScopeOrigin,
		GeneratedAt: func(*http.Request) (time.Time, error) { return now, nil },
		Limits:      report.Limits{MaximumWindowSeconds: 3600, DefaultWindowSeconds: 600, MaximumRowsPerReport: bound, MaximumExportBytes: 64 << 10, ScheduleCadenceMinimumSeconds: 600, DefaultScheduleCadenceSeconds: 600, MaximumRecipientsPerSchedule: 1},
	}); err != nil {
		t.Fatal(err)
	}
	get := func(path string, creds *auth.SessionCredentials) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, readScopeOrigin+path, nil)
		if creds != nil {
			addBrowserSessionCredentials(req, creds.SessionToken, creds.CSRFToken)
		}
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}
	q := url.Values{"start": {attempt.Format(time.RFC3339)}, "end": {now.Format(time.RFC3339)}}
	const kind = "custom-attributes"
	path := "/api/v1/reports/" + kind + "?" + q.Encode()
	response := get(path, &ownerCreds)
	if response.Code != http.StatusOK {
		t.Fatalf("custom attribute inventory report: HTTP %d, want 200", response.Code)
	}
	checkPrivate := func(w *httptest.ResponseRecorder) {
		t.Helper()
		if strings.Contains(w.Body.String(), bodyMarker) || strings.Contains(w.Body.String(), maskedMarker) {
			t.Fatal("report revealed script body or masked value")
		}
	}
	checkPrivate(response)
	var doc report.Document
	if err := json.Unmarshal(response.Body.Bytes(), &doc); err != nil || doc.Type != kind || !doc.Availability.Complete || len(doc.Rows) != 2*len(defs) {
		t.Fatalf("expected one report row per active Mac and reported definition: %v", err)
	}
	find := func(deviceID string, i int) report.Row {
		t.Helper()
		for _, row := range doc.Rows {
			if row["deviceID"] == deviceID && row["definitionId"] == defs[i].DefinitionID {
				return row
			}
		}
		t.Fatalf("missing report row for fixture definition %d", i)
		return nil
	}
	for i, want := range []struct {
		state string
		value any
	}{
		{"stale", float64(0)}, {"current", false}, {"current", observedDate}, {"current", nil}, {"current", formulaMarker}, {"failed", nil},
	} {
		row := find(device, i)
		source := "script"
		if i == 0 {
			source = "unknown" // A failed attempt does not retain the last good value's source.
		}
		if row["state"] != want.state || row["value"] != want.value || row["valueType"] != defs[i].ValueType || row["source"] != source || row["masked"] != (i == 3) {
			t.Errorf("wrong typed value, masking or freshness for fixture definition %d", i)
		}
	}
	stale, failed, missing := find(device, 0), find(device, 5), find(unreported, 2)
	if stale["observedAt"] != at.Format(time.RFC3339) || stale["lastAttemptAt"] != attempt.Format(time.RFC3339) || stale["lastError"] != "timed-out" || failed["observedAt"] != nil || failed["lastError"] != "timed-out" || failed["lastAttemptAt"] != attempt.Format(time.RFC3339) {
		t.Error("report did not distinguish last good observation from failed attempt")
	}
	if missing["state"] != "no-value" || missing["valueType"] != "date-time" || missing["value"] != nil || missing["observedAt"] != nil || missing["lastAttemptAt"] != nil {
		t.Error("report did not preserve the type and absence of an unreported reading")
	}
	csvResponse := get(path+"&format=csv", &ownerCreds)
	checkPrivate(csvResponse)
	cells, err := csv.NewReader(strings.NewReader(csvResponse.Body.String())).ReadAll()
	if csvResponse.Code != http.StatusOK || err != nil || len(cells) != 2*len(defs)+1 {
		t.Fatal("expected a CSV with the same inventory rows")
	}
	valueColumn := slices.Index(cells[0], "value")
	if valueColumn < 0 || !slices.ContainsFunc(cells[1:], func(row []string) bool { return row[valueColumn] == "'"+formulaMarker }) {
		t.Error("CSV did not render formula-like text inert")
	}
	for _, tc := range []struct {
		name  string
		creds *auth.SessionCredentials
		code  int
	}{
		{"reports-only", &readerCreds, http.StatusForbidden}, {"anonymous", nil, http.StatusUnauthorized},
	} {
		for _, suffix := range []string{"", "&format=csv"} {
			w := get(path+suffix, tc.creds)
			if w.Code != tc.code || strings.Contains(w.Body.String(), device) || strings.Contains(w.Body.String(), formulaMarker) {
				t.Errorf("%s received HTTP %d or inventory instead of refusal", tc.name, w.Code)
			}
		}
	}
	for _, tc := range []struct {
		creds *auth.SessionCredentials
		want  bool
	}{{&ownerCreds, true}, {&readerCreds, false}} {
		w := get("/api/v1/reports", tc.creds)
		var metadata report.Metadata
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &metadata) != nil || slices.Contains(metadata.Types, report.Type(kind)) != tc.want {
			t.Error("report discovery must respect attribute read authority")
		}
	}
}

func TestMountedCustomAttributeInventoryReportRepairs(t *testing.T) {
	t.Parallel()
	ctx, h := t.Context(), startAPITokenHarness(t)
	owner, creds := seedReadScopeSession(ctx, t, h, authz.Owner)
	pool := h.ApplicationPool()
	attributes := customattribute.NewService(pool)
	now := time.Now().UTC().Truncate(time.Second)
	collectedAt := now.Add(-time.Hour)
	mac := seedReadScopeDevice(ctx, t, h, owner.UserID, "First Mac", collectedAt)
	other := seedReadScopeDevice(ctx, t, h, owner.UserID, "Other Mac", collectedAt)
	defs := []customattribute.Definition{
		{DefinitionID: uuid.NewString(), Name: "Private key", ValueType: "string"},
		{DefinitionID: uuid.NewString(), Name: "Config detail", ValueType: "string"},
		{DefinitionID: uuid.NewString(), Name: "Prior reading", ValueType: "string"},
	}
	if _, err := attributes.Create(ctx, owner, 0, defs); err != nil {
		t.Fatal(err)
	}
	const masked = "fixture-omitted-label-value"
	const retained = "fixture-ordinary-observation"
	// An escaped JSON row is much larger than its CSV equivalent.
	longValue := strings.Repeat("<", 170)
	observations := protocol.CustomAttributeValuesV1{
		HashRevision: "brewmdm.custom-attribute-values/v1",
		CollectedAt:  collectedAt.Format(time.RFC3339),
		Values: []protocol.CustomAttributeValueV1{
			{DefinitionID: defs[0].DefinitionID, ValueType: "string", Value: masked},
			{DefinitionID: defs[1].DefinitionID, ValueType: "string", Value: longValue},
			{DefinitionID: defs[2].DefinitionID, ValueType: "string", Value: retained},
		},
	}
	raw, err := json.Marshal(observations)
	if err != nil {
		t.Fatal(err)
	}
	for _, device := range []string{mac, other} {
		if err := attributes.Report(ctx, device, raw); err != nil {
			t.Fatal(err)
		}
	}
	defs[2].Script = &customattribute.Script{Interpreter: "zsh", Body: "fixture"}
	if _, err := attributes.Create(ctx, owner, 1, defs); err != nil {
		t.Fatal(err)
	}
	attempt := now.Add(-time.Minute)
	if err := attributes.ApplyScriptResult(ctx, mac, customattribute.ScriptResult{DefinitionID: defs[2].DefinitionID, ScriptRevision: 1, ValueType: "string", StartedAt: attempt, Failure: "timed-out"}); err != nil {
		t.Fatal(err)
	}

	sessions, err := NewReportBrowserSessions(auth.NewStore(pool), pool)
	if err != nil {
		t.Fatal(err)
	}
	const maxRows = 50
	generator, err := report.NewPostgreSQLGenerator(pool, maxRows)
	if err != nil {
		t.Fatal(err)
	}
	q := url.Values{"start": {attempt.Format(time.RFC3339)}, "end": {now.Format(time.RFC3339)}}
	path := readScopeOrigin + "/api/v1/reports/custom-attributes?" + q.Encode()
	get := func(t *testing.T, limit uint64, format string) *httptest.ResponseRecorder {
		t.Helper()
		router := chi.NewRouter()
		if err := report.MountHTTPRoutes(router, report.HTTPConfig{
			Sessions: sessions, Generator: generator, ExpectedOrigin: readScopeOrigin,
			GeneratedAt: func(*http.Request) (time.Time, error) { return now, nil },
			Limits:      report.Limits{MaximumWindowSeconds: 3600, DefaultWindowSeconds: 600, MaximumRowsPerReport: maxRows, MaximumExportBytes: limit, ScheduleCadenceMinimumSeconds: 600, DefaultScheduleCadenceSeconds: 600, MaximumRecipientsPerSchedule: 1},
		}); err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, path+"&format="+format, nil)
		addBrowserSessionCredentials(req, creds.SessionToken, creds.CSRFToken)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}
	const generous, small = 64 << 10, 1950
	full, csvFull := get(t, generous, "json"), get(t, generous, "csv")
	var doc report.Document
	if full.Code != http.StatusOK || csvFull.Code != http.StatusOK || json.Unmarshal(full.Body.Bytes(), &doc) != nil || !doc.Availability.Complete || len(doc.Rows) != 2*len(defs) {
		t.Fatal("expected a complete baseline snapshot in both formats")
	}
	find := func(t *testing.T, definitionID string) report.Row {
		t.Helper()
		for _, row := range doc.Rows {
			if row["definitionId"] == definitionID && row["deviceID"] == mac {
				return row
			}
		}
		t.Fatal("missing fixture row")
		return nil
	}
	t.Run("masking", func(t *testing.T) {
		row := find(t, defs[0].DefinitionID)
		if row["masked"] != true || row["value"] != nil || strings.Contains(full.Body.String(), masked) {
			t.Error("private-key label exposed a value in JSON")
		}
		if strings.Contains(csvFull.Body.String(), masked) || !strings.Contains(csvFull.Body.String(), "Private key") {
			t.Error("private-key label exposed a value or lost its row in CSV")
		}
		if find(t, defs[1].DefinitionID)["value"] != longValue {
			t.Error("non-sensitive observation was not preserved")
		}
	})
	t.Run("response-bytes", func(t *testing.T) {
		if full.Body.Len() <= small || csvFull.Body.Len() > small {
			t.Fatal("fixture must exceed only the JSON budget")
		}
		w := get(t, small, "json")
		if w.Code != http.StatusOK {
			t.Fatalf("byte-limited inventory: HTTP %d, want 200", w.Code)
		}
		var partial report.Document
		if w.Body.Len() > small || json.Unmarshal(w.Body.Bytes(), &partial) != nil || partial.Availability.Complete || partial.Availability.Notice == "" || len(partial.Rows) == 0 || len(partial.Rows) >= len(doc.Rows) || !reflect.DeepEqual(partial.Rows, doc.Rows[:len(partial.Rows)]) {
			t.Fatal("expected a bounded and labelled prefix of whole report rows")
		}
		// The CSV is not cut: it has every row (#4808).
		if w := get(t, small, "csv"); w.Code != http.StatusOK || w.Body.String() != csvFull.Body.String() {
			t.Fatalf("byte-limited inventory CSV: HTTP %d, want the whole snapshot", w.Code)
		}
	})
	t.Run("retained-origin", func(t *testing.T) {
		row := find(t, defs[2].DefinitionID)
		if row["source"] != "unknown" {
			t.Error("retained agent reading was attributed to the failed script")
		}
		if row["value"] != retained || row["state"] != "stale" || row["observedAt"] != collectedAt.Format(time.RFC3339) || row["lastAttemptAt"] != attempt.Format(time.RFC3339) || row["lastError"] != "timed-out" {
			t.Error("retained reading lost its value, age, or latest attempt")
		}
	})
}
