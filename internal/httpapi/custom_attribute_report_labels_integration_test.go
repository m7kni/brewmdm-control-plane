package httpapi

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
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

// A label is free text, so every separator a person can type between its words
// must give the same masking answer: JSON, CSV and the clipped preview all read
// the one decision, and it comes from the label alone.
func TestMountedCustomAttributeInventoryMasksEveryLabelForm(t *testing.T) {
	t.Parallel()
	ctx, h := t.Context(), startAPITokenHarness(t)
	owner, creds := seedReadScopeSession(ctx, t, h, authz.Owner)
	pool := h.ApplicationPool()
	attributes := customattribute.NewService(pool)
	now := time.Now().UTC().Truncate(time.Second)
	collectedAt := now.Add(-time.Hour)
	mac := seedReadScopeDevice(ctx, t, h, owner.UserID, "Labelled Mac", collectedAt)

	separators := []string{
		" ", "  ", "-", "_", ".", " - ", ". ",
		"\u2010", "\u2011", "\u2012", "\u2013", "\u2014", "\u2015", "\u2212",
		"\u00a0", "\u2007", "\u202f", "\u3000", "\u200b", "\u00ad",
	}
	type fixture struct {
		label, marker string
		sensitive     bool
	}
	var fixtures []fixture
	var defs []customattribute.Definition
	var values []protocol.CustomAttributeValueV1
	add := func(label string, sensitive bool) {
		kind := "visible"
		if sensitive {
			kind = "masked"
		}
		marker := fmt.Sprintf("fixture-%s-value-%d", kind, len(fixtures))
		id := uuid.NewString()
		fixtures = append(fixtures, fixture{label, marker, sensitive})
		defs = append(defs, customattribute.Definition{DefinitionID: id, Name: label, ValueType: "string"})
		values = append(values, protocol.CustomAttributeValueV1{DefinitionID: id, ValueType: "string", Value: marker})
	}
	for _, separator := range separators {
		add("Private"+separator+"key", true)
		add("API"+separator+"password", true)
		add("admin"+separator+"pin", true)
		add("Config"+separator+"detail", false)
	}
	add("privateKey", true)
	add("Cycle count", false)
	if _, err := attributes.Create(ctx, owner, 0, defs); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(protocol.CustomAttributeValuesV1{
		HashRevision: "brewmdm.custom-attribute-values/v1", CollectedAt: collectedAt.Format(time.RFC3339), Values: values,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := attributes.Report(ctx, mac, raw); err != nil {
		t.Fatal(err)
	}

	sessions, err := NewReportBrowserSessions(auth.NewStore(pool), pool)
	if err != nil {
		t.Fatal(err)
	}
	get := func(t *testing.T, maxRows int, format string) *httptest.ResponseRecorder {
		t.Helper()
		generator, err := report.NewPostgreSQLGenerator(pool, maxRows)
		if err != nil {
			t.Fatal(err)
		}
		router := chi.NewRouter()
		if err := report.MountHTTPRoutes(router, report.HTTPConfig{
			Sessions: sessions, Generator: generator, ExpectedOrigin: readScopeOrigin,
			GeneratedAt: func(*http.Request) (time.Time, error) { return now, nil },
			Limits:      report.Limits{MaximumWindowSeconds: 3600, DefaultWindowSeconds: 600, MaximumRowsPerReport: 400, MaximumExportBytes: 1 << 20, ScheduleCadenceMinimumSeconds: 600, DefaultScheduleCadenceSeconds: 600, MaximumRecipientsPerSchedule: 1},
		}); err != nil {
			t.Fatal(err)
		}
		q := url.Values{"start": {now.Add(-time.Minute).Format(time.RFC3339)}, "end": {now.Format(time.RFC3339)}, "format": {format}}
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, readScopeOrigin+"/api/v1/reports/custom-attributes?"+q.Encode(), nil)
		addBrowserSessionCredentials(req, creds.SessionToken, creds.CSRFToken)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}
	byLabel := map[string]fixture{}
	for _, item := range fixtures {
		byLabel[item.label] = item
	}

	full, csvFull := get(t, 400, "json"), get(t, 400, "csv")
	var doc report.Document
	if full.Code != http.StatusOK || csvFull.Code != http.StatusOK || json.Unmarshal(full.Body.Bytes(), &doc) != nil || !doc.Availability.Complete || len(doc.Rows) != len(fixtures) {
		t.Fatalf("expected a complete snapshot in both formats, got HTTP %d and %d", full.Code, csvFull.Code)
	}
	t.Run("json", func(t *testing.T) {
		seen := 0
		for _, row := range doc.Rows {
			label, _ := row["attributeName"].(string)
			item, ok := byLabel[label]
			if !ok {
				t.Fatalf("unexpected row label %q", label)
			}
			seen++
			if item.sensitive && (row["masked"] != true || row["value"] != nil) {
				t.Errorf("label %q exposed a value in JSON", label)
			}
			if !item.sensitive && (row["masked"] != false || row["value"] != item.marker) {
				t.Errorf("label %q lost its non-sensitive value in JSON", label)
			}
		}
		if seen != len(fixtures) {
			t.Errorf("JSON kept %d of %d labelled rows", seen, len(fixtures))
		}
		for _, item := range fixtures {
			if item.sensitive && strings.Contains(full.Body.String(), item.marker) {
				t.Errorf("label %q: masked value present in the JSON body", item.label)
			}
		}
	})
	t.Run("csv", func(t *testing.T) {
		cells, err := csv.NewReader(strings.NewReader(csvFull.Body.String())).ReadAll()
		if err != nil || len(cells) != len(fixtures)+1 {
			t.Fatalf("expected a CSV row per label: %v", err)
		}
		name, value := slices.Index(cells[0], "attributeName"), slices.Index(cells[0], "value")
		if name < 0 || value < 0 {
			t.Fatal("CSV lost its attribute name or value column")
		}
		for _, cell := range cells[1:] {
			item, ok := byLabel[cell[name]]
			if !ok {
				t.Fatalf("unexpected CSV label %q", cell[name])
			}
			if item.sensitive && cell[value] != "" {
				t.Errorf("label %q exposed a value in CSV", item.label)
			}
			if !item.sensitive && cell[value] != item.marker {
				t.Errorf("label %q lost its non-sensitive value in CSV", item.label)
			}
		}
		for _, item := range fixtures {
			if item.sensitive && strings.Contains(csvFull.Body.String(), item.marker) {
				t.Errorf("label %q: masked value present in the CSV body", item.label)
			}
		}
	})
	t.Run("clipped-preview", func(t *testing.T) {
		const keep = 12
		clipped := get(t, keep, "json")
		var preview report.Document
		if clipped.Code != http.StatusOK || json.Unmarshal(clipped.Body.Bytes(), &preview) != nil || preview.Availability.Complete || preview.Availability.Notice == "" || len(preview.Rows) != keep {
			t.Fatalf("expected a labelled prefix of %d rows, got HTTP %d", keep, clipped.Code)
		}
		for _, item := range fixtures {
			if item.sensitive && strings.Contains(clipped.Body.String(), item.marker) {
				t.Errorf("label %q: masked value present in the clipped preview", item.label)
			}
		}
		if w := get(t, keep, "csv"); w.Code != http.StatusOK || w.Body.String() != csvFull.Body.String() {
			t.Errorf("full export of a clipped preview: HTTP %d, want the whole snapshot", w.Code)
		}
	})
}
