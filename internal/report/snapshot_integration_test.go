package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

type decodedPage struct {
	GeneratedAt time.Time         `json:"generatedAt"`
	Rows        []json.RawMessage `json:"rows"`
	NextCursor  string            `json:"nextCursor"`
}

func readPage(t *testing.T, generator *PostgreSQLGenerator, input Inputs, cursor string, bounds PageBounds) decodedPage {
	t.Helper()
	raw, err := generator.Page(t.Context(), input, cursor, bounds)
	if err != nil {
		t.Fatalf("page of %s: %v", input.Type, err)
	}
	var page decodedPage
	if err := json.Unmarshal(raw, &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Rows) > bounds.Rows || len(page.Rows) > 1 && uint64(len(raw)) > bounds.Bytes {
		t.Fatalf("page of %s has %d rows in %d bytes, over %+v", input.Type, len(page.Rows), len(raw), bounds)
	}
	return page
}

func rowText(rows []json.RawMessage) []string {
	text := make([]string, len(rows))
	for i, item := range rows {
		text[i] = string(item)
	}
	return text
}

// #4808 AC2: a report larger than a page or an export limit answers in pages
// that join to the whole report, and its CSV has every row.
func TestReportsOverTheLimitsAnswerInPagesAndExportWhole(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	harness := startReportSchema(t)
	at := time.Date(2026, time.January, 20, 12, 0, 0, 0, time.UTC)
	seedFleetScale(ctx, t, harness, 3, at)
	whole, err := NewPostgreSQLGenerator(harness.ApplicationPool(), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	limited, err := NewPostgreSQLGenerator(harness.ApplicationPool(), 7)
	if err != nil {
		t.Fatal(err)
	}
	wide := PageBounds{Rows: 1 << 20, Bytes: 1 << 30}
	for _, kind := range []Type{PolicyViolations, PatchCompliance, EndpointUpdateVariants, SoftwareInventory, CompliancePosture, TitlePatch} {
		t.Run(string(kind), func(t *testing.T) {
			input := Inputs{Type: kind, Window: Window{Start: at.Add(-20 * day), End: at}, GeneratedAt: at}
			document, err := whole.Generate(ctx, input)
			if err != nil {
				t.Fatal(err)
			}
			want, err := json.Marshal(document)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := whole.Page(ctx, input, "", wide); err != nil || !bytes.Equal(got, want) {
				t.Fatalf("a report within the limits changed: %v", err)
			}
			for index := 1; index < len(document.Rows); index++ {
				if rowSortKey(document.Rows[index-1]) >= rowSortKey(document.Rows[index]) {
					t.Fatalf("rows %d and %d are not in key order: %v, %v", index-1, index, document.Rows[index-1], document.Rows[index])
				}
			}
			rows := rowText(readPage(t, whole, input, "", wide).Rows)
			for name, bounds := range map[string]PageBounds{"rows": {Rows: 2, Bytes: 1 << 30}, "bytes": {Rows: 1 << 20, Bytes: 2000}} {
				later := input
				var got []string
				for cursor, pages := "", 0; ; pages++ {
					page := readPage(t, whole, later, cursor, bounds)
					if !page.GeneratedAt.Equal(at) || len(page.Rows) == 0 || pages > len(rows) {
						t.Fatalf("%s: page %d has %d rows, generated at %s", name, pages, len(page.Rows), page.GeneratedAt)
					}
					got = append(got, rowText(page.Rows)...)
					if cursor = page.NextCursor; cursor == "" {
						break
					}
					later.GeneratedAt = later.GeneratedAt.Add(time.Minute)
				}
				if !slices.Equal(got, rows) {
					t.Fatalf("%s: pages join to %d rows, want the %d of the whole report in order", name, len(got), len(rows))
				}
			}
			sheet, err := documentCSV(document)
			if err != nil {
				t.Fatal(err)
			}
			export, err := limited.ExportCSV(ctx, input)
			if err != nil {
				t.Fatal(err)
			}
			var got bytes.Buffer
			if _, err := export.WriteTo(&got); err != nil || !bytes.Equal(got.Bytes(), sheet) || export.Size() != int64(len(sheet)) {
				t.Fatalf("CSV has %d bytes (size %d), want %d: %v", got.Len(), export.Size(), len(sheet), err)
			}
		})
	}

	input := Inputs{Type: PolicyViolations, Window: Window{Start: at.Add(-time.Hour), End: at}, GeneratedAt: at}
	next := readPage(t, whole, input, "", PageBounds{Rows: 2, Bytes: 1 << 30}).NextCursor
	for name, change := range map[string]func(*Inputs, *string){
		"another report":  func(input *Inputs, _ *string) { input.Type = SoftwareInventory },
		"another window":  func(input *Inputs, _ *string) { input.Window.Start = input.Window.Start.Add(time.Second) },
		"a later clock":   func(input *Inputs, _ *string) { input.GeneratedAt = input.GeneratedAt.Add(-time.Second) },
		"a cut cursor":    func(_ *Inputs, cursor *string) { *cursor = (*cursor)[:len(*cursor)-2] },
		"no cursor bytes": func(_ *Inputs, cursor *string) { *cursor = "!" },
	} {
		changed, cursor := input, next
		change(&changed, &cursor)
		if _, err := whole.Page(ctx, changed, cursor, wide); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("cursor with %s: %v, want invalid input", name, err)
		}
	}
}

// A Mac that reports between two pages moves the rows. The next page still
// starts where the last one ended, also when the rows sent are gone.
func TestReportPagesLoseNoRowWhenTheFleetChangesBetweenThem(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	harness := startReportSchema(t)
	at := time.Date(2026, time.January, 20, 12, 0, 0, 0, time.UTC)
	seedFleetScale(ctx, t, harness, 5, at)
	generator, err := NewPostgreSQLGenerator(harness.ApplicationPool(), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	wide := PageBounds{Rows: 1 << 20, Bytes: 1 << 30}
	// Every Mac on the first page of five goes before the second one.
	macs := Inputs{Type: EndpointUpdateVariants, Window: Window{Start: at.Add(-time.Hour), End: at}, GeneratedAt: at}
	start := readPage(t, generator, macs, "", PageBounds{Rows: 2, Bytes: 1 << 30})
	for _, raw := range start.Rows {
		var sent struct{ DeviceID string }
		if err := json.Unmarshal(raw, &sent); err != nil {
			t.Fatal(err)
		}
		if _, err := harness.MigrationPool().Exec(ctx, `UPDATE managed_endpoints SET status = 'revoked' WHERE id = $1::uuid`, sent.DeviceID); err != nil {
			t.Fatal(err)
		}
	}
	left := rowText(readPage(t, generator, macs, "", wide).Rows)
	if rest := rowText(readPage(t, generator, macs, start.NextCursor, wide).Rows); len(left) != 3 || !slices.Equal(rest, left) {
		t.Fatalf("after both Macs of the first page went, the second has %v, want %v", rest, left)
	}

	input := Inputs{Type: PolicyViolations, Window: Window{Start: at.Add(-time.Hour), End: at}, GeneratedAt: at}
	first := readPage(t, generator, input, "", PageBounds{Rows: 40, Bytes: 1 << 30})
	removed := 0
	for index := range first.Rows { // Every row sent.
		var gone struct{ Kind, DeviceID, PackageKind, Package string }
		if err := json.Unmarshal(first.Rows[index], &gone); err != nil {
			t.Fatal(err)
		}
		if gone.Kind != "present-not-allowed" {
			continue // A missing package cannot go in the same way.
		}
		removed++
		if tag, err := harness.MigrationPool().Exec(ctx, `DELETE FROM device_homebrew_inventory_current_packages WHERE device_id = $1::uuid AND kind = $2 AND tap_key || '/' || token = $3`, gone.DeviceID, gone.PackageKind, gone.Package); err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("remove a package: %v", err)
		}
	}
	if removed < 20 {
		t.Fatalf("the fixture's first page has %d rows to remove", removed)
	}
	got := append(rowText(first.Rows), rowText(readPage(t, generator, input, first.NextCursor, wide).Rows)...)
	for _, want := range rowText(readPage(t, generator, input, "", wide).Rows) {
		if !slices.Contains(got, want) {
			t.Fatalf("the pages lost %s", want)
		}
	}
	slices.Sort(got)
	if len(slices.Compact(slices.Clone(got))) != len(got) {
		t.Fatal("a row came twice")
	}
}

// #4808 AC2: a scheduled digest over the row maximum keeps its counts.
func TestDigestReportOverTheRowMaximumKeepsItsCounts(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	harness := startReportSchema(t)
	seedReportState(ctx, t, harness)
	at := time.Date(2026, time.January, 20, 12, 0, 0, 0, time.UTC)
	headline := func(kind Type, maximum int) (Document, string) {
		t.Helper()
		generator, err := NewPostgreSQLGenerator(harness.ApplicationPool(), maximum)
		if err != nil {
			t.Fatal(err)
		}
		document, err := generator.Generate(ctx, Inputs{Type: kind, Window: Window{Start: at.Add(-time.Hour), End: at.Add(time.Hour)}, GeneratedAt: at})
		if err != nil {
			t.Fatal(err)
		}
		stored, err := json.Marshal([]Document{document})
		if err != nil {
			t.Fatal(err)
		}
		text, err := digestHeadlines(string(stored))
		if err != nil {
			t.Fatal(err)
		}
		return document, text
	}
	for kind, maximum := range map[Type]int{PolicyViolations: 3, OperationOutcomes: 1} {
		whole, want := headline(kind, 100)
		short, got := headline(kind, maximum)
		if whole.RowsOmitted || !short.RowsOmitted || len(short.Rows) == 0 || len(short.Rows) > maximum || got != want || strings.Contains(got, "unavailable") {
			t.Errorf("%s over the maximum: omitted=%t rows=%d headline %q, want %q", kind, short.RowsOmitted, len(short.Rows), got, want)
		}
	}
	// Part of the counts would give a wrong total.
	if short, got := headline(EndpointUpdateVariants, 1); !short.RowsOmitted || !strings.Contains(got, "Headline counts unavailable.") {
		t.Errorf("a report whose counts are over the maximum: %q", got)
	}
}
