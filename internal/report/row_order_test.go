package report

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// orderedReportRows are the rows of each report in the order that its source
// gives them, with names that sort differently by letter and by byte.
func orderedReportRows() map[Type][]Row {
	device := func(n int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", n) }
	rows := map[Type][]Row{
		CompliancePosture: {
			row("summary"), row("non-compliant-reason", "reason", "a"), row("non-compliant-reason", "reason", "b"),
			row("posture-rule", "rule", "agent-reporting"), row("posture-rule", "rule", "homebrew-policy-conformance"), row("posture-rule", "rule", "critical-vulnerabilities"),
			row("trend", "at", "2026-01-20T12:00:00Z", "status", "compliant"), row("trend", "at", "2026-01-20T12:00:00Z", "status", "non-compliant"),
			row("trend", "at", "2026-01-20T12:00:00.5Z", "status", "compliant"), row("trend", "at", "2026-01-20T12:00:01Z", "status", "compliant"),
		},
		SoftwareInventory: {
			row("package-version", "packageKind", "cask", "package", "b/c/z", "version", "1"),
			row("package-version", "packageKind", "formula", "package", "a/b/z", "version", ""), row("package-version", "packageKind", "formula", "package", "a/b/z", "version", "1.0"),
			row("package-version", "packageKind", "formula", "package", "a/b/z", "version", "1.0-1"), row("package-version", "packageKind", "formula", "package", "a/b-c/a", "version", "1"),
		},
		PolicyViolations: {
			row("required-absent", "deviceID", device(1), "packageKind", "formula", "package", "a/b/z"), row("required-absent", "deviceID", device(1), "packageKind", "cask", "package", "a/b/a"),
			row("present-not-allowed", "deviceID", device(1), "packageKind", "cask", "package", "a/b/z"), row("present-not-allowed", "deviceID", device(1), "packageKind", "formula", "package", "a/b/a"),
			row("required-absent", "deviceID", device(2), "packageKind", "formula", "package", "a/b/a"), row("present-not-allowed", "deviceID", device(3), "packageKind", "cask", "package", "a/b/a"),
			row("required-absent-aggregate", "packageKind", "cask", "package", "a/b/a"), row("required-absent-aggregate", "packageKind", "formula", "package", "a/b/z"),
			row("present-not-allowed-aggregate", "packageKind", "cask", "package", "a/b/a"),
		},
		OperationOutcomes: {
			row("package-outcome", "packageKind", "cask", "package", "a/b/Z", "outcome", "failed"), row("package-outcome", "packageKind", "cask", "package", "a/b/a", "outcome", "failed"),
			row("package-outcome", "packageKind", "cask", "package", "a/b/a", "outcome", "succeeded"), row("package-outcome", "packageKind", "formula", "package", "a/b/a", "outcome", "failed"),
			row("target-outcome", "targetID", device(1), "outcome", "failed"), row("target-outcome", "targetID", device(1), "outcome", "succeeded"), row("target-outcome", "targetID", device(2), "outcome", "expired"),
		},
		EndpointUpdateVariants: {
			row("endpoint-update-variant", "endpointUpdateVariant", "production", "deviceName", "Zed", "deviceID", device(9)), row("endpoint-update-variant", "endpointUpdateVariant", "production", "deviceName", "a", "deviceID", device(3)),
			row("endpoint-update-variant", "endpointUpdateVariant", "production", "deviceName", "a", "deviceID", device(4)), row("endpoint-update-variant", "endpointUpdateVariant", "production", "deviceName", "a b", "deviceID", device(1)),
			row("endpoint-update-variant", "endpointUpdateVariant", "production", "deviceName", "é", "deviceID", device(2)), row("endpoint-update-variant", "endpointUpdateVariant", "test", "deviceName", "a", "deviceID", device(5)),
		},
		PatchCompliance: {
			row("coverage"), row("fleet"), row("severity", "severity", "critical"), row("severity", "severity", "high"), row("severity", "severity", "low"),
			row("group", "groupName", "alpha", "groupID", device(2)), row("group", "groupName", "Beta", "groupID", device(1)), row("group", "groupName", "beta", "groupID", device(3)),
			row("package", "packageKind", "cask", "package", "a/b/z"), row("package", "packageKind", "formula", "package", "a/b/a"),
			row("overdue-finding", "deadlineAt", "2026-01-01T00:00:00Z", "deviceName", "b", "deviceID", device(1), "package", "p", "packageKind", "formula", "advisoryID", "A"),
			row("overdue-finding", "deadlineAt", "2026-01-02T00:00:00Z", "deviceName", "a", "deviceID", device(2), "package", "p", "packageKind", "formula", "advisoryID", "A"),
			row("overdue-finding", "deadlineAt", "2026-01-02T00:00:00Z", "deviceName", "a", "deviceID", device(2), "package", "p", "packageKind", "formula", "advisoryID", "B"),
			row("overdue-finding", "deadlineAt", nil, "deviceName", "a", "deviceID", device(2), "package", "p", "packageKind", "formula", "advisoryID", "C"),
		},
		TitlePatch: {
			row("title", "title", "Zed", "titleId", device(1)), row("assigned-mac", "title", "Zed", "titleId", device(1), "enrolmentId", device(1)), row("assigned-mac", "title", "Zed", "titleId", device(1), "enrolmentId", device(2)),
			row("title", "title", "app", "titleId", device(2)), row("assigned-mac", "title", "app", "titleId", device(2), "enrolmentId", device(1)), row("title", "title", "app", "titleId", device(3)),
			row("brew-package", "packageKind", "cask", "package", "z/z/a"), row("brew-package", "packageKind", "formula", "package", "z/z/a"), row("brew-package", "packageKind", "formula", "package", "a/a/b"),
			row("ios-app", "bundleId", "com.Example"), row("ios-app", "bundleId", "com.example"), row("ios-app-device", "bundleId", "com.example", "enrolmentId", device(1)), row("ios-app-device", "bundleId", "com.example", "enrolmentId", device(2)),
		},
		CustomAttributes: {
			row("custom-attribute", "deviceID", device(1), "definitionId", device(8)), row("custom-attribute", "deviceID", device(1), "definitionId", device(9)),
			row("custom-attribute", "deviceID", device(2), "definitionId", device(8)), row("custom-attribute", "deviceID", device(3), "definitionId", device(8)),
		},
	}
	return rows
}

// Rows can go and come between two requests, for every report and wherever its
// first page ends. The pages then have every row that was there for both, once.
func TestReportPagesContinueAfterTheLastRowSentWhateverChanged(t *testing.T) {
	t.Parallel()
	reports := orderedReportRows()
	if len(reports) != len(Types) {
		t.Fatalf("%d of %d reports have rows here", len(reports), len(Types))
	}
	page := func(kind Type, rows []Row, cursor string, size int) ([]string, string) {
		t.Helper()
		from := pageCursor{scope: 1, generatedAt: time.Unix(0, 0).UTC()}
		if cursor != "" {
			var ok bool
			if from, ok = decodePageCursor(cursor, 1); !ok {
				t.Fatalf("%s: the cursor was refused", kind)
			}
		}
		raw, err := encodePage(Document{Type: kind}, sliceRows(rows), from, PageBounds{Rows: size, Bytes: 1 << 20})
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		var answer decodedPage
		if err := json.Unmarshal(raw, &answer); err != nil {
			t.Fatal(err)
		}
		return rowText(answer.Rows), answer.NextCursor
	}
	for kind, all := range reports {
		whole, _ := page(kind, all, "", len(all))
		for sent := 1; sent < len(all); sent++ {
			for name, test := range map[string]struct{ before, after func(index int) bool }{
				"nothing changed":              {},
				"all rows sent are gone":       {after: func(index int) bool { return index >= sent }},
				"the last row sent is gone":    {after: func(index int) bool { return index != sent-1 }},
				"every second row sent":        {after: func(index int) bool { return index >= sent || index%2 == 0 }},
				"new rows before the last one": {before: func(index int) bool { return index >= sent-1 || index%2 == 0 }},
				"new rows and all sent gone":   {before: func(index int) bool { return index%2 == 0 }, after: func(index int) bool { return index%2 == 1 || index >= sent }},
			} {
				keep := func(in func(int) bool) []Row {
					var rows []Row
					for index, item := range all {
						if in == nil || in(index) {
							rows = append(rows, item)
						}
					}
					return rows
				}
				before, after := keep(test.before), keep(test.after)
				size := min(sent, len(before)-1)
				if size < 1 {
					continue
				}
				got, cursor := page(kind, before, "", size)
				last := slices.Index(whole, got[len(got)-1])
				rest, next := page(kind, after, cursor, len(all))
				if next != "" {
					t.Fatalf("%s: the last page has a cursor", kind)
				}
				var want []string
				for index, text := range whole {
					if index > last && (test.after == nil || test.after(index)) {
						want = append(want, text)
					}
				}
				if !slices.Equal(rest, want) {
					t.Errorf("%s, %s, first page of %d rows: the next page has\n%v\nwant\n%v", kind, name, size, rest, want)
				}
			}
		}
	}
}

// A page that would lose rows is an error, not a short report.
func TestReportPageRefusesRowsOutOfOrder(t *testing.T) {
	t.Parallel()
	for kind, rows := range orderedReportRows() {
		rows = slices.Clone(rows)
		slices.Reverse(rows)
		if _, err := encodePage(Document{Type: kind}, sliceRows(rows), pageCursor{}, PageBounds{Rows: 100, Bytes: 1 << 20}); err == nil {
			t.Errorf("%s: a page of reversed rows was answered", kind)
		}
	}
}

// Package names and versions can be longer than a cursor. Rows that share all
// that a cursor holds of them must still all come, and the pages must end.
func TestReportPagesMoveOnThroughRowsWithALongCommonStart(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("v", maximumCursorKey+100)
	version := func(version string) Row {
		return Row{"kind": "package-version", "packageKind": "formula", "package": "homebrew/core/tool", "version": version}
	}
	rows := []Row{version("1"), version(long + "a"), version(long + "b"), version(long + "c"), version(long + "d"), version(long + "e"), version("w")}
	read := func(rows []Row, cursor string, size int) ([]string, string) {
		t.Helper()
		from := pageCursor{scope: 1, generatedAt: time.Unix(0, 0).UTC()}
		if cursor != "" {
			var ok bool
			if from, ok = decodePageCursor(cursor, 1); !ok {
				t.Fatal("the cursor was refused")
			}
		}
		raw, err := encodePage(Document{Type: SoftwareInventory}, sliceRows(rows), from, PageBounds{Rows: size, Bytes: 1 << 20})
		if err != nil {
			t.Fatal(err)
		}
		var answer decodedPage
		if err := json.Unmarshal(raw, &answer); err != nil {
			t.Fatal(err)
		}
		if answer.NextCursor != "" && answer.NextCursor == cursor {
			t.Fatal("the page answered the cursor that it was given")
		}
		return rowText(answer.Rows), answer.NextCursor
	}
	whole, _ := read(rows, "", len(rows))
	for size := 1; size < len(rows); size++ {
		var got []string
		for cursor, pages := "", 0; pages == 0 || cursor != ""; pages++ {
			if pages > len(rows) {
				t.Fatalf("pages of %d rows do not end", size)
			}
			var page []string
			page, cursor = read(rows, cursor, size)
			got = append(got, page...)
		}
		if !slices.Equal(got, whole) {
			t.Errorf("pages of %d rows gave %d rows, want %d once each", size, len(got), len(whole))
		}
	}
	// The row that the cursor names is gone: rows of the run come again, and
	// every row that was not sent comes.
	_, cursor := read(rows, "", 3)
	left := slices.Delete(slices.Clone(rows), 2, 3)
	var rest []string
	for pages := 0; pages == 0 || cursor != ""; pages++ {
		if pages > len(rows) {
			t.Fatal("the pages do not end after the named row went")
		}
		var page []string
		page, cursor = read(left, cursor, 2)
		rest = append(rest, page...)
	}
	if want := append([]string{whole[1]}, whole[3:]...); !slices.Equal(rest, want) {
		t.Errorf("after the named row went, the pages gave %d rows, want %d", len(rest), len(want))
	}
}
