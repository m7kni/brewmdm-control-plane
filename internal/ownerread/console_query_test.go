package ownerread

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

func TestConsoleListCursorsFitRouteBoundWithMaximumSearch(t *testing.T) {
	const cursorUTF8Bytes = 4096
	search := strings.Repeat("x", cursorUTF8Bytes)
	deviceID := "11111111-1111-4111-8111-111111111111"

	t.Run("Fleet", func(t *testing.T) {
		query, err := normalizeDeviceListQuery(ListQuery{Search: search, Sort: "name", Direction: "asc"})
		if err != nil {
			t.Fatal(err)
		}
		cursor := encodeBoundListCursor(boundListCursor{Key: "Mac", ID: deviceID, Evaluation: testLivenessEvaluation()}, query, fleetConsoleView, testLivenessSigningKey())
		if len(cursor) > cursorUTF8Bytes {
			t.Fatalf("cursor bytes = %d, want at most %d", len(cursor), cursorUTF8Bytes)
		}
		if _, err := parseBoundListCursor(cursor, query, fleetConsoleView); err != nil {
			t.Fatalf("parse cursor: %v", err)
		}
	})

	t.Run("Fleet depth", func(t *testing.T) {
		query, _, err := normalizeDepthCursorForResource("inventory", "device:"+deviceID, DepthQuery{Search: search, Sort: "identity", Direction: "asc"})
		if err != nil {
			t.Fatal(err)
		}
		cursor := encodeDepthCursor("inventory", "device:"+deviceID, query, "hello", "formula", "homebrew/core", "hello", "", "", deviceID, "false", "true")
		if len(cursor) > cursorUTF8Bytes {
			t.Fatalf("cursor bytes = %d, want at most %d", len(cursor), cursorUTF8Bytes)
		}
		continued := query
		continued.Cursor = cursor
		if _, _, err := normalizeDepthCursorForResource("inventory", "device:"+deviceID, continued); err != nil {
			t.Fatalf("parse cursor: %v", err)
		}
	})
}

func TestScopedFleetCursorSignatureCommitsToViewAndControls(t *testing.T) {
	cursor := boundListCursor{
		Key: testLivenessEvaluation().EvaluatedAt.Format(time.RFC3339Nano),
		ID:  "11111111-1111-4111-8111-111111111111", Evaluation: testLivenessEvaluation(),
	}
	signature := func(view fleetCursorView, direction string) string {
		t.Helper()
		query, err := normalizeDeviceListQuery(ListQuery{Sort: "createdAt", Direction: direction})
		if err != nil {
			t.Fatal(err)
		}
		encoded := encodeBoundListCursor(cursor, query, view, testLivenessSigningKey())
		parsed, err := parseBoundListCursor(encoded, query, view)
		if err != nil {
			t.Fatal(err)
		}
		return parsed.EvaluationSignature
	}
	scoped := signature(fleetScopedView, "asc")
	if scoped == signature(fleetConsoleView, "asc") {
		t.Error("scoped and console signatures must commit to different views")
	}
	if scoped == signature(fleetScopedView, "desc") {
		t.Error("scoped signature must commit to the normalized query fingerprint")
	}
}

func testLivenessSigningKey() []byte {
	return []byte("0123456789abcdef0123456789abcdef")
}

func testLivenessEvaluation() LivenessEvaluation {
	evaluatedAt := time.Date(2026, time.August, 9, 1, 2, 3, 0, time.UTC)
	return LivenessEvaluation{PolicyRevision: 1, EvaluatedAt: evaluatedAt, StaleCutoff: evaluatedAt.Add(-7 * 24 * time.Hour)}
}

func TestDepthListCursorsBindNormalizedControlsAndRejectUnclosedGrammar(t *testing.T) {
	deviceA := "11111111-1111-4111-8111-111111111111"
	deviceB := "22222222-2222-4222-8222-222222222222"
	packageHello := "package:formula:homebrew/core/hello"
	packageJQ := "package:formula:homebrew/core/jq"
	query, cursor, err := normalizeDepthCursorForResource("package-events", packageHello, DepthQuery{
		Search: "hello", Sort: "deviceName", Direction: "asc", Filters: map[string]string{"changeKind": "added"},
	})
	if err != nil || len(cursor.Keys) != 0 || query.Sort != "deviceName" || query.Direction != "asc" {
		t.Fatalf("normalize initial query = %#v, %#v, %v", query, cursor, err)
	}
	next := encodeDepthCursor("package-events", packageHello, query, "Mac", deviceA, deviceB)
	page, cursor, err := normalizeDepthCursorForResource("package-events", packageHello, DepthQuery{
		Search: "hello", Sort: "deviceName", Direction: "asc", Cursor: next, Filters: map[string]string{"changeKind": "added"},
	})
	if err != nil || len(cursor.Keys) != 3 || page.Cursor != "" {
		t.Fatalf("normalize bound cursor = %#v, %#v, %v", page, cursor, err)
	}
	if _, _, err := normalizeDepthCursorForResource("package-events", packageHello, DepthQuery{Search: "other", Sort: "deviceName", Direction: "asc", Cursor: next, Filters: map[string]string{"changeKind": "added"}}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("mismatched bound cursor error = %v, want invalid input", err)
	}
	if _, _, err := normalizeDepthCursorForResource("package-events", packageJQ, DepthQuery{Search: "hello", Sort: "deviceName", Direction: "asc", Cursor: next, Filters: map[string]string{"changeKind": "added"}}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("package-transplanted cursor error = %v, want invalid input", err)
	}
	deviceCursor := encodeDepthCursor("inventory", "device:"+deviceA, DepthQuery{Sort: "identity", Direction: "asc", Filters: map[string]string{}}, "hello", "formula", "homebrew/core", "hello")
	if _, _, err := normalizeDepthCursorForResource("inventory", "device:"+deviceB, DepthQuery{Sort: "identity", Direction: "asc", Cursor: deviceCursor, Filters: map[string]string{}}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("device-transplanted cursor error = %v, want invalid input", err)
	}
	if _, _, err := normalizeDepthCursor("package-events", DepthQuery{Search: "hello", Sort: "deviceName", Direction: "asc", Cursor: base64URL(`{"surface":"package-events","offset":999999,"search":"hello","sort":"deviceName","direction":"asc","filters":{"changeKind":"added"}}`), Filters: map[string]string{"changeKind": "added"}}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("legacy offset cursor error = %v, want invalid input", err)
	}
	if _, err := NormalizeDepthQuery("timeline", DepthQuery{Sort: "kind", Direction: "asc", Filters: map[string]string{}}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("unknown sort error = %v, want invalid input", err)
	}
	if _, err := NormalizeDepthQuery("inventory", DepthQuery{Filters: map[string]string{"outdated": "yes"}}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid filter error = %v, want invalid input", err)
	}
}

func TestEscapeILIKETreatsWildcardsAndEscapeCharacterAsLiterals(t *testing.T) {
	if got, want := escapeILIKE(`name_%\tail`), `name\_\%\\tail`; got != want {
		t.Fatalf("escapeILIKE() = %q, want %q", got, want)
	}
}

func TestFleetListRejectsMutableSortCoordinates(t *testing.T) {
	for _, sort := range []string{"status", "ring", "liveness"} {
		if _, err := normalizeDeviceListQuery(ListQuery{Sort: sort, Direction: "asc"}); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("mutable Fleet sort %q error = %v, want invalid input", sort, err)
		}
	}
}

func TestFleetListAcceptsOnlyClosedActiveLivenessFilters(t *testing.T) {
	for _, value := range []string{"current", "stale", "never-seen"} {
		query, err := normalizeDeviceListQuery(ListQuery{Filters: map[string]string{"liveness": value}})
		if err != nil || query.Filters["liveness"] != value {
			t.Fatalf("normalize liveness %q = %#v, %v", value, query, err)
		}
	}
	for _, value := range []string{"active", "retired", "unknown", "never_seen"} {
		if _, err := normalizeDeviceListQuery(ListQuery{Filters: map[string]string{"liveness": value}}); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("invalid liveness %q error = %v, want invalid input", value, err)
		}
	}
}

func TestFleetListAcceptsOnlyClosedDashboardFilters(t *testing.T) {
	for _, key := range []string{"agentReleaseMismatch", "policyDeviation"} {
		query, err := normalizeDeviceListQuery(ListQuery{Filters: map[string]string{key: "true"}})
		if err != nil || query.Filters[key] != "true" {
			t.Fatalf("normalize %s=true = %#v, %v", key, query, err)
		}
		for _, value := range []string{"false", "unknown"} {
			if _, err := normalizeDeviceListQuery(ListQuery{Filters: map[string]string{key: value}}); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("invalid %s=%s error = %v, want invalid input", key, value, err)
			}
		}
	}
}

func TestFleetListAcceptsOnlyClosedRetirementFilters(t *testing.T) {
	for _, value := range []string{"true", "false"} {
		query, err := normalizeDeviceListQuery(ListQuery{Filters: map[string]string{"retired": value}})
		if err != nil || query.Filters["retired"] != value {
			t.Fatalf("normalize retired=%s = %#v, %v", value, query, err)
		}
	}
	if _, err := normalizeDeviceListQuery(ListQuery{Filters: map[string]string{"retired": "unknown"}}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid retired filter error = %v, want invalid input", err)
	}
}

func TestFleetListAcceptsOnlyClosedVulnerabilityDrillThrough(t *testing.T) {
	query, err := normalizeDeviceListQuery(ListQuery{Filters: map[string]string{
		"vulnerabilityKind":       "formula",
		"vulnerabilityIdentity":   "homebrew/core/curl",
		"vulnerabilityAdvisoryId": "OSV-TEST",
	}})
	if err != nil || query.Filters["vulnerabilityIdentity"] != "homebrew/core/curl" {
		t.Fatalf("normalize vulnerability drill-through = %#v, %v", query, err)
	}
	for _, filters := range []map[string]string{
		{"vulnerabilityKind": "formula"},
		{"vulnerabilityIdentity": "homebrew/core/curl"},
		{"vulnerabilityAdvisoryId": "OSV-TEST"},
		{"vulnerabilityKind": "cask", "vulnerabilityIdentity": "homebrew/cask/example"},
	} {
		if _, err := normalizeDeviceListQuery(ListQuery{Filters: filters}); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("invalid vulnerability filters %#v error = %v, want invalid input", filters, err)
		}
	}
}

func TestConsoleListQueriesRejectNULTextBeforeDatabaseUse(t *testing.T) {
	if _, err := normalizeDeviceListQuery(ListQuery{Search: "Mac\x00name"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("Fleet NUL search error = %v, want invalid input", err)
	}
	if _, err := normalizeDeviceListQuery(ListQuery{Filters: map[string]string{"placement": "lab\x00west"}}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("Fleet NUL placement error = %v, want invalid input", err)
	}
	if _, _, err := normalizeDepthQuery("inventory", DepthQuery{Search: "package\x00name"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("depth NUL search error = %v, want invalid input", err)
	}
}

func TestFleetListFiltersAreClosedAndNameTheirAuthority(t *testing.T) {
	valid := map[string]string{"osVersion": "15.2", "supervised": "false", "enrolmentType": "device", "user": "ada", "group": "11111111-1111-4111-8111-111111111111"}
	for key, value := range valid {
		if _, err := normalizeDeviceListQuery(ListQuery{Filters: map[string]string{key: value}}); err != nil {
			t.Fatalf("%s=%q: %v", key, value, err)
		}
	}
	for key, value := range map[string]string{"supervised": "maybe", "enrolmentType": "user", "group": "not-a-uuid", "osVersion": "a\x00b"} {
		if _, err := normalizeDeviceListQuery(ListQuery{Filters: map[string]string{key: value}}); err == nil {
			t.Fatalf("%s=%q accepted", key, value)
		}
	}
	reads := deviceFilterReads(map[string]string{"user": "ada", "group": valid["group"], "osVersion": "15"})
	if len(reads) != 2 || reads[0] != authz.FleetMetadataRead || reads[1] != authz.DeviceGroupsRead {
		t.Fatalf("filter reads = %v", reads)
	}
}

func TestFleetListSortsByLastSeenWithATimestampKeyset(t *testing.T) {
	for _, direction := range []string{"asc", "desc"} {
		query, err := normalizeDeviceListQuery(ListQuery{Sort: "lastSeenAt", Direction: direction})
		if err != nil {
			t.Fatalf("%s: %v", direction, err)
		}
		order, err := deviceOrderClause(query.Sort, query.Direction)
		if err != nil || !strings.HasPrefix(order, "endpoint.last_seen_at ") {
			t.Fatalf("%s order = %q, %v", direction, order, err)
		}
		seen := time.Date(2026, 12, 1, 10, 0, 0, 123456000, time.UTC)
		id := "11111111-1111-4111-8111-111111111111"
		cursor := deviceListCursorFromItem(query.Sort, Device{ID: id, LastSeenAt: seen})
		if !validDeviceCursorKey(query.Sort, cursor) {
			t.Fatalf("%s cursor key %q rejected", direction, cursor.Key)
		}
		keyset, args := deviceKeyset(query, cursor)
		if !strings.Contains(keyset, "endpoint.last_seen_at, endpoint.id") || !strings.Contains(keyset, "timestamptz") || len(args) != 3 || args[0] != cursor.Key {
			t.Fatalf("%s keyset = %q %v", direction, keyset, args)
		}
	}
}

func TestDeviceListAcceptsTheDerivedSortsAndBindsTheirCursors(t *testing.T) {
	for _, sort := range []string{"platform", "osVersion", "compliance"} {
		query, err := normalizeDeviceListQuery(ListQuery{Sort: sort, Direction: "asc"})
		if err != nil {
			t.Fatalf("%s: %v", sort, err)
		}
		order, err := deviceOrderClause(sort, "desc")
		if err != nil || !strings.Contains(strings.ToLower(order), "endpoint.id desc") {
			t.Fatalf("%s order = %q, %v", sort, order, err)
		}
		cursors := []boundListCursor{{Key: "1", ID: "11111111-1111-4111-8111-111111111111", Evaluation: testLivenessEvaluation()}}
		if sort != "platform" {
			// Only the derived keys can be missing; every endpoint has a platform.
			cursors = append(cursors, boundListCursor{Null: true, ID: "11111111-1111-4111-8111-111111111111", Evaluation: testLivenessEvaluation()})
		}
		for _, cursor := range cursors {
			encoded := encodeBoundListCursor(cursor, query, fleetConsoleView, testLivenessSigningKey())
			if _, err := parseBoundListCursor(encoded, query, fleetConsoleView); err != nil {
				t.Fatalf("%s cursor %+v: %v", sort, cursor, err)
			}
		}
	}
	if _, err := normalizeDeviceListQuery(ListQuery{Sort: "bogus", Direction: "asc"}); err == nil {
		t.Fatal("an unknown sort was accepted")
	}
}
