package availabilityindex

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"
)

var builtAt = time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)

func testLimits(t testing.TB) Limits {
	t.Helper()
	limits, err := LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	return limits
}

func sampleEntries() []Entry {
	return []Entry{
		{Kind: KindFormula, Identity: "wget", KnownMask: 0xf, BottleMask: 0x7},
		{Kind: KindCask, Identity: "firefox", KnownMask: 0xf, BottleMask: 0x3, HardRefusedMask: 0xc},
		{Kind: KindFormula, Identity: "git", KnownMask: 0x3, BottleMask: 0x3},
		{Kind: KindCask, Identity: "tap/name/thing@2", KnownMask: 0x1},
	}
}

func sampleSource() Source {
	return Source{BuiltAt: builtAt, SourceAsOf: builtAt.Add(-24 * time.Hour), GeneratorVersion: "test-1", Entries: sampleEntries()}
}

func samplePayload(t testing.TB) []byte {
	t.Helper()
	payload, err := Encode(sampleSource(), testLimits(t))
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

// forge builds a payload whose manifest is consistent with an arbitrary entry section, so a
// test reaches the entry-level validation rather than the digest check.
func forge(t testing.TB, section string, count int) []byte {
	t.Helper()
	sum := sha256.Sum256([]byte(section))
	line, err := encodeManifest(Manifest{BuiltAt: builtAt, SourceAsOf: builtAt, GeneratorVersion: "test-1",
		EntryCount: count, EntryBytes: len(section), EntrySHA256: hex.EncodeToString(sum[:])})
	if err != nil {
		t.Fatal(err)
	}
	return append(line, section...)
}

func TestEncodeIsCanonicalAndRoundTrips(t *testing.T) {
	limits := testLimits(t)
	first := samplePayload(t)
	reversed := sampleSource()
	for i, j := 0, len(reversed.Entries)-1; i < j; i, j = i+1, j-1 {
		reversed.Entries[i], reversed.Entries[j] = reversed.Entries[j], reversed.Entries[i]
	}
	second, err := Encode(reversed, limits)
	if err != nil || !bytes.Equal(first, second) {
		t.Fatalf("encoding depends on input order: %v", err)
	}
	want := "cask\tfirefox\tf\t3\tc\ncask\ttap/name/thing@2\t1\t0\t0\nformula\tgit\t3\t3\t0\nformula\twget\tf\t7\t0\n"
	if !strings.HasSuffix(string(first), "\n"+want) {
		t.Fatalf("entry section = %q", first)
	}
	registry, err := Parse(first, limits)
	if err != nil {
		t.Fatal(err)
	}
	if registry.Len() != 4 || registry.Bytes() != len(first) || registry.Manifest().EntryCount != 4 {
		t.Fatalf("registry = %d entries, %d bytes", registry.Len(), registry.Bytes())
	}
	if got := registry.Entries(); got[0].Identity != "firefox" || got[3].Identity != "wget" {
		t.Fatalf("entries = %+v", got)
	}
}

func TestParseRefusesEveryNonCanonicalOrUnsafePayload(t *testing.T) {
	limits := testLimits(t)
	good := samplePayload(t)
	manifestLine := good[:bytes.IndexByte(good, '\n')+1]
	section := string(good[len(manifestLine):])
	replaceManifest := func(old, next string) []byte {
		return append([]byte(strings.Replace(string(manifestLine), old, next, 1)), section...)
	}
	cases := map[string][]byte{
		"empty":                   nil,
		"no newline":              []byte("{}"),
		"trailing data":           append(append([]byte{}, good...), 'x'),
		"trailing line":           append(append([]byte{}, good...), []byte("formula\tzzz\t1\t0\t0\n")...),
		"truncated":               good[:len(good)-1],
		"unknown manifest field":  replaceManifest(`"cells"`, `"extra":1,"cells"`),
		"manifest key order":      replaceManifest(`"format":"brewmdm-availability-index","version":1`, `"version":1,"format":"brewmdm-availability-index"`),
		"manifest whitespace":     replaceManifest(`"version":1,`, `"version": 1,`),
		"wrong version":           replaceManifest(`"version":1`, `"version":2`),
		"non-canonical timestamp": replaceManifest(`2026-10-31T00:00:00Z`, `2026-10-31T00:00:00+00:00`),
		"fractional timestamp":    replaceManifest(`2026-10-31T00:00:00Z`, `2026-10-31T00:00:00.0Z`),
		"count mismatch":          replaceManifest(`"entryCount":4`, `"entryCount":5`),
		"length mismatch":         replaceManifest(fmt.Sprintf(`"entryBytes":%d`, len(section)), fmt.Sprintf(`"entryBytes":%d`, len(section)+1)),
		"digest mismatch":         bytes.Replace(good, []byte("formula\twget\tf\t7\t0"), []byte("formula\twget\tf\t3\t0"), 1),
		"cell order":              replaceManifest(`"macos/arm64","macos/x86_64"`, `"macos/x86_64","macos/arm64"`),
		"sourceAsOf after built":  replaceManifest(`"sourceAsOf":"2026-10-31T00:00:00Z"`, `"sourceAsOf":"2026-11-02T00:00:00Z"`),
		"unsorted input digests":  replaceManifest(`"inputDigests":[]`, `"inputDigests":["`+strings.Repeat("b", 64)+`","`+strings.Repeat("a", 64)+`"]`),
		"null input digests":      replaceManifest(`"inputDigests":[]`, `"inputDigests":null`),
		"upper-case digest":       replaceManifest(`"inputDigests":[]`, `"inputDigests":["`+strings.Repeat("A", 64)+`"]`),
		"unordered":               forge(t, "formula\tb\t1\t0\t0\nformula\ta\t1\t0\t0\n", 2),
		"duplicate":               forge(t, "formula\ta\t1\t0\t0\nformula\ta\t1\t0\t0\n", 2),
		"kind order":              forge(t, "formula\ta\t1\t0\t0\ncask\ta\t1\t0\t0\n", 2),
		"unknown kind":            forge(t, "cassette\ta\t1\t0\t0\n", 1),
		"url identity":            forge(t, "formula\thttps://example.test/a\t1\t0\t0\n", 1),
		"upper identity":          forge(t, "formula\tAbc\t1\t0\t0\n", 1),
		"traversal identity":      forge(t, "formula\ta/../b\t1\t0\t0\n", 1),
		"archive magic":           forge(t, "formula\tPK\x03\x04\t1\t0\t0\n", 1),
		"elf magic":               forge(t, "formula\t\x7fELF\t1\t0\t0\n", 1),
		"empty identity":          forge(t, "formula\t\t1\t0\t0\n", 1),
		"extra field":             forge(t, "formula\ta\t1\t0\t0\thttps://x\n", 1),
		"missing field":           forge(t, "formula\ta\t1\t0\n", 1),
		"crlf":                    forge(t, "formula\ta\t1\t0\t0\r\n", 1),
		"no final newline":        forge(t, "formula\ta\t1\t0\t0", 1),
		"upper-case mask":         forge(t, "cask\ta\tF\t0\t0\n", 1),
		"two-digit mask":          forge(t, "cask\ta\t01\t0\t0\n", 1),
		"mask out of range":       forge(t, "cask\ta\t1f\t0\t0\n", 1),
		"no known cell":           forge(t, "cask\ta\t0\t0\t0\n", 1),
		"overlapping masks":       forge(t, "cask\ta\tc\t4\t4\n", 1),
		"bottle outside known":    forge(t, "formula\ta\t1\t2\t0\n", 1),
		"refused outside known":   forge(t, "cask\ta\t4\t0\t8\n", 1),
		"refused formula":         forge(t, "formula\ta\tc\t0\t4\n", 1),
		"refused on macos":        forge(t, "cask\ta\t3\t0\t1\n", 1),
	}
	for name, raw := range cases {
		if _, err := Parse(raw, limits); err == nil {
			t.Errorf("%s: accepted", name)
		} else if !errors.Is(err, ErrInvalid) && !errors.Is(err, ErrCeilingBytes) && !errors.Is(err, ErrCeilingEntries) {
			t.Errorf("%s: error %v is not a typed refusal", name, err)
		}
	}
	if _, err := Parse(good, limits); err != nil {
		t.Fatalf("control payload refused: %v", err)
	}
}

func TestEncodeRefusesInvalidSources(t *testing.T) {
	limits := testLimits(t)
	for name, mutate := range map[string]func(*Source){
		"duplicate":        func(s *Source) { s.Entries = append(s.Entries, s.Entries[0]) },
		"bad mask":         func(s *Source) { s.Entries[0].BottleMask = 0x8 | 0x10 },
		"refused formula":  func(s *Source) { s.Entries[0].HardRefusedMask = 0x8; s.Entries[0].BottleMask = 0x7 },
		"no timestamp":     func(s *Source) { s.BuiltAt = time.Time{} },
		"future as-of":     func(s *Source) { s.SourceAsOf = s.BuiltAt.Add(time.Second) },
		"bad generator":    func(s *Source) { s.GeneratorVersion = "a b" },
		"empty generator":  func(s *Source) { s.GeneratorVersion = "" },
		"bad input digest": func(s *Source) { s.InputDigests = []string{"abc"} },
		"duplicate digest": func(s *Source) { d := strings.Repeat("a", 64); s.InputDigests = []string{d, d} },
		"long identity":    func(s *Source) { s.Entries[0].Identity = strings.Repeat("a", 257) },
	} {
		src := sampleSource()
		src.Entries = sampleEntries()
		mutate(&src)
		if _, err := Encode(src, limits); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func generatedEntries(n int) []Entry {
	entries := make([]Entry, n)
	for i := range entries {
		kind := KindFormula
		if i%2 == 1 {
			kind = KindCask
		}
		entries[i] = Entry{Kind: kind, Identity: fmt.Sprintf("package-%06d", i), KnownMask: 0xf, BottleMask: 0x5}
	}
	return entries
}

func TestCeilingsFailTheBuildWithoutTruncation(t *testing.T) {
	limits := testLimits(t)
	at := Source{BuiltAt: builtAt, SourceAsOf: builtAt, GeneratorVersion: "test-1"}

	// One entry over the entry ceiling fails; the ceiling itself builds, loads and fits the
	// byte bound with the synthetic names used here (test-only data, never shipped).
	maxEntries := entryCeiling(t, limits.MaxEntries)
	at.Entries = generatedEntries(maxEntries)
	payload, err := Encode(at, limits)
	if err != nil {
		t.Fatalf("exactly the entry ceiling refused: %v", err)
	}
	registry, err := Parse(payload, limits)
	if err != nil || registry.Len() != maxEntries {
		t.Fatalf("ceiling payload: %v", err)
	}
	t.Logf("ceiling build: entries=%d bytes=%d of %d", registry.Len(), registry.Bytes(), limits.MaxPayloadBytes)
	at.Entries = generatedEntries(maxEntries + 1)
	if _, err := Encode(at, limits); !errors.Is(err, ErrCeilingEntries) {
		t.Fatalf("one entry over: %v", err)
	}
	manifest := registry.Manifest()
	manifest.EntryCount = maxEntries + 1
	over, err := encodeManifest(manifest)
	if err != nil {
		t.Fatal(err)
	}
	over = append(over, payload[bytes.IndexByte(payload, '\n')+1:]...)
	if _, err := Parse(over, limits); !errors.Is(err, ErrCeilingEntries) {
		t.Fatalf("loader accepted an entry count over the ceiling: %v", err)
	}

	// One byte over the payload ceiling fails; the exact size builds.
	at.Entries = sampleEntries()
	exact := samplePayload(t)
	tight := limits
	tight.MaxPayloadBytes = uint64(len(exact))
	if _, err := Encode(at, tight); err != nil {
		t.Fatalf("exact byte ceiling refused: %v", err)
	}
	if _, err := Parse(exact, tight); err != nil {
		t.Fatalf("exact byte ceiling load refused: %v", err)
	}
	tight.MaxPayloadBytes--
	if _, err := Encode(at, tight); !errors.Is(err, ErrCeilingBytes) {
		t.Fatalf("one byte over: %v", err)
	}
	if _, err := Parse(exact, tight); !errors.Is(err, ErrCeilingBytes) {
		t.Fatalf("loader accepted one byte over: %v", err)
	}
	// An entry section within the bound but a manifest line pushing the total over also fails.
	section := exact[bytes.IndexByte(exact, '\n')+1:]
	tight.MaxPayloadBytes = uint64(len(section))
	if _, err := Encode(at, tight); !errors.Is(err, ErrCeilingBytes) {
		t.Fatalf("manifest bytes not counted: %v", err)
	}
}

func TestFreshnessStatesAndAnswers(t *testing.T) {
	limits := testLimits(t)
	registry, err := Parse(samplePayload(t), limits)
	if err != nil {
		t.Fatal(err)
	}
	asOf := registry.Manifest().SourceAsOf
	day := 24 * time.Hour
	for _, c := range []struct {
		age   time.Duration
		state FreshnessState
	}{
		{0, StateCurrent}, {30 * day, StateCurrent}, {30*day + time.Second, StateStale},
		{90 * day, StateStale}, {90*day + time.Second, StateExpired},
	} {
		fresh, err := registry.FreshnessAt(asOf.Add(c.age))
		if err != nil || fresh.State != c.state || fresh.Age != c.age {
			t.Errorf("age %v: %+v, %v", c.age, fresh, err)
		}
	}
	if _, err := registry.FreshnessAt(asOf.Add(-time.Nanosecond)); !errors.Is(err, ErrFutureSourceAsOf) {
		t.Fatalf("future source: %v", err)
	}
	if _, err := registry.Lookup(KindFormula, "git", CellMacOSArm64, asOf.Add(-time.Second)); !errors.Is(err, ErrFutureSourceAsOf) {
		t.Fatalf("lookup with a future source: %v", err)
	}

	now := asOf.Add(time.Hour)
	type want struct {
		kind     Kind
		identity string
		cell     Cell
		status   Status
	}
	for _, w := range []want{
		{KindFormula, "wget", CellMacOSArm64, StatusBottle},
		{KindFormula, "wget", CellLinuxX86_64, StatusNoBottle},
		{KindFormula, "git", CellLinuxArm64, StatusUnknown},
		{KindCask, "firefox", CellLinuxArm64, StatusHardRefused},
		{KindCask, "firefox", CellMacOSX86_64, StatusBottle},
		{KindCask, "tap/name/thing@2", CellMacOSArm64, StatusNoBottle},
		{KindCask, "tap/name/thing@2", CellMacOSX86_64, StatusUnknown},
		{KindCask, "wget", CellMacOSArm64, StatusUnknown},
		{KindFormula, "absent", CellMacOSArm64, StatusUnknown},
		{KindFormula, "wget", Cell(9), StatusUnknown},
	} {
		answer, err := registry.Lookup(w.kind, w.identity, w.cell, now)
		if err != nil || answer.Status != w.status || answer.Effective != w.status || len(answer.Warnings) != 0 {
			t.Errorf("%v: %+v, %v", w, answer, err)
		}
		if answer.Provenance.PayloadSHA256 != registry.Digest() || answer.Freshness.State != StateCurrent {
			t.Errorf("%v provenance/freshness: %+v", w, answer)
		}
	}

	stale, _ := registry.Lookup(KindFormula, "wget", CellMacOSArm64, asOf.Add(31*day))
	if stale.Status != StatusBottle || stale.Effective != StatusBottle || len(stale.Warnings) != 1 || stale.Warnings[0] != WarningRegistryStale {
		t.Fatalf("stale answer = %+v", stale)
	}
	expired, _ := registry.Lookup(KindFormula, "wget", CellMacOSArm64, asOf.Add(91*day))
	if expired.Status != StatusBottle || expired.Effective != StatusUnknown || expired.Freshness.State != StateExpired {
		t.Fatalf("expired answer must keep history but claim nothing: %+v", expired)
	}
}

func TestStatementsRefuseDuplicateObjectKeys(t *testing.T) {
	limits := testLimits(t)
	for name, raw := range map[string]string{
		"duplicate cell key":    `{"entries":[{"kind":"cask","identity":"a","cells":{"macos/arm64":"bottle","macos/arm64":"no-bottle"}}]}`,
		"duplicate entries key": `{"entries":[{"kind":"cask","identity":"a","cells":{"macos/arm64":"bottle"}}],"entries":[]}`,
		"duplicate entry key":   `{"entries":[{"kind":"cask","kind":"formula","identity":"a","cells":{"macos/arm64":"bottle"}}]}`,
	} {
		if _, err := ParseStatements([]byte(raw), limits); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestStatementsRefuseCaseVariantFieldNames(t *testing.T) {
	limits := testLimits(t)
	for name, raw := range map[string]string{
		"top-level":      `{"Entries":[{"kind":"cask","identity":"a","cells":{"macos/arm64":"bottle"}}]}`,
		"upper top":      `{"ENTRIES":[]}`,
		"shadowing":      `{"entries":[],"Entries":[{"kind":"cask","identity":"a","cells":{"macos/arm64":"bottle"}}]}`,
		"entry field":    `{"entries":[{"Kind":"cask","identity":"a","cells":{"macos/arm64":"bottle"}}]}`,
		"entry cells":    `{"entries":[{"kind":"cask","identity":"a","CELLS":{"macos/arm64":"bottle"}}]}`,
		"entry identity": `{"entries":[{"kind":"cask","identity":"a","Identity":"b","cells":{"macos/arm64":"bottle"}}]}`,
	} {
		if _, err := ParseStatements([]byte(raw), limits); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestStatementsMergeAcrossInputs(t *testing.T) {
	limits := testLimits(t)
	one, err := ParseStatements([]byte(`{"entries":[{"kind":"cask","identity":"app","cells":{"linux/arm64":"hard-refused","macos/arm64":"bottle"}}]}`), limits)
	if err != nil {
		t.Fatal(err)
	}
	two, err := ParseStatements([]byte(`{"entries":[{"kind":"cask","identity":"app","cells":{"linux/x86_64":"no-bottle"}},{"kind":"formula","identity":"a","cells":{"macos/x86_64":"no-bottle"}}]}`), limits)
	if err != nil {
		t.Fatal(err)
	}
	merged, err := MergeEntries(limits, one, two)
	if err != nil || len(merged) != 2 {
		t.Fatalf("merged = %+v, %v", merged, err)
	}
	if e := merged[0]; e.Kind != KindCask || e.KnownMask != 0xd || e.BottleMask != 0x1 || e.HardRefusedMask != 0x4 {
		t.Fatalf("merged cask = %+v", e)
	}
	if _, err := MergeEntries(limits, one, one); err == nil {
		t.Fatal("two inputs stating one cell merged")
	}
	for name, raw := range map[string]string{
		"unknown field":  `{"entries":[],"url":"x"}`,
		"entry field":    `{"entries":[{"kind":"cask","identity":"a","cells":{"macos/arm64":"bottle"},"url":"x"}]}`,
		"unknown cell":   `{"entries":[{"kind":"cask","identity":"a","cells":{"windows/arm64":"bottle"}}]}`,
		"unknown status": `{"entries":[{"kind":"cask","identity":"a","cells":{"macos/arm64":"unknown"}}]}`,
		"no cells":       `{"entries":[{"kind":"cask","identity":"a","cells":{}}]}`,
		"refused macos":  `{"entries":[{"kind":"cask","identity":"a","cells":{"macos/arm64":"hard-refused"}}]}`,
		"trailing":       `{"entries":[]} {}`,
	} {
		if _, err := ParseStatements([]byte(raw), limits); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// entryCeiling converts the limits file's entry ceiling to an int for building test data,
// refusing a ceiling too large to generate rather than wrapping.
func entryCeiling(t *testing.T, ceiling uint64) int {
	t.Helper()
	n, err := strconv.Atoi(strconv.FormatUint(ceiling, 10))
	if err != nil || n > 1<<20 {
		t.Fatalf("entry ceiling %d is too large for a generated test registry", ceiling)
	}
	return n
}
