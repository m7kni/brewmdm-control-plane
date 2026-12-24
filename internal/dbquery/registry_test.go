package dbquery

import (
	"strings"
	"testing"
)

// The same vector is pinned in cmd/gen: SHA-256("abc") begins
// ba7816bf8f01cfea 414140de5dae2223.
func TestStatementDigestMatchesTheGeneratorVector(t *testing.T) {
	want := digest{0xba7816bf8f01cfea, 0x414140de5dae2223}
	if got := statementDigest("abc"); got != want {
		t.Fatalf("digest %#x, want %#x", got, want)
	}
	long := strings.Repeat("x", 3000)
	first := statementDigest(long)
	if first == statementDigest(long+"y") || first != statementDigest(long) {
		t.Fatal("digest of a statement longer than the copy buffer is unstable or ignores its tail")
	}
}

func TestLookupAttributesHandwrittenSQLThroughItsDigest(t *testing.T) {
	const sql = "UPDATE widgets SET seen = now() WHERE id = $1"
	handwritten[statementDigest(sql)] = Metadata{Name: "widgets.Refresh", Operation: "UPDATE"}
	t.Cleanup(func() { delete(handwritten, statementDigest(sql)) })

	if got := Lookup(sql); got != (Metadata{Name: "widgets.Refresh", Operation: "UPDATE"}) {
		t.Fatalf("handwritten statement: %+v", got)
	}
	for _, altered := range []string{sql + " ", "update widgets SET seen = now() WHERE id = $1", "/* widgets.Refresh */ " + sql, "UPDATE widgets SET seen = now() WHERE id = " + "$2"} {
		if got := Lookup(altered); got != (Metadata{Name: "unknown", Operation: "unknown"}) {
			t.Errorf("altered statement %q attributed as %+v", altered, got)
		}
	}
}

func TestLookupAnSQLCStatementKeepsPrecedenceOverTheHandwrittenTable(t *testing.T) {
	var sql string
	var want Metadata
	for sql, want = range queries {
		break
	}
	if sql == "" {
		t.Fatal("no sqlc statements registered")
	}
	handwritten[statementDigest(sql)] = Metadata{Name: "shadow", Operation: "SELECT"}
	t.Cleanup(func() { delete(handwritten, statementDigest(sql)) })
	if got := Lookup(sql); got != want {
		t.Fatalf("sqlc statement attributed as %+v, want %+v", got, want)
	}
}

func TestLookupMissDoesNotAllocate(t *testing.T) {
	const sql = "SELECT 1 FROM never_registered WHERE id = $1"
	Lookup(sql) // warm the hasher pool
	if allocs := testing.AllocsPerRun(100, func() { Lookup(sql) }); allocs != 0 {
		t.Fatalf("an unattributed lookup allocates %v times", allocs)
	}
}
