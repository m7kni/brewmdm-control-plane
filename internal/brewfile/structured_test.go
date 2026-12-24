package brewfile

import (
	"reflect"
	"strings"
	"testing"
)

func TestStructuredCompiledParity(t *testing.T) {
	entries := []StructuredEntry{{KindTap, "example/tools"}, {KindBrew, "git"}, {KindBrew, "homebrew/core/git"}, {KindCask, "visual-studio-code"}, {KindBrew, "example/tools/tool"}}
	want := []StructuredEntry{{KindBrew, "example/tools/tool"}, {KindBrew, "homebrew/core/git"}, {KindCask, "homebrew/cask/visual-studio-code"}, {KindTap, "example/tools"}}
	const source = "brew \"example/tools/tool\"\nbrew \"homebrew/core/git\"\ncask \"homebrew/cask/visual-studio-code\"\ntap \"example/tools\"\n"
	// Exercise both public seams against the real domain compiler, not a mock.
	original, err := Parse("tap \"example/tools\"\nbrew \"git\"\nbrew \"homebrew/core/git\"\ncask \"visual-studio-code\"\nbrew \"example/tools/tool\"\n")
	if err != nil {
		t.Fatal(err)
	}
	for _, authority := range []bool{false, true} {
		expected, err := original.Compile(authority)
		if err != nil {
			t.Fatal(err)
		}
		canonical, err := CanonicalizeStructured(entries, authority)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := ParseStructuredSource("# retained semantics only\n\n tap 'example/tools' # comment\n brew \"git\"\n brew 'homebrew/core/git'\n cask 'visual-studio-code'\n brew 'example/tools/tool'", authority)
		if err != nil {
			t.Fatal(err)
		}
		for _, got := range []StructuredDocument{canonical, parsed} {
			if !reflect.DeepEqual(got.Entries, want) || got.CanonicalSource != source {
				t.Fatalf("authority=%v: document=%#v", authority, got)
			}
			domain, err := Parse(got.CanonicalSource)
			if err != nil {
				t.Fatal(err)
			}
			payload, err := domain.Compile(authority)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(payload, expected) {
				t.Fatalf("authority=%v: payload=%#v, want=%#v", authority, payload, expected)
			}
			roundTrip, err := CanonicalizeStructured(got.Entries, authority)
			if err != nil || !reflect.DeepEqual(roundTrip, got) {
				t.Fatalf("round trip=%#v err=%v", roundTrip, err)
			}
		}
	}
}

func TestStructuredRejectsUnrepresentableSource(t *testing.T) {
	for _, source := range []string{
		"brew \"git\", args: [\"--with-token\"]\n",
		"tap \"example/tools\", \"https://user:pass@example.test/repo\"\n",
		"brew \"git\"; system('id')\n",
		"brew \"git\"\nruby 'hidden'\n",
		"brew \"git'\n", "brew 'git\"\n",
		"brew(\"git\")\n", "brew \"git\" \\\n",
		"brew \"#{ENV['TOKEN']}\"\n", "brew \"git\" unexpected\n",
		"brew \"git\"\n\x00",
	} {
		t.Run(source, func(t *testing.T) {
			got, err := ParseStructuredSource(source, false)
			if err == nil {
				t.Fatalf("accepted unrepresentable source: %#v", got)
			}
			if !reflect.DeepEqual(got, StructuredDocument{}) {
				t.Fatalf("partial output: %#v", got)
			}
			if strings.Contains(err.Error(), "with-token") || strings.Contains(err.Error(), "user:pass") {
				t.Fatalf("unsafe error: %v", err)
			}
		})
	}
}

func TestStructuredEntryGrammarAndBounds(t *testing.T) {
	for _, entry := range []StructuredEntry{
		{Kind("mas"), "git"}, {KindBrew, ""}, {KindBrew, "owner/name"}, {KindTap, "tools"}, {KindTap, "owner/repo/name"},
		{KindBrew, "https://user:pass@example.test/repo"}, {KindBrew, "git?token=secret"}, {KindBrew, "git#fragment"},
		{KindBrew, "../repo/git"}, {KindBrew, "/git"}, {KindBrew, "git/"}, {KindBrew, "owner//git"},
		{KindBrew, "-git"}, {KindBrew, "git name"}, {KindBrew, "git\tname"}, {KindBrew, "git\nname"},
		{KindBrew, "git\\name"}, {KindBrew, "git\"name"}, {KindBrew, "git'name"}, {KindBrew, "git#{secret}"},
		{KindBrew, "git\x00"}, {KindBrew, "git\u202e"}, {KindBrew, "gít"}, {KindBrew, string([]byte{0xff})},
		{KindBrew, strings.Repeat("x", 129)}, {KindTap, "owner/" + strings.Repeat("x", 129)},
	} {
		got, err := CanonicalizeStructured([]StructuredEntry{entry}, false)
		if err == nil {
			t.Fatalf("accepted invalid entry: %#v", entry)
		}
		if !reflect.DeepEqual(got, StructuredDocument{}) {
			t.Fatalf("partial output: %#v", got)
		}
		if strings.Contains(err.Error(), entry.Value) && entry.Value != "" {
			t.Fatalf("error echoes rejected value: %v", err)
		}
	}
	for _, count := range []int{257} {
		entries := make([]StructuredEntry, count)
		for i := range entries {
			entries[i] = StructuredEntry{KindBrew, "git"}
		}
		if _, err := CanonicalizeStructured(entries, false); err == nil {
			t.Fatalf("accepted %d entries before deduplication", count)
		}
	}
	entries := make([]StructuredEntry, 256)
	for i := range entries {
		entries[i] = StructuredEntry{KindBrew, "git"}
	}
	if got, err := CanonicalizeStructured(entries, false); err != nil || len(got.Entries) != 1 {
		t.Fatalf("boundary: %#v %v", got, err)
	}
	if _, err := ParseStructuredSource(strings.Repeat("brew \"git\"\n", 257), false); err == nil {
		t.Fatal("source bypasses count bound")
	}
	// The full grammar permits punctuation after an alphanumeric first byte
	// and includes the 128-byte component boundary.
	for _, value := range []string{"example/tools/tool.+_@-1", strings.Repeat("x", 128)} {
		if _, err := CanonicalizeStructured([]StructuredEntry{{KindBrew, value}}, false); err != nil {
			t.Fatal(err)
		}
	}
}

func TestStructuredSourceWhitespaceAndComments(t *testing.T) {
	got, err := ParseStructuredSource("\t# comment\r\n \t\r\n\tbrew 'git'\t# comment\r\ncask \"app\"#comment", false)
	if err != nil {
		t.Fatal(err)
	}
	if got.CanonicalSource != "brew \"homebrew/core/git\"\ncask \"homebrew/cask/app\"\n" {
		t.Fatalf("source=%q", got.CanonicalSource)
	}
}

func TestStructuredEmptyDeclarationsRoundTrip(t *testing.T) {
	for _, authoritative := range []bool{false, true} {
		doc, err := CanonicalizeStructured([]StructuredEntry{}, authoritative)
		if err != nil {
			t.Fatal(err)
		}
		if doc.Entries == nil || len(doc.Entries) != 0 || strings.TrimSpace(doc.CanonicalSource) == "" {
			t.Fatalf("empty declarations lost canonical source: %#v", doc)
		}
		for _, source := range []string{doc.CanonicalSource, "", "# only comments\n\n"} {
			parsed, err := ParseStructuredSource(source, authoritative)
			if err != nil || !reflect.DeepEqual(doc, parsed) {
				t.Fatalf("empty round trip %#v %v", parsed, err)
			}
		}
		raw, err := Parse(doc.CanonicalSource)
		if err != nil {
			t.Fatal(err)
		}
		policy, err := raw.Compile(authoritative)
		if err != nil {
			t.Fatal(err)
		}
		if len(policy.Formulae.Required) != 0 || len(policy.Casks.Required) != 0 {
			t.Fatalf("empty declarations manufactured requirements: %+v", policy)
		}
	}
}
