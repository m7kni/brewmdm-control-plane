package embedded

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// The shipped bytes are a closed manifest line followed by entry lines of exactly five
// tab-separated fields (kind, identity, three masks). Nothing else may be carried.
func TestEmbeddedPayloadCarriesOnlyTheClosedManifestAndEntryFields(t *testing.T) {
	payload := Payload()
	end := bytes.IndexByte(payload, '\n')
	if end < 0 {
		t.Fatal("no manifest line")
	}
	var manifest map[string]json.RawMessage
	if err := json.Unmarshal(payload[:end], &manifest); err != nil {
		t.Fatal(err)
	}
	got := make([]string, 0, len(manifest))
	for key := range manifest {
		got = append(got, key)
	}
	slices.Sort(got)
	want := []string{"builtAt", "cells", "entryBytes", "entryCount", "entrySha256", "format", "generatorVersion", "inputDigests", "sourceAsOf", "version"}
	if !slices.Equal(got, want) {
		t.Fatalf("manifest fields %v, want exactly %v", got, want)
	}
	section := string(payload[end+1:])
	if section != "" && !strings.HasSuffix(section, "\n") {
		t.Fatal("entry section lacks its final newline")
	}
	for _, line := range strings.Split(strings.TrimSuffix(section, "\n"), "\n") {
		if line != "" && len(strings.Split(line, "\t")) != 5 {
			t.Fatalf("entry line %q does not have exactly five fields", line)
		}
	}
	if registry, err := Registry(); err != nil || registry.Manifest().EntryBytes != len(section) {
		t.Fatalf("manifest length does not describe the embedded section: %v", err)
	}
}
