package schema_test

import (
	"crypto/sha256"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/m7kni/brewmdm-control-plane/internal/schema"
)

func TestBuildOrdersFragmentsAndBindsNamesIntoDigest(t *testing.T) {
	t.Parallel()

	files := fstest.MapFS{
		"100_third.sql": {Data: []byte("SELECT 3;\n")},
		"10_second.sql": {Data: []byte("SELECT 2;\n")},
		"00_first.sql":  {Data: []byte("SELECT 1;\n")},
	}
	got, err := schema.Build(files)
	if err != nil {
		t.Fatalf("Build() error = %v", err)
	}
	wantSQL := "-- brewmdm-schema-fragment: 00_first.sql\nSELECT 1;\n-- brewmdm-schema-fragment: 10_second.sql\nSELECT 2;\n-- brewmdm-schema-fragment: 100_third.sql\nSELECT 3;\n"
	if string(got.SQL) != wantSQL {
		t.Fatalf("Build().SQL = %q, want %q", got.SQL, wantSQL)
	}
	if got.Digest != sha256.Sum256(got.SQL) {
		t.Fatalf("Build().Digest does not cover exact executable bytes")
	}

	renamed := fstest.MapFS{
		"100_third.sql":  {Data: []byte("SELECT 3;\n")},
		"10_renamed.sql": {Data: []byte("SELECT 2;\n")},
		"00_first.sql":   {Data: []byte("SELECT 1;\n")},
	}
	renameResult, err := schema.Build(renamed)
	if err != nil {
		t.Fatalf("Build(renamed) error = %v", err)
	}
	if renameResult.Digest == got.Digest {
		t.Fatal("schema digest did not bind fragment name")
	}
}

func TestBuildCanonicalGrowthAndLegacyCompatibility(t *testing.T) {
	t.Parallel()
	files := fstest.MapFS{
		"000000000999_last.sql":             {Data: []byte("SELECT 999;")},
		"000000001000_first.sql":            {Data: []byte("SELECT 1000;\n")},
		"000000009999_last.sql":             {Data: []byte("SELECT 9999;\n")},
		"000000010000_first.sql":            {Data: []byte("SELECT 10000;\n")},
		"000000000077_catalogue.sql":        {Data: []byte("SELECT 77;\n")},
		"000000000077_invitation_email.sql": {Data: []byte("SELECT 78;\n")},
	}
	got, err := schema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	want := "-- brewmdm-schema-fragment: 000000000077_catalogue.sql\nSELECT 77;\n-- brewmdm-schema-fragment: 000000000077_invitation_email.sql\nSELECT 78;\n-- brewmdm-schema-fragment: 000000000999_last.sql\nSELECT 999;\n-- brewmdm-schema-fragment: 000000001000_first.sql\nSELECT 1000;\n-- brewmdm-schema-fragment: 000000009999_last.sql\nSELECT 9999;\n-- brewmdm-schema-fragment: 000000010000_first.sql\nSELECT 10000;\n"
	if string(got.SQL) != want || got.Digest != sha256.Sum256([]byte(want)) {
		t.Fatalf("canonical executable differs: %s", got.SQL)
	}
	files["000000001000_renamed.sql"] = files["000000001000_first.sql"]
	delete(files, "000000001000_first.sql")
	renamed, err := schema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	if renamed.Digest == got.Digest {
		t.Fatal("canonical digest did not bind filename")
	}
	legacy, err := schema.Build(fstest.MapFS{"10_old.sql": {Data: []byte("SELECT 10;")}, "100_old.sql": {Data: []byte("SELECT 100;\n")}})
	if err != nil {
		t.Fatal(err)
	}
	legacySQL := "-- brewmdm-schema-fragment: 10_old.sql\nSELECT 10;\n-- brewmdm-schema-fragment: 100_old.sql\nSELECT 100;\n"
	if string(legacy.SQL) != legacySQL || legacy.Digest != sha256.Sum256([]byte(legacySQL)) {
		t.Fatal("legacy digest bytes changed")
	}
	_, err = schema.Build(fstest.MapFS{"00_old.sql": {Data: []byte("SELECT 1;")}, "000000000010_new.sql": {Data: []byte("SELECT 2;")}})
	if err == nil || !strings.Contains(err.Error(), "mixed") {
		t.Fatalf("mixed format error = %v", err)
	}
}

func TestBuildRejectsNestedOrMisnamedFragments(t *testing.T) {
	t.Parallel()

	tests := []fstest.MapFS{
		{"domain.sql": {Data: []byte("SELECT 1;")}},
		{"1000_unpadded.sql": {Data: []byte("SELECT 1;")}},
		{"000000000001_Bad.sql": {Data: []byte("SELECT 1;")}},
		{"0000000000001_long.sql": {Data: []byte("SELECT 1;")}},
		{"000000000001_bad-name.sql": {Data: []byte("SELECT 1;")}},
		{"00_ok.sql": {Data: []byte("SELECT 1;")}, "nested/10_bad.sql": {Data: []byte("SELECT 2;")}},
	}
	for _, files := range tests {
		if _, err := schema.Build(fs.FS(files)); err == nil {
			t.Fatal("Build() accepted invalid schema layout")
		}
	}
}
