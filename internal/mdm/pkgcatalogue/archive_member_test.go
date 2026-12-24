package pkgcatalogue

import (
	"archive/zip"
	"bytes"
	"context"
	"testing"
)

func memberZIP(t *testing.T, names ...string) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	for _, name := range names {
		member, err := writer.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := member.Write([]byte("package bytes")); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

// A reviewed title that names its inner package selects exactly that member;
// the sole PKG of some other name is not a substitute, and an extra PKG is
// still ambiguous. Without a named member the sole PKG is chosen as before.
func TestZIPMemberSelectionHonoursTheReviewedMemberName(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name     string
		members  []string
		expected string
		want     string
	}{
		{name: "unnamed sole package", members: []string{"Vendor/App.pkg", "Vendor/readme.txt"}, want: "Vendor/App.pkg"},
		{name: "named member at the top", members: []string{"App.pkg"}, expected: "App.pkg", want: "App.pkg"},
		{name: "named member in a folder", members: []string{"Vendor/App.pkg"}, expected: "App.pkg", want: "Vendor/App.pkg"},
		{name: "other sole package", members: []string{"Other.pkg"}, expected: "App.pkg"},
		{name: "name differs by case", members: []string{"app.pkg"}, expected: "App.pkg"},
		{name: "second package", members: []string{"App.pkg", "Other.pkg"}, expected: "App.pkg"},
		{name: "name only as a folder", members: []string{"App.pkg/Other.pkg"}, expected: "App.pkg"},
	} {
		t.Run(test.name, func(t *testing.T) {
			raw := memberZIP(t, test.members...)
			limits, err := LimitsV1()
			if err != nil {
				t.Fatal(err)
			}
			got, err := uniqueZIPPackage(context.Background(), bytes.NewReader(raw), int64(len(raw)), limits.ZIPDirectoryBytes, test.expected)
			if test.want == "" {
				if err == nil {
					t.Fatalf("selected %q, want a refusal", got.Name)
				}
				return
			}
			if err != nil || got.Name != test.want {
				t.Fatalf("selected %v, %v; want %q", got, err, test.want)
			}
		})
	}
}
