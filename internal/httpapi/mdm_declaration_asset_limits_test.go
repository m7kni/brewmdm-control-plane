package httpapi

import (
	"bytes"
	"encoding/base64"
	"os"
	"regexp"
	"strconv"
	"testing"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
)

// declarationAssetLimits reads the two hosted asset file bounds from
// api/admin-api-limits.v1.json, where api.TestDeclarationAssetBoundsComeFromTheLimitsFile
// pins their values.
func declarationAssetLimits(t *testing.T) (bounded, archive int) {
	t.Helper()
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	return int(limits.DeclarationAssetBytes), int(limits.DeclarationArchiveAssetBytes) // #nosec G115 -- the limits reader keeps both below MaxInt32.
}

// declarationAssetBoundLiterals matches the ways a source file could write a
// hosted asset file bound itself: the decimal byte count, the decimal length
// of its base64 encoding, a mebibyte shift, or a mebibyte figure in prose.
func declarationAssetBoundLiterals(bounds ...int) []*regexp.Regexp {
	const mebibyte = 1024 * 1024
	var literals []*regexp.Regexp
	for _, bound := range bounds {
		literals = append(literals,
			regexp.MustCompile(`\b`+strconv.Itoa(bound)+`\b`),
			regexp.MustCompile(`\b`+strconv.Itoa(base64.StdEncoding.EncodedLen(bound))+`\b`))
		if bound%mebibyte == 0 {
			figure := strconv.Itoa(bound / mebibyte)
			literals = append(literals,
				regexp.MustCompile(`\b`+figure+`\s*<<\s*20\b`),
				regexp.MustCompile(`\b`+figure+`\s*MiB\b`))
		}
	}
	return literals
}

func TestDeclarationAssetBoundLiteralsMatchEveryWrittenForm(t *testing.T) {
	t.Parallel()
	literals := declarationAssetBoundLiterals(1<<20, 64<<20)
	matches := func(source string) bool {
		for _, literal := range literals {
			if literal.MatchString(source) {
				return true
			}
		}
		return false
	}
	for _, source := range []string{"const limit = 1 << 20", "64<<20", "len(content) > 1048576", "at most 67108864 bytes", `"maxLength": 1398104`, "up to 64 MiB", "1 MiB for JSON"} {
		if !matches(source) {
			t.Errorf("guard missed the written bound in %q", source)
		}
	}
	for _, source := range []string{"1 << 21", "16 MiB", "10485760", "limits.DeclarationAssetBytes", "MaximumAssetBytes(type, media)"} {
		if matches(source) {
			t.Errorf("guard flagged %q, which writes no asset bound", source)
		}
	}
}

// TestDeclarationAssetBoundsComeOnlyFromTheLimitsFile fails when server code
// that enforces or documents a hosted asset file bound writes the bound
// itself instead of reading api/admin-api-limits.v1.json.
func TestDeclarationAssetBoundsComeOnlyFromTheLimitsFile(t *testing.T) {
	t.Parallel()
	bounded, archive := declarationAssetLimits(t)
	literals := declarationAssetBoundLiterals(bounded, archive)
	for _, path := range []string{
		"mdm_declaration_payload.go",
		"mdm_declaration_routes.go",
		"mdm_declaration_upload_routes.go",
		"mdm_declaration_openapi.go",
		"../mdm/declarative/save.go",
		"../mdm/declarative/operator.go",
	} {
		source, err := os.ReadFile(path) // #nosec G304 -- static test-owned source paths only.
		if err != nil {
			t.Fatal(err)
		}
		for _, literal := range literals {
			for _, at := range literal.FindAllIndex(source, -1) {
				line := bytes.Count(source[:at[0]], []byte("\n")) + 1
				t.Errorf("%s:%d writes the asset file bound %q; read it from api/admin-api-limits.v1.json", path, line, source[at[0]:at[1]])
			}
		}
	}
}
