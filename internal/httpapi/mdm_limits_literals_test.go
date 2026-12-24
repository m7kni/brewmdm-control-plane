package httpapi

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestMDMOwnerBoundsComeFromTheLimitsAuthority keeps the Idempotency-Key
// bounds and the profile upload size of the owner MDM routes in
// api/mdm-settings-limits.v1.json, the only source of a numeric protocol
// bound. A literal copy drifts from the file and from the console.
func TestMDMOwnerBoundsComeFromTheLimitsAuthority(t *testing.T) {
	t.Parallel()
	root := filepath.Join("..", "..")
	literals := []*regexp.Regexp{
		regexp.MustCompile(`len\(\w+\)\s*<\s*16\s*\|\|\s*len\(\w+\)\s*>\s*256`),
		regexp.MustCompile(`len\(\w+\)\s*>=\s*16\s*&&\s*len\(\w+\)\s*<=\s*256`),
		regexp.MustCompile(`"minLength":\s*16,\s*"maxLength":\s*256`),
		regexp.MustCompile(`len\(\w+\)\s*<\s*16\b`),
		regexp.MustCompile(`(uploadLimit\s*=|UploadBytes:|NewValidator\()\s*1\s*<<\s*20`),
	}
	var offenders []string
	for _, dir := range []string{"internal/httpapi", "internal/mdm", "cmd/brewmdmd"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			raw, err := os.ReadFile(path) // #nosec G304 G122 -- walks this repository's own source tree.
			if err != nil {
				return err
			}
			for number, line := range strings.Split(string(raw), "\n") {
				// All five bound expressions require a decimal literal.
				if !strings.ContainsAny(line, "0123456789") {
					continue
				}
				// The invitation and update routes keep their own 128 and 512 byte maxima.
				if strings.Contains(line, "> 128") || strings.Contains(line, "> 512") {
					continue
				}
				for _, literal := range literals {
					if literal.MatchString(line) {
						offenders = append(offenders, filepath.ToSlash(path)+":"+itoa(number+1))
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(offenders) != 0 {
		t.Fatalf("literal MDM bounds outside api/mdm-settings-limits.v1.json:\n%s", strings.Join(offenders, "\n"))
	}
}

func itoa(n int) string {
	digits := ""
	for ; n > 0; n /= 10 {
		digits = string(rune('0'+n%10)) + digits
	}
	return digits
}
